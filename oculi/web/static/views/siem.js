// views/siem.js — renders from SERVER aggregations (/api/search), not client grouping
import * as C from '../components.js';
import { fmtDuration, summarizeEvent, timeAgo } from '../lib/format.js';
import { vpnPanel } from './settings.js';
const B = (a) => (a && a.buckets) || [];
const V = (a) => (a && a.value) || 0;

const WYRM_LEVELS = { 1: 'CRITICAL', 2: 'HIGH', 3: 'MEDIUM', 4: 'LOW', 5: 'INFO' };
const WYRM_TONE = { ok: 'ok', warn: 'warn', bad: 'bad', unknown: 'unknown' };
const WYRM_REASON_LABELS = {
  'capture.inactive': 'capture inactive',
  'capture.not_monitor': 'interface not in monitor mode',
  'capture.stale': 'pcap stale',
  'capture.drop_budget': 'capture drop budget exceeded',
  'capture.drop_warn': 'capture drops elevated',
  'detector.inactive': 'detector inactive',
  'detector.backlog': 'detector backlog',
  'detector.stalled': 'detector stalled',
  'outbox.blocked': 'outbox blocked',
  'outbox.dead': 'outbox dead events',
  'outbox.oldest': 'outbox backlog age',
  'outbox.dropped': 'outbox dropped events',
  'disk.critical': 'disk below critical threshold',
  'disk.low': 'disk headroom low',
  'network.endpoint_not_ready': 'stable LAN name not advertised',
  'network.endpoint_unverified': 'explicit LAN name unverified',
  'network.firewall_mismatch': 'firewall does not match LAN',
  'network.mdns_unresolved': 'host cannot resolve .local',
  'vpn.down': 'VPN down',
  'vpn.unverified': 'VPN not verified',
  'fleet.unverified': 'fleet config not verified',
  'fleet.stale': 'fleet config stale',
  'fleet.error': 'fleet config error',
  'honeypot.down': 'honeypot down',
  'honeypot.stale': 'honeypot stale',
  'honeypot.dropped': 'honeypot event drops',
  'mirror.missing': 'mirror interface missing',
  'mirror.not_promiscuous': 'mirror interface not promiscuous',
  'mirror.stale': 'mirror capture stale',
  'vpn_suricata.detached': 'VPN L7 inspection detached',
  'clock.unsynced': 'clock not synchronized',
  'clock.unknown': 'clock state unknown',
};

function wyrmSev(alert) {
  if (!alert) return 'INFO';
  return alert.severity_label || WYRM_LEVELS[alert.severity] || 'INFO';
}
function wyrmNum(value, suffix = '') {
  if (value === null || value === undefined || value === '') return '—';
  const number = Number(value);
  return Number.isFinite(number) ? `${C.fmtCount(number)}${suffix}` : String(value);
}
function wyrmKind(source, data = {}) {
  if (data.honeypot) return 'HONEY';
  if (data.vpn) return 'VPN';
  if (data.rf) return 'RF';
  if (String(source || '').includes('nids') || String(source || '').includes('nsm')) return 'NIDS';
  return 'WIDS';
}
export function wyrmGroupAlerts(hits) {
  const groups = new Map();
  for (const ev of hits || []) {
    const d = ev.data || {};
    const a = d.alert || {};
    const w = d.wifi || {};
    const v = d.vpn || {};
    const hp = d.honeypot || {};
    const entity = w.bssid || w.ssid || v.peer || hp.peer_ip || d.src_ip || d.dest_ip || ev.host || 'edge';
    const signature = a.signature || 'edge alert';
    const key = `${wyrmKind(ev.source, d)}|${signature}|${entity}`;
    const item = groups.get(key) || {
      key, kind: wyrmKind(ev.source, d), signature, entity, source: ev.source,
      severity: wyrmSev(a), category: a.category || '', count: 0,
      first: ev.timestamp, last: ev.timestamp, sensor: ev.sensor_id || ev.host,
      eids: [], openEids: [], caseMap: new Map(),
    };
    item.count += 1;
    if (!item.first || String(ev.timestamp) < String(item.first)) item.first = ev.timestamp;
    if (!item.last || String(ev.timestamp) > String(item.last)) item.last = ev.timestamp;
    const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
    if (rank[wyrmSev(a)] < rank[item.severity]) item.severity = wyrmSev(a);
    const eid = Number(ev._eid);
    if (Number.isFinite(eid)) {
      item.eids.push(eid);
      if ((ev.ack_status || 'open') === 'open') item.openEids.push(eid);
    }
    for (const link of Array.isArray(ev.case_links) ? ev.case_links : []) {
      if (link && link.id) item.caseMap.set(String(link.id), link);
    }
    groups.set(key, item);
  }
  return [...groups.values()].map((item) => ({
    ...item, caseLinks: [...item.caseMap.values()],
  })).sort((a, b) => {
    const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
    return (rank[a.severity] - rank[b.severity]) || (b.count - a.count);
  });
}
function wyrmVerdict(edge) {
  const event = edge.health || null;
  const data = (event && event.data) || {};
  const hh = data.health || {};
  const capture = hh.capture || {};
  const detector = hh.detector || {};
  const sink = hh.sink || {};
  const disk = hh.disk || {};
  const network = hh.network || {};
  const fleet = hh.fleet || {};
  const vpn = hh.vpn || {};
  const vpnState = String(vpn.live_state || vpn.state || '');
  const vpnError = String(vpn.error || '');
  const honey = hh.honeypot || {};
  const thresholds = Object.assign({
    drop_warn_pct: 0.5, drop_budget_pct: 2.0, outbox_oldest_warn_s: 300,
    detector_backlog_warn: 10, disk_warn_pct: 15, disk_critical_pct: 5,
    vpn_handshake_warn_s: 180, honeypot_stale_after_s: 30,
    heartbeat_interval_s: 60, stale_after_seconds: 900,
  }, hh.thresholds || {});
  const subsystems = hh.subsystems || {};
  const reasonCodes = Array.isArray(data.reason_codes) ? data.reason_codes
    : Array.isArray(hh.reason_codes) ? hh.reason_codes : [];
  const age = event && event.timestamp
    ? (Date.now() - new Date(event.timestamp).getTime()) / 1000 : null;
  const staleAfter = Number(data.stale_after_seconds || thresholds.stale_after_seconds || 900);
  const interval = Number(data.heartbeat_interval_s || thresholds.heartbeat_interval_s || 60);
  // States that are expected on a working sensor are named, not alarmed:
  // an unverified VPN has no live SA until traffic flows through it.
  const KNOWN_CODES = new Set(['vpn.unverified']);
  const known = [];
  const reasons = [];
  reasonCodes.forEach((code) => {
    const text = WYRM_REASON_LABELS[code] || String(code).replace(/[._]/g, ' ');
    (KNOWN_CODES.has(code) ? known : reasons).push(text);
  });
  if (!reasonCodes.length && Array.isArray(hh.reasons)) {
    reasons.push(...hh.reasons.filter(Boolean));
  }
  const issues = [];
  const subState = (name) => (subsystems[name] || {}).state || '';
  let tone = 'ok';
  let label = 'Healthy';
  const issue = (t, text) => {
    const rank = { ok: 0, warn: 1, bad: 2, unknown: 3 };
    if (rank[t] > rank[tone] || tone === 'ok') { tone = t; label = t === 'bad' ? 'Critical' : t === 'warn' ? 'Degraded' : 'Unknown'; }
    if (text) issues.push(text);
  };
  if (!event || !event.timestamp) {
    issue('unknown', 'No Wyrmwood heartbeat received');
  } else if (age === null || age > staleAfter) {
    issue('unknown', `Heartbeat is ${timeAgo(event.timestamp)}; counts are last known`);
  } else {
    const restarts = Number(capture.restarts || 0);
    if (restarts > 50) issue('warn', `Capture restarted ${restarts.toLocaleString()} times`);
    const captureProblems = [];
    if (capture.state === 'inactive' || capture.state === 'failed') {
      captureProblems.push(`capture ${capture.state}`);
    }
    if (capture.monitor === false) {
      captureProblems.push('interface is not in monitor mode');
    }
    if (capture.fresh === false) {
      captureProblems.push('no fresh packets'
        + (capture.last_pcap_age_s != null
          ? ` (pcap age ${C.fmtCount(capture.last_pcap_age_s)}s)` : ''));
    }
    if (captureProblems.length) issue('bad', captureProblems.join('; '));
    if (detector.state === 'inactive' || detector.state === 'failed') {
      issue('bad', 'Detector is inactive');
    } else if (Number(detector.backlog_pcaps || 0) > Number(thresholds.detector_backlog_warn)) {
      issue('warn', 'Detector backlog');
    } else if (subState('detector') === 'critical') {
      issue('bad', 'Detector subsystem is critical');
    } else if (subState('detector') === 'degraded') {
      issue('warn', 'Detector is degraded');
    }
    if (sink.blocked === true) issue('bad', 'Outbox is blocked');
    if (Number(sink.dead || 0) > 0) issue('bad', `${sink.dead} dead deliveries`);
    const freePct = Number(disk.free_pct);
    if (Number.isFinite(freePct) && freePct < Number(thresholds.disk_critical_pct)) {
      issue('bad', `Disk free is ${wyrmNum(disk.free_pct, '%')}`);
    } else if (Number.isFinite(freePct) && freePct < Number(thresholds.disk_warn_pct)) {
      issue('warn', `Disk headroom is ${wyrmNum(disk.free_pct, '%')}`);
    }
    if (data.status === 'critical' || hh.status === 'critical') issue('bad', 'Sensor reports critical');
    if (data.status === 'degraded' || hh.status === 'degraded') issue('warn', 'Sensor reports degraded');
    if (vpnState === 'down' || vpnState === 'disabled') issue('bad', 'VPN is down');
    else if (vpnState === 'configured' || vpnState === 'unverified') {
      known.push('VPN configured; live state appears with the first tunneled connection');
    } else if (vpnState === 'unknown') {
      issue('warn', 'VPN state is unknown');
    }
    if (vpnError) {
      issue(/credential|CREDENTIALS|243/i.test(vpnError) ? 'bad' : 'warn',
        /credential|CREDENTIALS|243/i.test(vpnError)
          ? 'VPN service cannot load its credential' : `VPN service: ${vpnError}`);
    }
    if (fleet.enabled && (fleet.stale || fleet.cache_present === false || fleet.last_error)) {
      issue('warn', 'Fleet config is not verified');
    }
    if (network.mdns && network.mdns.advertising === false) {
      issue('warn', 'Stable LAN name is not advertised');
    }
    if (sink.blocked !== true && Number(sink.oldest_pending_age_s || sink.outbox_oldest_age_s || 0) > Number(thresholds.outbox_oldest_warn_s)) {
      issue('warn', 'Outbox is backing up');
    }
    const retentionDays = Number((((edge.status || {}).config) || {}).retention_days || 0);
    const replayDays = Number(thresholds.outbox_replay_max_days || 0);
    if (retentionDays && replayDays && replayDays > retentionDays) {
      issue('warn', `Outbox replay window (${replayDays}d) exceeds Oculi retention (${retentionDays}d)`);
    }
    const dropPct = Number(capture.drop_pct || 0);
    if (capture.drop_state === 'critical' || dropPct >= Number(thresholds.drop_budget_pct)) {
      issue('bad', `Capture drop budget exceeded (${wyrmNum(capture.drop_pct, '%')})`);
    } else if (capture.drop_state === 'degraded' || dropPct >= Number(thresholds.drop_warn_pct)) {
      issue('warn', `Capture drops are ${wyrmNum(capture.drop_pct, '%')}`);
    }
    for (const name of ['network', 'fleet', 'honeypot', 'mirror', 'vpn_suricata', 'clock']) {
      const state = subState(name);
      if (state === 'critical') issue(name === 'clock' ? 'warn' : 'bad', `${name.replace('_', ' ')} subsystem is critical`);
      else if (state === 'degraded' || state === 'unknown') issue('warn', `${name.replace('_', ' ')} subsystem is ${state}`);
    }
    if (!Object.keys(subsystems).length && !reasonCodes.length) {
      issue('warn', 'Subsystem states unavailable; trust only the reported status');
    }
    if (age > interval * 2 && tone === 'ok') issue('warn', 'Heartbeat is delayed');
  }
  const bits = [];
  if (capture.state) bits.push(`Capture ${capture.state}`);
  if (capture.coverage && capture.coverage.radio_count != null) bits.push(`${capture.coverage.radio_count} radios`);
  if (capture.drop_pct != null) bits.push(`${wyrmNum(capture.drop_pct, '%')} drops`);
  if (sink.pending != null || sink.outbox_pending != null) bits.push(`${sink.pending ?? sink.outbox_pending} pending`);
  if (network.endpoint_name) bits.push(`Endpoint ${network.endpoint_name}`);
  if (network.mdns && network.mdns.advertising === false) bits.push('name not advertised');
  if (fleet.revision) bits.push(`Fleet ${String(fleet.revision).slice(0, 8)}`);
  if (vpnState) bits.push(vpnState === 'configured' ? 'VPN configured, not verified' : `VPN ${vpnState}`);
  return {
    tone, label, issues, reasons, known, age, staleAfter, interval,
    summary: bits.length ? bits.join(' · ') : 'Waiting for sensor detail',
    capture, detector, sink, disk, network, fleet, vpn, vpnState, vpnError, honey,
    thresholds, subsystems, reasonCodes, event, data, hh,
  };
}
function wyrmLane(id, label, tone, summary, spark, href) {
  const series = Array.isArray(spark) ? spark.map(Number).filter(Number.isFinite) : [];
  // Only draw a trend when the series is this lane's own metric.
  const chart = series.length >= 2
    ? `<span class="wyrm-lane-spark">${C.sparkline(series, tone === 'bad' ? 'var(--crit)' : tone === 'warn' ? 'var(--warn)' : 'var(--primary)')}</span>`
    : '';
  return `<a class="wyrm-lane ${WYRM_TONE[tone] || 'unknown'}${chart ? '' : ' no-spark'}" href="${href}">
    <span class="wyrm-lane-dot" aria-hidden="true"></span>
    <span class="wyrm-lane-main"><b>${C.esc(label)}</b><span>${C.esc(summary)}</span></span>
    ${chart}
    <span class="wyrm-lane-open">Open</span>
  </a>`;
}
function edgeSection(state) {
  const edge = state.wyrm || {};
  const res = edge.alerts || {};
  const agg = res.aggregations || {};
  const status = edge.status || {};
  const hits = res.hits || [];
  const sources = (status.sources || []).filter((s) => String(s.source || '').startsWith('wyrm'));
  const B_ = (name) => B(agg[name]);
  const verdict = wyrmVerdict(edge);
  const groups = wyrmGroupAlerts(hits);
  const latest = groups.slice(0, 6);
  const health = sources.find((s) => s.source === 'wyrm-health');
  const sourceCount = (name) => {
    const hit = B_('by_source').find((b) => b.key === name);
    return hit ? hit.count : 0;
  };
  const bssids = B_('bssids');
  const vpnEvents = B_('vpn_events');
  const honey = B_('honeypot_outcomes');
  const rf = B_('rf_events');
  const signatures = B_('signatures');
  const severity = B_('severity');
  const network = edge.network || null;
  const networkAgg = (network && network.aggregations) || {};
  const networkTypes = (networkAgg.by_type && networkAgg.by_type.buckets) || [];
  const networkProto = (networkAgg.app_proto && networkAgg.app_proto.buckets) || [];
  const networkTotal = Number((network && network.total) || 0);
  const deviceHits = ((edge.devices || {}).hits) || [];
  const deviceAgg = (edge.devices || {}).aggregations || {};
  const deviceTotal = (deviceAgg.unique && deviceAgg.unique.value) || 0;
  const devicesLoading = !edge.devices;
  const seenMacs = new Set();
  const devices = deviceHits.filter((ev) => {
    const mac = ((ev.data || {}).device || {}).mac;
    if (!mac || seenMacs.has(mac)) return false;
    seenMacs.add(mac);
    return true;
  });
  const sensorMap = new Map();
  for (const source of sources) {
    const key = source.sensor_id || source.host || 'sensor';
    const item = sensorMap.get(key) || {
      id: key, sources: 0, stale: false, last: null, host: source.host || '',
    };
    item.sources += 1;
    item.stale = item.stale || !!source.stale;
    if (!item.last || String(source.last) > String(item.last)) item.last = source.last;
    sensorMap.set(key, item);
  }
  const sensors = [...sensorMap.values()];
  const liveSensors = sensors.filter((s) => !s.stale).length;
  const sub = (name) => (verdict.subsystems[name] || {}).state || '';
  const wirelessTone = sub('capture') === 'critical' || sub('detector') === 'critical' ? 'bad'
    : groups.filter((g) => g.kind === 'WIDS' || g.kind === 'RF').length
      || sub('capture') === 'degraded' || sub('detector') === 'degraded' ? 'warn' : 'ok';
  const networkTone = sub('network') === 'critical' ? 'bad'
    : sub('network') === 'degraded' || sub('network') === 'unknown' ? 'warn'
      : !network ? 'unknown' : networkTotal ? 'warn' : 'ok';
  const remoteTone = verdict.vpnState === 'down' || verdict.vpnState === 'disabled' ? 'bad'
    : verdict.vpnState === 'configured' || verdict.vpnState === 'unverified' ? 'warn'
      : verdict.vpnState === 'up' ? 'ok' : 'unknown';
  const fleetTone = sub('sink') === 'critical' || sub('disk') === 'critical' ? 'bad'
    : sub('sink') === 'degraded' || sub('disk') === 'degraded' || sub('fleet') === 'degraded'
      || verdict.fleet.stale || verdict.fleet.cache_present === false ? 'warn' : 'ok';
  const deceptionTone = sub('honeypot') === 'critical' ? 'bad'
    : sub('honeypot') === 'degraded' || sub('honeypot') === 'unknown'
      || (verdict.honey && verdict.honey.state && verdict.honey.state !== 'listening') ? 'warn' : 'ok';
  const deviceTone = deviceTotal ? 'ok' : 'unknown';
  const queueRow = (g) => {
    const linked = (g.caseLinks || [])[0];
    const canAct = Array.isArray(g.eids) && g.eids.length > 0;
    const action = !canAct ? '<span class="table-hint">No alert ids</span>'
      : `${g.openEids.length ? `<button type="button" class="btn" data-edge-ack="${C.esc(g.key)}" data-requires="alert_ack" title="Acknowledge the ${g.openEids.length} unacknowledged alert(s) in this group">Ack ${g.openEids.length}</button>` : '<span class="table-hint">acknowledged</span>'}
         ${linked
    ? `<button type="button" class="btn" data-case-open="${C.esc(linked.id)}" title="Open linked case">Case</button>`
    : `<button type="button" class="btn" data-edge-case="${C.esc(g.key)}" data-requires="case_edit" title="Create a first-class case from this group">Create case</button>`}`;
    return `<tr>
    <td><span class="wyrm-sev ${C.esc(g.severity.toLowerCase())}">${C.esc(g.severity)}</span></td>
    <td><span class="wyrm-kind">${C.esc(g.kind)}</span></td>
    <td class="ti"><b>${C.esc(g.signature)}</b><div class="row-sub mono">${C.esc(g.entity)}</div></td>
    <td class="dim">${C.esc(g.category || '—')}</td>
    <td class="num">${C.esc(String(g.count))}</td>
    <td class="dim">${C.esc(timeAgo(g.last))}</td>
    <td class="wyrm-actions">${action}<a class="btn" href="#/alerts">Open</a></td>
  </tr>`;
  };
  const queueRows = latest.map(queueRow).join('') || `<tr><td colspan="7" class="empty">No edge alert groups in this window. This is not a clean bill of health; check the System tab.</td></tr>`;
  const allQueueRows = groups.map(queueRow).join('') || `<tr><td colspan="7" class="empty">No edge alert groups in this window.</td></tr>`;
  const sigRows = signatures.length ? signatures.map((sig) => {
    const matching = hits.filter((ev) => (((ev.data || {}).alert || {}).signature === sig.key));
    const alert = ((matching[0] || {}).data || {}).alert || {};
    const last = matching.map((ev) => ev.timestamp).filter(Boolean).sort().pop();
    const label = wyrmSev(alert);
    return `<tr class="pivot" tabindex="0" data-pivot-field="data.alert.signature" data-pivot-value="${C.esc(sig.key)}">
      <td><span class="wyrm-sev ${C.esc(label.toLowerCase())}">${C.esc(label)}</span></td>
      <td>${C.esc(sig.key)}</td><td class="dim">${C.esc(alert.category || 'not reported')}</td>
      <td class="dim">${C.esc(last ? timeAgo(last) : 'not reported')}</td>
      <td class="num">${C.esc(C.fmtCount(sig.count))}</td></tr>`;
  }).join('') : '<tr><td colspan="5" class="empty">No wireless signatures in this window. Wireless alerts may simply not have fired; this is not proof the sensor is healthy.</td></tr>';
  const deviceLabels = state.deviceLabels || {};
  // Sensors and APs are infrastructure, not client devices.
  const INFRA_KINDS = new Set(['ap', 'router', 'sensor', 'gateway', 'switch']);
  const isInfra = (ev) => INFRA_KINDS.has(
    String((((ev.data || {}).device || {}).kind) || '').toLowerCase());
  const infrastructure = devices.filter(isInfra);
  const clients = devices.filter((ev) => !isInfra(ev));
  const KIND_LABELS = { ap: 'Access point', router: 'Router', sensor: 'Sensor', phone: 'Phone', laptop: 'Laptop', tablet: 'Tablet', tv: 'TV', iot: 'IoT', printer: 'Printer', camera: 'Camera', speaker: 'Speaker', gateway: 'Gateway', switch: 'Switch' };
  const kindLabel = (kind) => {
    const key = String(kind || '').toLowerCase();
    if (!key) return 'not reported';
    return KIND_LABELS[key] || key[0].toUpperCase() + key.slice(1);
  };
  const deviceRowsFor = (list) => list.map((ev) => {
    const d = (ev.data || {}).device || {};
    const lab = deviceLabels[String(d.mac || '').toLowerCase()] || null;
    const attrs = [
      ['mac', d.mac], ['ip', d.ip], ['host', d.hostname], ['kind', d.kind],
      ['vendor', d.vendor], ['ssid', d.ssid || (d.ssids || []).join(', ')],
      ['state', d.state], ['iface', d.interface], ['last', d.last_seen],
    ].map(([key, value]) => `data-device-${key}="${C.esc(String(value || ''))}"`).join(' ');
    return `<tr class="device-row" tabindex="0" data-device="1" ${attrs} title="Open device details"><td><span class="mono">${C.esc(d.mac || '')}</span> ${lab ? `<span class="cst ${lab.allow ? 'st-ack' : 'st-open'}">${C.esc(lab.label || (lab.allow ? 'known' : 'tagged'))}</span>` : '<span class="cst plain">unlabelled</span>'}</td><td class="mono dim">${C.esc(d.ip || 'not reported')}</td><td>${C.esc(d.hostname || 'not reported')}</td><td>${C.esc(kindLabel(d.kind))}</td><td class="dim" title="${C.esc(d.vendor || '')}">${C.esc(d.vendor || 'not reported')}</td><td>${C.esc(d.ssid || (d.ssids || []).join(', ') || 'not reported')}</td><td class="dim">${C.esc(timeAgo(d.last_seen))}</td><td class="num">${C.esc(C.fmtCount(((d.counters || {}).frames) || 0))}</td></tr>`;
  }).join('');
  const peerRows = groups.filter((g) => g.kind === 'HONEY').slice(0, 10).map((g) => `<tr><td class="mono">${C.esc(g.entity)}</td><td>${C.esc(g.signature)}</td><td class="num">${C.esc(C.fmtCount(g.count))}</td><td class="dim">${C.esc(timeAgo(g.last))}</td></tr>`).join('') || '<tr><td colspan="4" class="empty">No honeypot peers in this window.</td></tr>';
  const healthRows = sensors.length ? sensors.map((sensor) => `<tr>
    <td><span class="sysdot ${sensor.stale ? 'stale' : 'live'}"></span>${C.esc(sensor.id)}</td>
    <td class="dim">${C.esc(sensor.host || '—')}</td>
    <td class="num">${C.esc(C.fmtCount(sensor.sources))}</td>
    <td class="dim">${C.esc(timeAgo(sensor.last))}</td>
    <td>${C.statusPill(sensor.stale ? 'warn' : 'ok', sensor.stale ? 'stale' : 'live')}</td>
  </tr>`).join('') : '<tr><td colspan="5" class="empty">No Wyrmwood source health</td></tr>';
  const THRESHOLD_UNITS = { drop_warn_pct: '%', drop_budget_pct: '%', disk_warn_pct: '%', disk_critical_pct: '%', outbox_oldest_warn_s: 's', vpn_handshake_warn_s: 's', honeypot_stale_after_s: 's', heartbeat_interval_s: 's', stale_after_seconds: 's', outbox_replay_max_days: 'd' };
  const SUB_ORDER = { critical: 0, degraded: 1, unknown: 2, ok: 3 };
  const subEntries = Object.entries(verdict.subsystems).sort((a, b) =>
    ((SUB_ORDER[((a[1] || {}).state)] ?? 4) - (SUB_ORDER[((b[1] || {}).state)] ?? 4))
    || a[0].localeCompare(b[0]));
  const thresholdRows = Object.entries(verdict.thresholds)
    .map(([name, value]) => [name.replace(/_/g, ' '), value, { unit: THRESHOLD_UNITS[name] || '' }]);
  const attention = verdict.issues.length;
  const diag = verdict.event ? `
    <div class="wyrm-diag-summary">
      ${C.statusPill(verdict.tone, verdict.label)}
      <span class="dim">Heartbeat ${C.esc(timeAgo(verdict.event.timestamp))} · stale after ${C.esc(fmtDuration(verdict.staleAfter))} · ${attention ? `${attention} item${attention === 1 ? '' : 's'} need attention` : 'nothing needs attention'}</span>
    </div>
    <div class="wyrm-diag-grid">
    <div><h4>Capture & detector</h4><div class="kv">${C.kvRows([
      ['Capture', verdict.capture.state, { state: true }],
      ['Monitor mode', verdict.capture.monitor],
      ['Channel', verdict.capture.channel],
      ['PCAP age', verdict.capture.last_pcap_age_s, { unit: 's' }],
      ['Drops', verdict.capture.drop_pct, { unit: '%' }],
      ['Coverage', verdict.capture.coverage && verdict.capture.coverage.radio_count != null ? `${C.fmtCount(verdict.capture.coverage.radio_count)} radios` : null],
      ['Detector', verdict.detector.state, { state: true }],
      ['Backlog', verdict.detector.backlog_pcaps],
      ['Frames 1h', verdict.detector.frames_processed_1h],
      ['Devices tracked', verdict.detector.devices_tracked],
    ])}</div></div>
    <div><h4>Delivery & fleet</h4><div class="kv">${C.kvRows([
      ['Outbox pending', verdict.sink.pending ?? verdict.sink.outbox_pending],
      ['Oldest pending', verdict.sink.oldest_pending_age_s ?? verdict.sink.outbox_oldest_age_s, { unit: 's' }],
      ['Blocked', verdict.sink.blocked],
      ['Dead', verdict.sink.dead],
      ['Dropped', verdict.sink.dropped_total],
      ['Disk free', verdict.disk.free_pct, { unit: '%' }],
      ['Fleet enabled', verdict.fleet.enabled],
      ['Fleet stale', verdict.fleet.stale],
      ['Fleet cache', verdict.fleet.cache_present],
      ['Fleet revision', verdict.fleet.revision ? `<span class="mono" title="${C.esc(String(verdict.fleet.revision))}">${C.esc(String(verdict.fleet.revision).slice(0, 12))}</span>` : null, { html: true }],
    ])}</div></div>
    <div><h4>Endpoint & remote access</h4><div class="kv">${C.kvRows([
      ['Endpoint', verdict.network.endpoint_name],
      ['Mode', verdict.network.endpoint_mode],
      ['mDNS backend', verdict.network.mdns && verdict.network.mdns.backend],
      ['mDNS advertising', verdict.network.mdns && verdict.network.mdns.advertising],
      ['Firewall matches LAN', verdict.network.firewall_matches_lan],
      ['VPN state', verdict.vpnState === 'configured' ? 'configured, not verified' : verdict.vpnState],
      ['VPN provider', verdict.vpn.provider],
      ['VPN peers', verdict.vpn.connected_peer_count ?? verdict.vpn.peer_count],
      ['Honeypot', verdict.honey && verdict.honey.state, { state: true }],
      ['Mirror', verdict.hh.mirror && verdict.hh.mirror.enabled],
    ])}</div></div>
    <div><h4>Subsystems</h4><div class="kv">${subEntries.map(([name, entry]) => `<div><span>${C.esc(name.replace(/_/g, ' '))}</span><b>${C.statusPill(((entry || {}).state) || 'unknown')}</b></div>`).join('') || '<div><span>State</span><b>unknown</b></div>'}</div></div>
    <div><h4>Sources by sensor</h4><table class="edgetable"><thead><tr><th scope="col">Sensor</th><th scope="col">Host</th><th scope="col" class="num">Sources</th><th scope="col">Last seen</th><th scope="col">State</th></tr></thead><tbody>${healthRows}</tbody></table></div>
    </div>
    <details class="wyrm-diag"><summary>Thresholds (${thresholdRows.length})</summary><div class="kv">${C.kvRows(thresholdRows)}</div></details>`
    : C.emptyState('No health heartbeat', 'Wyrmwood has not reported health yet, so there is nothing to diagnose. This is missing telemetry, not a clean bill of health.', '<a class="btn" href="#/settings/sensors">Check sensor configuration</a>');
  const tabs = [
    ['overview', 'Overview'], ['alerts', 'Alerts'], ['wireless', 'Wireless'],
    ['network', 'Network'], ['deception', 'Deception'],
    ['devices', 'Devices & VPN'], ['diagnostics', 'System'],
  ];
  const tabBar = tabs.map(([id, label], i) => `<button type="button" class="wyrm-tab${i === 0 ? ' active' : ''}" id="wyrm-tab-${id}" data-wyrm-tab="${id}" role="tab" aria-selected="${i === 0 ? 'true' : 'false'}" aria-controls="wyrm-panel-${id}" tabindex="${i === 0 ? 0 : -1}">${C.esc(label)}</button>`).join('');
  const panel = (id, body, active = false) => `<section id="wyrm-panel-${id}" class="wyrm-tabpanel${active ? ' active' : ''}" data-wyrm-panel="${id}" role="tabpanel" aria-labelledby="wyrm-tab-${id}" tabindex="0"${active ? '' : ' hidden'}>${body}</section>`;
  const overviewBody = `<section class="wyrm-verdict ${verdict.tone}">
      <div class="wyrm-verdict-main"><span class="wyrm-verdict-dot"></span><div><div class="eyebrow">Sensor verdict</div><h2>${C.esc(verdict.label)}</h2><p>${C.esc(verdict.summary)}</p>${verdict.tone === 'ok' ? '<p class="wyrm-verdict-quiet">Nothing needs you right now.</p>' : verdict.tone === 'unknown' ? '<p class="wyrm-verdict-quiet">Missing telemetry is not a clean bill of health.</p>' : ''}</div></div>
      <div class="wyrm-verdict-side"><span>${health && health.sensor_id ? C.esc(health.sensor_id) : 'No sensor id'}</span><span>${verdict.event ? `Heartbeat ${C.esc(timeAgo(verdict.event.timestamp))}` : 'No heartbeat'}</span><button type="button" class="btn" data-wyrm-tab="diagnostics">Why?</button></div>
      ${(() => {
        const listed = [...new Set([...verdict.issues, ...verdict.reasons])];
        if (!listed.length) return '';
        const shown = listed.slice(0, 4).map((r) => `<span>${C.esc(r)}</span>`).join('');
        const more = listed.length > 4 ? `<span class="wyrm-reason-more">+${listed.length - 4} more in System</span>` : '';
        return `<div class="wyrm-reasons">${shown}${more}</div>`;
      })()}
      ${verdict.known.length ? `<div class="wyrm-known">${verdict.known.map((k) => `<span>${C.esc(k)}</span>`).join('')}</div>` : ''}
    </section>
    <section class="wyrm-queue panel">
      <div class="panel-head"><div><div class="eyebrow">Attention queue</div><h3>${groups.length} edge groups</h3></div><div class="panel-action"><a href="#/alerts">Open all alerts</a></div></div>
      ${groups.length
        ? `<table class="edgetable"><thead><tr><th>Severity</th><th>Domain</th><th>Group</th><th>Category</th><th>Count</th><th>Last seen</th><th>Actions</th></tr></thead><tbody>${queueRows}</tbody></table>`
        : '<div class="empty">No edge alert groups in this window. This is not a clean bill of health; check the System tab.</div>'}
    </section>
    <section class="wyrm-lanes">
      ${wyrmLane('wireless', 'Wireless & RF', wirelessTone, `${signatures.length} signatures · ${bssids.length} BSSIDs · ${rf.length} RF observations`, [], '#/alerts')}
      ${wyrmLane('network', 'Network & NSM', networkTone, network ? `${networkTotal} observations · ${networkTypes.map((x) => `${x.key} ${x.count}`).join(' · ') || 'no event mix'}` : 'Non-alert NIDS/NSM telemetry not loaded', (networkAgg.over_time && networkAgg.over_time.buckets || []).map((b) => b.count || 0), '#/events')}
      ${wyrmLane('deception', 'Deception', deceptionTone, `${honey.length} outcomes · ${verdict.honey && verdict.honey.state ? `listener ${verdict.honey.state}` : 'listener unknown'}`, [], '#/events')}
      ${wyrmLane('remote', 'Remote access', remoteTone, `${verdict.vpnState === 'configured' ? 'configured, not verified' : (verdict.vpnState || 'unknown')} · ${verdict.network.endpoint_name || 'no endpoint'} · ${verdict.network.mdns && verdict.network.mdns.advertising ? 'name advertised' : 'name not advertised'}`, [], '#/wyrmwood')}
      ${wyrmLane('fleet', 'Delivery & fleet', fleetTone, `${verdict.fleet.enabled ? 'config enabled' : 'config disabled'} · ${C.fmtCount(verdict.sink.pending ?? verdict.sink.outbox_pending ?? 0)} pending · ${C.fmtCount(verdict.sink.dropped_total ?? 0)} dropped`, [], '#/settings/sensors')}
      ${wyrmLane('devices', 'Devices', deviceTone, `${C.fmtCount(deviceTotal)} tracked · ${C.fmtCount(devices.length)} in recent sample`, [], '#/events')}
    </section>`;
  const alertsBody = `<div class="panel"><div class="panel-head"><div><div class="eyebrow">Edge alerts</div><h3>${groups.length} grouped alerts</h3></div><div class="panel-action"><a href="#/alerts">Open global alerts</a></div></div><table class="edgetable"><thead><tr><th>Severity</th><th>Domain</th><th>Group</th><th>Category</th><th>Count</th><th>Last seen</th><th>Actions</th></tr></thead><tbody>${allQueueRows}</tbody></table><div class="mnote">This is an edge-filtered view of the existing alert search. Ack applies to the group's unacknowledged member alerts. Create case links the group's alert ids to a first-class case; an existing case link opens it.</div></div>`;
  const wirelessBody = `<div class="grid">${C.panel('Wireless signatures', `<table class="edgetable"><thead><tr><th scope="col">Severity</th><th scope="col">Signature</th><th scope="col">Category</th><th scope="col">Last seen</th><th scope="col" class="num">Count</th></tr></thead><tbody>${sigRows}</tbody></table>`, '', '<a href="#/alerts">Open alerts</a>')}${C.panel('BSSID targets', C.bars(bssids), '', '<span class="table-hint">top 10 · events</span>')}</div><div class="grid">${rf.length ? C.panel('RF observations', C.bars(rf), '', '<span class="table-hint">jamming and visibility</span>') : ''}</div>${rf.length ? '' : '<div class="mnote">No RF observations: no monitor-mode sensor is reporting wyrm-rf events. The other wireless panels are unaffected.</div>'}`;
  const networkBody = network ? `<div class="grid">${C.panel('Network event mix', C.bars(networkTypes), '', '<a href="#/hunting">Hunt network events</a>')}${C.panel('Application protocols', C.bars(networkProto))}</div><div class="grid">${C.panel('NIDS / NSM volume', C.histStacked((networkAgg.over_time && networkAgg.over_time.buckets) || []), '', '<a href="#/alerts">Open edge alerts</a>')}</div>` : C.panel('Network & NSM', C.emptyState('No network telemetry yet', 'Non-alert NIDS/NSM events have not arrived from the sensor. You can still query flows directly while you wait.', '<a class="btn" href="#/hunting">Open hunt</a>'));
  const deceptionBody = `<div class="grid">${C.panel('Honeypot listener', `<div class="kv">${C.kvRows([
    ['State', verdict.honey && verdict.honey.state, { state: true }],
    ['Listeners', (() => {
      const v = verdict.honey && verdict.honey.listeners;
      if (Array.isArray(v)) {
        return v.map((l) => `${(l && (l.service || l.name)) || 'listener'}${l && l.port ? ' :' + l.port : ''}${l && l.status ? ' ' + l.status : ''}`).join(' · ') || 'none';
      }
      return (v && typeof v === 'object') ? (Object.keys(v).join(' · ') || 'none') : v;
    })()],
    ['Connections', verdict.honey && verdict.honey.connections],
    ['Last error', verdict.honey && verdict.honey.last_error],
  ])}</div>`)}${C.panel('Honeypot outcomes', honey.length ? C.bars(honey) : C.emptyState('No honeypot outcomes yet', 'Outcomes appear when the listener records a connection. An idle listener is normal on a quiet network.', '<a class="btn" href="#/events">Open events</a>'))}</div><div class="panel"><div class="panel-head"><div><div class="eyebrow">Deception contacts</div><h3>Honeypot peers</h3></div><div class="panel-action"><a href="#/events">Open events</a></div></div><table class="edgetable"><thead><tr><th scope="col">Peer</th><th scope="col">Event</th><th scope="col" class="num">Count</th><th scope="col">When</th></tr></thead><tbody>${peerRows}</tbody></table></div>`;
  const remoteBody = `<div class="grid">${C.panel('Remote access state', `<div class="kv">${C.kvRows([
    ['State', verdict.vpnState === 'configured' ? 'configured, not verified' : (verdict.vpnState || 'unknown')],
    ['Provider', verdict.vpn.provider],
    ...(verdict.vpnError ? [['Error', verdict.vpnError]] : []),
    ['Connected peers', verdict.vpn.connected_peer_count ?? verdict.vpn.peer_count],
    ['Endpoint', verdict.network.endpoint_name],
    ['mDNS', verdict.network.mdns && verdict.network.mdns.advertising ? 'advertising' : 'not advertising'],
    ['Firewall', verdict.network.firewall_matches_lan === false ? 'LAN mismatch' : verdict.network.firewall],
  ])}</div><div class="mnote">Configured is not verified up: StrongSwan reports a configured state until a live SA is observed. Verify VPN now beside the profiles asks Wyrmwood for liveness; a missing endpoint is reported honestly.</div>`)}${C.panel('VPN event mix', C.bars(vpnEvents))}</div>`;
  const dead = Number(verdict.sink.dead || 0);
  const blocked = verdict.sink.blocked;
  const deliveryProblems = [];
  if (blocked === true) deliveryProblems.push('outbox is blocked');
  if (dead) deliveryProblems.push(`${C.fmtCount(dead)} dead deliveries`);
  const deliveryBody = `${deliveryProblems.length ? C.callout('bad', 'Delivery needs attention', deliveryProblems.join(' · ') + '. Events are queued on the sensor until this clears.') : ''}<div class="grid">${C.panel('Ingest delivery', `<div class="kv">${C.kvRows([
    ['Pending', verdict.sink.pending ?? verdict.sink.outbox_pending],
    ['Oldest pending', verdict.sink.oldest_pending_age_s ?? verdict.sink.outbox_oldest_age_s, { unit: 's' }],
    ['Dead', dead ? C.statusPill('bad', `${C.fmtCount(dead)} dead`) : 0, dead ? { html: true } : {}],
    ['Blocked', blocked == null ? null : C.statusPill(blocked ? 'bad' : 'ok', blocked ? 'blocked' : 'clear'), blocked == null ? {} : { html: true }],
    ['Dropped', verdict.sink.dropped_total],
  ])}</div>`)}${C.panel('Config verification', `<div class="kv">${C.kvRows([
    ['Enabled', verdict.fleet.enabled],
    ['Cache present', verdict.fleet.cache_present],
    ['Stale', verdict.fleet.stale == null ? null : C.statusPill(verdict.fleet.stale ? 'warn' : 'ok', verdict.fleet.stale ? 'stale' : 'fresh'), verdict.fleet.stale == null ? {} : { html: true }],
    ['Revision', verdict.fleet.revision ? `<span class="mono" title="${C.esc(String(verdict.fleet.revision))}">${C.esc(String(verdict.fleet.revision).slice(0, 12))}</span>` : null, { html: true }],
    ['Disk free', verdict.disk.free_pct, { unit: '%' }],
  ])}</div>`)}</div>`;
  const deviceTable = (list, emptyText) => `<div class="device-scroll"><table class="edgetable"><thead><tr><th scope="col">MAC</th><th scope="col">IP</th><th scope="col">Host</th><th scope="col">Kind</th><th scope="col">Vendor</th><th scope="col">SSID</th><th scope="col">Last seen</th><th scope="col" class="num">Frames</th></tr></thead><tbody>${deviceRowsFor(list) || `<tr><td colspan="8" class="empty">${emptyText}</td></tr>`}</tbody></table></div>`;
  const inventoryPanel = (scope, eyebrow, title, list, emptyText) => `<div class="panel" data-device-panel="${scope}" data-default-collapsed="1"><div class="panel-head"><div><div class="eyebrow">${eyebrow}</div><h3>${title}</h3></div><div class="panel-action"><span class="table-hint">${C.fmtCount(list.length)} shown</span><button type="button" class="btn" data-device-export="${scope}">Export CSV</button></div></div>${deviceTable(list, emptyText)}</div>`;
  const devicesBody = `${vpnPanel(state)}${remoteBody}${inventoryPanel('clients', 'Client devices', 'Endpoints &amp; clients', clients, devicesLoading ? 'Loading the device inventory…' : 'No client devices observed yet.')}${inventoryPanel('infrastructure', 'Sensor infrastructure', 'Access points &amp; sensors', infrastructure, devicesLoading ? 'Loading the device inventory…' : 'No access points or sensors observed yet.')}<div class="mnote">Wireless observations and LAN neighbours are merged. Only stable device rows are shown; randomized per-MAC rows are hidden in this console. Open a row for details, labels and enforcement.</div>`;
  const diagnosticsBody = `${deliveryBody}<div class="panel">${diag}</div>`;
  return `<div class="wyrm-console">
    <nav class="wyrm-tabs" role="tablist" aria-label="Wyrmwood sections">${tabBar}</nav>
    ${panel('overview', overviewBody, true)}
    ${panel('alerts', alertsBody)}
    ${panel('wireless', wirelessBody)}
    ${panel('network', networkBody)}
    ${panel('deception', deceptionBody)}
    ${panel('devices', devicesBody)}
    ${panel('diagnostics', diagnosticsBody)}
  </div>`;

}


export function renderWyrmwood(state) {
  const edge = state.wyrm || {};
  const sensor = ((edge.health || {}).data || {}).sensor_id
    || ((edge.status || {}).sources || []).find((s) => s.sensor_id)?.sensor_id
    || 'sensor';
  const head = C.pagehead(
    'Wyrmwood',
    'Edge operations',
    '',
    `<span class="table-hint mono">${C.esc(sensor)}</span><a class="btn" href="#/network">Network map</a><a class="btn" href="#/hunting">Hunt edge events</a>`);
  if (edge.error) {
    return head + C.callout('bad', 'Wyrmwood telemetry could not be loaded',
      C.esc(edge.error));
  }
  if (!edge.alerts) {
    return head + C.loading('Loading Wyrmwood telemetry…');
  }
  return head + `<div class="wyrm-page">${edgeSection(state)}</div>`;
}

export function renderSiem(state, res, geo) {
  if (!res) {
    const title = /unreachable/i.test(state.error || '')
      ? 'Oculi server is unreachable'
      : 'Overview could not be loaded';
    return C.pagehead('Security operations', 'Security overview')
      + (state.error ? C.callout('bad', title, C.esc(state.error)) : C.loading('Loading the security overview…'));
  }
  const agg = (res && res.aggregations) || {};
  const total = (res && res.total) || 0;
  const totalLabel = res && res.total_capped ? '10,000+' : total;
  const hits = (res && res.hits) || [];
  const hist = B(agg.over_time);
  let types = B(agg.types);
  if (!types.length && hist.length) {
    const totals = new Map();
    hist.forEach((bucket) => {
      Object.entries(bucket.series || {}).forEach(([key, count]) => {
        totals.set(key, (totals.get(key) || 0) + (Number(count) || 0));
      });
    });
    types = [...totals.entries()]
      .map(([key, count]) => ({ key, count }))
      .sort((a, b) => b.count - a.count);
  }
  const alerts = (types.find((t) => t.key === 'alert') || {}).count || 0;
  const cmp = state.compare || null;
  const deltaFor = (current, baseline, tone) => {
    if (!cmp || baseline == null) return undefined;
    if (baseline < 30) {
      return { reliable: false, text: 'too few yesterday to compare', direction: 'flat' };
    }
    const pct = Math.round(((current - baseline) / Math.max(1, baseline)) * 100);
    return { reliable: true, tone, direction: pct > 0 ? 'up' : pct < 0 ? 'down' : 'flat',
      text: `${pct > 0 ? '+' : ''}${pct}% ${cmp.label}` };
  };
  const countries = B(agg.countries); const cmap = Object.create(null); countries.forEach((c) => (cmap[c.key] = c.count));
  const countriesDst = B(agg.countries_dst); const cmapDst = Object.create(null); countriesDst.forEach((c) => (cmapDst[c.key] = c.count));
  const hasGeo = countries.length > 0 || countriesDst.length > 0;
  const filtered = !!(state.eventType || state.q);
  const sources = B(agg[filtered ? 'collectors' : 'sources']);
  const sampledSources = (agg.src_card || {}).sampled || (agg.collectors_card || {}).sampled;
  const sampledCountries = (agg.countries || {}).sampled || (agg.countries_dst || {}).sampled;
  const srcCount = filtered ? V(agg.collectors_card) : V(agg.src_card), hostCount = V(agg.hosts_card);
  const { page, pageSize } = state, pages = Math.max(1, Math.ceil(total / pageSize));
  const s = page * pageSize + 1, e = Math.min(total, (page + 1) * pageSize);

  const sortKey = state.sort && state.sort.key === 'timestamp' ? 'ts' : (state.sort && state.sort.key);
  const arrow = (k) => sortKey === k ? (state.sort.dir < 0 ? '▾' : '▴') : '';
  const sorted = (k) => sortKey === k
    ? ` class="sorted" aria-sort="${state.sort.dir < 0 ? 'descending' : 'ascending'}"` : '';
  const rows = hits.map((ev, i) => {
    const exact = ev.timestamp ? new Date(ev.timestamp).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'medium' }) : '';
    const ts = ev.timestamp ? timeAgo(ev.timestamp) : '';
    const sm = summarizeEvent(ev, { mask: true });
    // The collector repeats the event type for most sources; show it once.
    const collector = ev.source && ev.source !== ev.event_type
      ? C.esc(ev.source) : '<span class="dim">·</span>';
    return `<tr data-idx="${i}" tabindex="0" title="Open event details"><td class="dim nowrap" title="${C.esc(exact)}">${C.esc(ts)}</td><td><span class="et ${C.esc(ev.event_type)}">${C.esc(ev.event_type)}</span></td><td class="dim">${collector}</td><td class="dim">${C.esc(ev.host || '')}</td><td class="ti"><span class="summary-primary" title="${C.esc(sm)}">${C.esc(sm)}</span></td></tr>`;
  }).join('') || `<tr><td colspan="5" class="empty">No events in this window.</td></tr>`;

  const pills = types.map((t) => `<span class="pill${state.eventType === t.key ? ' on' : ''}" role="button" tabindex="0" aria-pressed="${state.eventType === t.key}" data-type="${C.esc(t.key)}">${C.esc(t.key)} ${t.count}</span>`).join('');

  const rangeLabel = ({ today: 'today', all: 'all retained', '1h': 'last hour', '24h': 'last 24 hours', '7d': 'last 7 days', '30d': 'last 30 days' })[state.range] || 'selected range';
  const updated = state.lastUpdated
    ? new Date(state.lastUpdated).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
    : '';
  const eventSpark = hist.map((b) => b.count || 0);
  const alertSpark = hist.map((b) => (b.series && b.series.alert) || 0);
  return `
    ${C.pagehead('Security operations', 'Security overview', '', `<span class="table-hint" title="Last successful refresh">Updated ${C.esc(updated || 'not yet')}</span><a class="btn" href="#/events">Open event explorer</a><a class="btn" href="#/alerts">Review alerts</a>`)}
    ${state.error || state.refreshError ? C.callout('warn', 'Live data may be stale', C.esc(state.error || state.refreshError)) : ''}
    ${state.searching ? '<div class="searching" role="status"><span class="spin"></span>Searching…</div>' : ''}
    <div class="kpis">
      ${C.stat('Events', totalLabel, { accent: true, href: '#/events', sub: rangeLabel, delta: deltaFor(total, cmp && cmp.events, ''), spark: eventSpark, sparkColor: 'var(--primary)' })}
      ${C.stat('Alerts', alerts, { cls: 'crit', href: '#/alerts', delta: deltaFor(alerts, cmp && cmp.alerts, 'bad-up'), spark: alertSpark, sparkColor: 'var(--crit)' })}
      ${C.stat('Sources', srcCount, { href: '#/network', sub: sampledSources ? 'sampled recent' : (filtered ? 'collectors in filter' : 'unique IPs') })}
      ${C.stat('Hosts', hostCount, { href: '#/network', sub: (agg.hosts_card || {}).sampled ? 'sampled recent' : 'reporting' })}
    </div>
    ${C.sampleNote(agg)}
    ${total === 0 && !filtered ? C.callout('warn', 'No events yet',
      'Nothing has been ingested in this window. To explore the console with sample data without touching this database, run <span class="mono">oculi demo</span> on the server and open the URL it prints.') : ''}
    <div class="grid">
      ${C.panel('Events over time', C.histStacked(hist), '', '<a href="#/events">View events</a>')}
      ${C.panel('Event types', C.bars(types), '', '<a href="#/events">Filter events</a>')}
      ${C.panel(filtered ? 'Top collectors' : 'Top ' + String(state.groupField || 'data.src_ip').replace(/^data\./, '').replace(/_/g, ' '), C.pivotBars(sources, filtered ? 'source' : (state.groupField || 'data.src_ip')) + `${filtered ? '<div class="mnote">Source-IP grouping is paused while a type/search filter is active.</div>' : sampledSources ? '<div class="mnote">Source IPs are sampled from the most recent 10,000 events.</div>' : ''}`, '', '<a href="#/hunting">Hunt a field</a>')}
    </div>
    ${hasGeo ? `<section class="panel map-panel">
      <div class="panel-head"><h2>Attack origins: world map</h2><div class="panel-controls"><div class="panel-action"><span class="table-hint">${sampledCountries ? 'sampled recent' : 'source and destination'} countries</span></div></div></div>
      ${C.worldMap(geo || [], cmap, cmapDst)}
    </section>` : C.panel('Attack origins: world map',
      C.emptyState('No public geolocation in this window',
        'Only public IPs have a country; LAN addresses do not. Widen the range or check GeoIP enrichment.',
        '<a class="btn" href="#/events">Open event explorer</a>'),
      '', '<span class="table-hint">no data</span>')}
    <div class="panel panel-flush">
      <div class="panel-head"><h2>Latest events</h2><div class="panel-action"><a href="#/events">Open event explorer</a></div></div>
      <div class="pills">${pills}</div>
      <table><thead><tr>
        <th data-k="ts"${sorted('ts')}>Time<span class="ar">${arrow('ts')}</span></th>
        <th data-k="event_type"${sorted('event_type')}>Type<span class="ar">${arrow('event_type')}</span></th>
        <th data-k="source"${sorted('source')}>Collector<span class="ar">${arrow('source')}</span></th>
        <th data-k="host"${sorted('host')}>Host<span class="ar">${arrow('host')}</span></th><th>Description</th>
      </tr></thead><tbody>${rows}</tbody></table>
      <div class="count"><span class="pager"><button class="pg" data-pg="-1" aria-label="Previous page" ${page <= 0 ? 'disabled' : ''}>${C.icon('chevron-left')}</button> ${total ? `${s}–${e} of ${res && res.total_capped ? '10,000+' : total}` : '0'} <button class="pg" data-pg="1" aria-label="Next page" ${page >= pages - 1 ? 'disabled' : ''}>${C.icon('chevron-right')}</button></span></div>
    </div>`;
}
