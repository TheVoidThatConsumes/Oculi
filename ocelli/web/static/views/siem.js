// views/siem.js — renders from SERVER aggregations (/api/search), not client grouping
import * as C from '../components.js';
import { summarizeEvent } from '../lib/format.js';
const B = (a) => (a && a.buckets) || [];
const V = (a) => (a && a.value) || 0;

const WYRM_LEVELS = { 1: 'CRITICAL', 2: 'HIGH', 3: 'MEDIUM', 4: 'LOW', 5: 'INFO' };
const WYRM_TONE = { ok: 'ok', warn: 'warn', bad: 'bad', unknown: 'unknown' };

function wyrmSev(alert) {
  if (!alert) return 'INFO';
  return alert.severity_label || WYRM_LEVELS[alert.severity] || 'INFO';
}
function wyrmAge(value) {
  if (!value) return 'never';
  const ms = Date.now() - new Date(value).getTime();
  if (!Number.isFinite(ms) || ms < 0) return 'now';
  const sec = Math.round(ms / 1000);
  if (sec < 60) return `${sec}s ago`;
  if (sec < 3600) return `${Math.round(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.round(sec / 3600)}h ago`;
  return `${Math.round(sec / 86400)}d ago`;
}
function wyrmNum(value, suffix = '') {
  if (value === null || value === undefined || value === '') return '—';
  const number = Number(value);
  return Number.isFinite(number) ? `${number}${suffix}` : String(value);
}
function wyrmKind(source, data = {}) {
  if (data.honeypot) return 'HONEY';
  if (data.vpn) return 'VPN';
  if (data.rf) return 'RF';
  if (String(source || '').includes('nids') || String(source || '').includes('nsm')) return 'NIDS';
  return 'WIDS';
}
function wyrmGroupAlerts(hits) {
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
      kind: wyrmKind(ev.source, d), signature, entity, source: ev.source,
      severity: wyrmSev(a), category: a.category || '', count: 0,
      first: ev.timestamp, last: ev.timestamp, sensor: ev.sensor_id || ev.host,
    };
    item.count += 1;
    if (!item.first || String(ev.timestamp) < String(item.first)) item.first = ev.timestamp;
    if (!item.last || String(ev.timestamp) > String(item.last)) item.last = ev.timestamp;
    const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
    if (rank[wyrmSev(a)] < rank[item.severity]) item.severity = wyrmSev(a);
    groups.set(key, item);
  }
  return [...groups.values()].sort((a, b) => {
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
  const honey = hh.honeypot || {};
  const age = event && event.timestamp
    ? (Date.now() - new Date(event.timestamp).getTime()) / 1000 : null;
  const staleAfter = Number(data.stale_after_seconds || 900);
  const interval = Number(data.heartbeat_interval_s || 60);
  const reasons = Array.isArray(hh.reasons) ? hh.reasons.filter(Boolean) : [];
  const issues = [];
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
    issue('unknown', `Heartbeat is ${wyrmAge(event.timestamp)}; counts are last known`);
  } else {
    if (capture.state === 'inactive' || capture.state === 'failed' || capture.monitor === false || capture.fresh === false) {
      issue('bad', `Capture ${capture.state || 'unavailable'}${capture.monitor === false ? '; interface is not in monitor mode' : ''}`);
    }
    if (detector.state === 'inactive' || detector.state === 'failed' || Number(detector.backlog_pcaps || 0) > 10) {
      issue('bad', 'Detector is not keeping up with capture');
    }
    if (sink.blocked === true) issue('bad', 'Outbox is blocked');
    if (Number(sink.dead || 0) > 0) issue('bad', `${sink.dead} dead deliveries`);
    if (Number(disk.free_pct) < 5) issue('bad', `Disk free is ${wyrmNum(disk.free_pct, '%')}`);
    if (data.status === 'critical' || hh.status === 'critical') issue('bad', 'Sensor reports critical');
    if (data.status === 'degraded' || hh.status === 'degraded') issue('warn', 'Sensor reports degraded');
    if (vpn.state === 'down') issue('bad', 'VPN is down');
    else if (vpn.state === 'configured') issue('warn', 'VPN is configured, not verified up');
    if (fleet.enabled && (fleet.stale || fleet.cache_present === false || fleet.last_error)) {
      issue('warn', 'Fleet config is not verified');
    }
    if (network.mdns && network.mdns.advertising === false) {
      issue('warn', 'Stable LAN name is not advertised');
    }
    if (sink.blocked !== true && Number(sink.oldest_pending_age_s || sink.outbox_oldest_age_s || 0) > 300) {
      issue('warn', 'Outbox is backing up');
    }
    if (Number(capture.drop_pct || 0) > 1) issue('warn', `Capture drops are ${wyrmNum(capture.drop_pct, '%')}`);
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
  if (vpn.state) bits.push(`VPN ${vpn.state}`);
  return {
    tone, label, issues, reasons, age, staleAfter, interval,
    summary: bits.length ? bits.join(' · ') : 'Waiting for sensor detail',
    capture, detector, sink, disk, network, fleet, vpn, honey,
    event, data, hh,
  };
}
function wyrmLane(id, label, tone, summary, spark, href) {
  return `<a class="wyrm-lane ${WYRM_TONE[tone] || 'unknown'}" href="${href}">
    <span class="wyrm-lane-dot" aria-hidden="true"></span>
    <span class="wyrm-lane-main"><b>${C.esc(label)}</b><span>${C.esc(summary)}</span></span>
    <span class="wyrm-lane-spark">${C.sparkline(spark && spark.length ? spark : [0], tone === 'bad' ? 'var(--crit)' : tone === 'warn' ? 'var(--warn)' : 'var(--primary)')}</span>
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
  const overTime = B_('over_time').map((b) => b.count || 0);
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
  const wirelessTone = groups.filter((g) => g.kind === 'WIDS' || g.kind === 'RF').length ? 'warn' : 'ok';
  const networkTone = !network ? 'unknown' : networkTotal ? 'warn' : 'ok';
  const remoteTone = verdict.vpn.state === 'down' ? 'bad' : verdict.vpn.state === 'configured' || verdict.vpn.state === 'up' ? 'warn' : 'unknown';
  const fleetTone = verdict.sink.blocked || Number(verdict.sink.dead || 0) ? 'bad'
    : Number(verdict.sink.oldest_pending_age_s || verdict.sink.outbox_oldest_age_s || 0) > 300 ? 'warn'
      : verdict.fleet.stale || verdict.fleet.cache_present === false ? 'warn' : 'ok';
  const deceptionTone = verdict.honey && verdict.honey.state && verdict.honey.state !== 'listening' ? 'bad' : 'ok';
  const deviceTone = deviceTotal ? 'ok' : 'unknown';
  const queueRows = latest.map((g) => `<tr>
    <td><span class="wyrm-sev ${C.esc(g.severity.toLowerCase())}">${C.esc(g.severity)}</span></td>
    <td><span class="wyrm-kind">${C.esc(g.kind)}</span></td>
    <td class="ti"><b>${C.esc(g.signature)}</b><div class="row-sub mono">${C.esc(g.entity)}</div></td>
    <td class="dim">${C.esc(g.category || '—')}</td>
    <td class="num">${C.esc(String(g.count))}</td>
    <td class="dim">${C.esc(wyrmAge(g.last))}</td>
    <td><a class="btn" href="#/alerts">Open</a></td>
  </tr>`).join('') || `<tr><td colspan="7" class="empty">No edge alert groups in this window. This is not a clean bill of health; check Diagnostics.</td></tr>`;
  const healthRows = sensors.length ? sensors.map((sensor) => `<tr>
    <td><span class="sysdot ${sensor.stale ? 'stale' : 'live'}"></span>${C.esc(sensor.id)}</td>
    <td class="dim">${C.esc(sensor.host || '—')}</td>
    <td class="dim">${sensor.sources}</td>
    <td class="dim">${C.esc(wyrmAge(sensor.last))}</td>
    <td><span class="badge ${sensor.stale ? 's-CRITICAL' : 's-LOW'}">${sensor.stale ? 'stale' : 'live'}</span></td>
  </tr>`).join('') : '<tr><td colspan="5" class="empty">No Wyrmwood source health</td></tr>';
  const diag = verdict.event ? `<div class="wyrm-diag-grid">
    <div><h4>Capture & detector</h4><div class="kv">
      ${[['Capture', verdict.capture.state], ['Monitor', verdict.capture.monitor], ['Channel', verdict.capture.channel], ['PCAP age', verdict.capture.last_pcap_age_s == null ? null : `${verdict.capture.last_pcap_age_s}s`], ['Drops', verdict.capture.drop_pct == null ? null : `${verdict.capture.drop_pct}%`], ['Coverage', verdict.capture.coverage && verdict.capture.coverage.radio_count != null ? `${verdict.capture.coverage.radio_count} radios` : null], ['Detector', verdict.detector.state], ['Backlog', verdict.detector.backlog_pcaps], ['Frames 1h', verdict.detector.frames_processed_1h], ['Devices tracked', verdict.detector.devices_tracked]].map(([k, v]) => `<div><span>${k}</span><b>${v == null ? '—' : C.esc(String(v))}</b></div>`).join('')}
    </div></div>
    <div><h4>Delivery & fleet</h4><div class="kv">
      ${[['Outbox pending', verdict.sink.pending ?? verdict.sink.outbox_pending], ['Oldest pending', verdict.sink.oldest_pending_age_s ?? verdict.sink.outbox_oldest_age_s], ['Blocked', verdict.sink.blocked], ['Dead', verdict.sink.dead], ['Dropped', verdict.sink.dropped_total], ['Disk free', verdict.disk.free_pct == null ? null : `${verdict.disk.free_pct}%`], ['Fleet enabled', verdict.fleet.enabled], ['Fleet stale', verdict.fleet.stale], ['Fleet cache', verdict.fleet.cache_present], ['Fleet revision', verdict.fleet.revision ? String(verdict.fleet.revision).slice(0, 12) : null]].map(([k, v]) => `<div><span>${k}</span><b>${v == null ? '—' : C.esc(String(v))}</b></div>`).join('')}
    </div></div>
    <div><h4>Endpoint & remote access</h4><div class="kv">
      ${[['Endpoint', verdict.network.endpoint_name], ['Mode', verdict.network.endpoint_mode], ['mDNS backend', verdict.network.mdns && verdict.network.mdns.backend], ['mDNS advertising', verdict.network.mdns && verdict.network.mdns.advertising], ['Firewall matches LAN', verdict.network.firewall_matches_lan], ['VPN state', verdict.vpn.state], ['VPN provider', verdict.vpn.provider], ['VPN peers', verdict.vpn.connected_peer_count ?? verdict.vpn.peer_count], ['Honeypot', verdict.honey && verdict.honey.state], ['Mirror', verdict.hh.mirror && verdict.hh.mirror.enabled]].map(([k, v]) => `<div><span>${k}</span><b>${v == null ? '—' : C.esc(String(v))}</b></div>`).join('')}
    </div></div>
    <div><h4>Sources by sensor</h4><table class="edgetable"><thead><tr><th>Sensor</th><th>Host</th><th>Sources</th><th>Last seen</th><th>State</th></tr></thead><tbody>${healthRows}</tbody></table></div>
  </div>` : '<div class="empty">No health heartbeat yet. Diagnostics are unavailable.</div>';
  return `<div class="wyrm-console">
    <section class="wyrm-verdict ${verdict.tone}">
      <div class="wyrm-verdict-main"><span class="wyrm-verdict-dot"></span><div><div class="eyebrow">Sensor verdict</div><h2>${C.esc(verdict.label)}</h2><p>${C.esc(verdict.summary)}</p></div></div>
      <div class="wyrm-verdict-side"><span>${health && health.sensor_id ? C.esc(health.sensor_id) : 'No sensor id'}</span><span>${verdict.event ? `Heartbeat ${C.esc(wyrmAge(verdict.event.timestamp))}` : 'No heartbeat'}</span></div>
      ${verdict.issues.length || verdict.reasons.length ? `<div class="wyrm-reasons">${[...verdict.issues, ...verdict.reasons].slice(0, 4).map((r) => `<span>${C.esc(r)}</span>`).join('')}</div>` : ''}
    </section>
    <section class="wyrm-queue panel">
      <div class="panel-head"><div><div class="eyebrow">Attention queue</div><h3>${groups.length} edge groups</h3></div><div class="panel-action"><a href="#/alerts">Open all alerts</a></div></div>
      <table class="edgetable"><thead><tr><th>Severity</th><th>Domain</th><th>Group</th><th>Category</th><th>Count</th><th>Last seen</th><th></th></tr></thead><tbody>${queueRows}</tbody></table>
    </section>
    <section class="wyrm-lanes">
      ${wyrmLane('wireless', 'Wireless & RF', wirelessTone, `${signatures.length} signatures · ${bssids.length} BSSIDs · ${rf.length} RF observations`, overTime, '#/alerts')}
      ${wyrmLane('network', 'Network & NSM', networkTone, network ? `${networkTotal} observations · ${networkTypes.map((x) => `${x.key} ${x.count}`).join(' · ') || 'no event mix'}` : 'Non-alert NIDS/NSM telemetry not loaded', (networkAgg.over_time && networkAgg.over_time.buckets || []).map((b) => b.count || 0), '#/events')}
      ${wyrmLane('deception', 'Deception', deceptionTone, `${honey.length} outcomes · ${verdict.honey && verdict.honey.state ? `listener ${verdict.honey.state}` : 'listener unknown'}`, honey.map((x) => x.count), '#/events')}
      ${wyrmLane('remote', 'Remote Access', remoteTone, `${verdict.vpn.state || 'unknown'} · ${verdict.network.endpoint_name || 'no endpoint'} · ${verdict.network.mdns && verdict.network.mdns.advertising ? 'name advertised' : 'name not advertised'}`, vpnEvents.map((x) => x.count), '#/settings/sensors')}
      ${wyrmLane('fleet', 'Fleet & Ingest', fleetTone, `${verdict.fleet.enabled ? 'config enabled' : 'config disabled'} · ${verdict.sink.pending ?? verdict.sink.outbox_pending ?? 0} pending · ${verdict.sink.dropped_total ?? 0} dropped`, overTime, '#/settings/sensors')}
      ${wyrmLane('devices', 'Devices', deviceTone, `${deviceTotal} tracked · ${devices.length} in recent sample`, [deviceTotal || 0], '#/events')}
    </section>
    <details class="wyrm-diag" id="wyrm-diagnostics">
      <summary>Diagnostics <span class="table-hint">Capture, delivery, endpoint, sources</span></summary>
      ${diag}
    </details>
  </div>`;
}

function pivotBars(items, field) {
  if (!items || !items.length) return C.empty('no data');
  const max = Math.max(1, ...items.map((i) => i.count));
  return items.map((i) => `<div class="bar pivot" data-pivot-field="${C.esc(field)}" data-pivot-value="${C.esc(i.key)}" title="Hunt ${C.esc(field)} = ${C.esc(i.key)}">
    <span class="nm">${C.esc(i.key)}</span>
    <span class="tk"><span class="fl" style="width:${Math.round((i.count / max) * 100)}%"></span></span>
    <span class="vl">${i.count}</span>
  </div>`).join('');
}

export function renderWyrmwood(state) {
  const edge = state.wyrm || {};
  const sensor = ((edge.health || {}).data || {}).sensor_id
    || ((edge.status || {}).sources || []).find((s) => s.sensor_id)?.sensor_id
    || 'sensor';
  const head = C.pagehead(
    'Wyrmwood',
    'Edge operations',
    'Wireless, network, deception, remote access, delivery, and fleet state for the local sensor.',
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
      ? 'Ocelli server is unreachable'
      : 'Overview could not be loaded';
    return C.pagehead('Security operations', 'Security overview', 'Live event volume, alert pressure, source geography, and the newest telemetry across the monitored estate.')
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
  const sorted = (k) => sortKey === k ? ' class="sorted"' : '';
  const rows = hits.map((ev, i) => {
    const ts = ev.timestamp ? new Date(ev.timestamp).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'medium' }) : '';
    const sm = summarizeEvent(ev);
    return `<tr data-idx="${i}" tabindex="0" title="Open event details"><td class="dim">${C.esc(ts)}</td><td><span class="et ${C.esc(ev.event_type)}">${C.esc(ev.event_type)}</span></td><td class="dim">${C.esc(ev.source || '')}</td><td class="dim">${C.esc(ev.host || '')}</td><td class="ti"><span class="summary-primary" title="${C.esc(sm)}">${C.esc(sm)}</span></td></tr>`;
  }).join('') || `<tr><td colspan="5" class="empty">no events</td></tr>`;

  const pills = types.map((t) => `<span class="pill${state.eventType === t.key ? ' on' : ''}" data-type="${C.esc(t.key)}">${C.esc(t.key)} ${t.count}</span>`).join('');

  const rangeLabel = ({ today: 'today', all: 'all retained', '1h': 'last hour', '24h': 'last 24 hours', '7d': 'last 7 days', '30d': 'last 30 days' })[state.range] || 'selected range';
  const updated = state.lastUpdated
    ? new Date(state.lastUpdated).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
    : '';
  const eventSpark = hist.map((b) => b.count || 0);
  const alertSpark = hist.map((b) => (b.series && b.series.alert) || 0);
  return `
    ${C.pagehead('Security operations', 'Security overview', 'Live volume, alert pressure, source geography, and the newest telemetry.', `<span class="table-hint" title="Last successful refresh">Updated ${C.esc(updated || 'not yet')}</span><a class="btn" href="#/events">Open event explorer</a><a class="btn" href="#/alerts">Review alerts</a>`)}
    ${state.error || state.refreshError ? C.callout('warn', 'Live data may be stale', C.esc(state.error || state.refreshError)) : ''}
    ${state.searching ? '<div class="searching" role="status"><span class="spin"></span>Searching…</div>' : ''}
    <div class="kpis">
      ${C.stat('Events', totalLabel, { accent: true, href: '#/events', sub: rangeLabel, spark: eventSpark, sparkColor: 'var(--primary)' })}
      ${C.stat('Alerts', alerts, { cls: 'crit', href: '#/alerts', spark: alertSpark, sparkColor: 'var(--crit)' })}
      ${C.stat('Sources', srcCount, { href: '#/network', sub: sampledSources ? 'sampled recent' : (filtered ? 'collectors in filter' : 'unique IPs') })}
      ${C.stat('Hosts', hostCount, { href: '#/network', sub: (agg.hosts_card || {}).sampled ? 'sampled recent' : 'reporting' })}
    </div>
    <div class="grid">
      ${C.panel('Events over time', C.histStacked(hist), '', '<a href="#/events">View events</a>')}
      ${C.panel('Event types', C.donut(types), '', '<a href="#/events">Filter events</a>')}
      ${C.panel(filtered ? 'Top collectors' : 'Top by ' + (state.groupField || 'data.src_ip'), pivotBars(sources, filtered ? 'source' : (state.groupField || 'data.src_ip')) + `<div class="mnote">${filtered ? 'Source-IP grouping is paused while a type/search filter is active; collector counts stay indexed and immediate.' : `Each bar has an explicit hunt action. Opening an event never leaves the list.${sampledSources ? ' Source IPs are sampled from the most recent 10,000 events.' : ''}`}</div>`, '', '<a href="#/hunting">Hunt a field</a>')}
    </div>
    ${C.panel('Attack origins: world map', C.worldMap(geo || [], cmap, cmapDst), 'style="margin-bottom:18px"', hasGeo ? `<span class="table-hint">${sampledCountries ? 'sampled recent' : 'source and destination'} countries</span>` : '<span class="table-hint">no public geolocation in this window</span>')}
    <div class="panel" style="padding:0">
      <div class="panel-head"><h3>Latest events</h3><div class="panel-action"><a href="#/events">Open event explorer</a></div></div>
      <div class="pills">${pills}</div>
      <table><thead><tr>
        <th data-k="ts"${sorted('ts')}>Time<span class="ar">${arrow('ts')}</span></th>
        <th data-k="event_type"${sorted('event_type')}>Type<span class="ar">${arrow('event_type')}</span></th>
        <th data-k="source"${sorted('source')}>Collector<span class="ar">${arrow('source')}</span></th>
        <th data-k="host"${sorted('host')}>Host<span class="ar">${arrow('host')}</span></th><th>Description</th>
      </tr></thead><tbody>${rows}</tbody></table>
      <div class="count"><span class="pager"><button class="pg" data-pg="-1" aria-label="Previous page" ${page <= 0 ? 'disabled' : ''}>‹</button> ${total ? `${s}–${e} of ${res && res.total_capped ? '10,000+' : total}` : '0'} <button class="pg" data-pg="1" aria-label="Next page" ${page >= pages - 1 ? 'disabled' : ''}>›</button></span></div>
    </div>`;
}
