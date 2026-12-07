// views/siem.js — renders from SERVER aggregations (/api/search), not client grouping
import * as C from '../components.js';
import { summarizeEvent } from '../lib/format.js';
const B = (a) => (a && a.buckets) || [];
const V = (a) => (a && a.value) || 0;

function edgeSection(state) {
  const edge = state.wyrm || {};
  if (!state.wyrm || !state.wyrm.alerts) {
    return `<div class="panel edgepanel"><div class="panel-head"><h3>Wireless &amp; edge</h3><div class="panel-action"><span class="table-hint">Sensor telemetry</span></div></div><div class="loading"><span class="spin" aria-hidden="true"></span>Loading edge sensors…</div></div>`;
  }
  const res = edge.alerts || {};
  const agg = res.aggregations || {};
  const status = edge.status || {};
  const hits = res.hits || [];
  const sources = (status.sources || []).filter(
    (s) => String(s.source || '').startsWith('wyrm'));
  const B_ = (name) => B(agg[name]);
  const sourceCount = (name) => {
    const hit = B_('by_source').find((b) => b.key === name);
    return hit ? hit.count : 0;
  };
  const categoryCount = (name) => {
    const hit = B_('by_category').find((b) => b.key === name);
    return hit ? hit.count : 0;
  };
  const health = sources.find((s) => s.source === 'wyrm-health');
  // Source labels from old test/soak runs are historical. A source that has
  // not produced anything for a day is not a sensor that just missed a
  // heartbeat; keep it out of the live count and label it honestly.
  const isHistorical = (s) => {
    if (s.inactive) return true;
    const ts = s.last ? new Date(s.last).getTime() : 0;
    return !ts || (Date.now() - ts > 2 * 3600 * 1000);
  };
  const activeSources = sources.filter((s) => !s.stale && !isHistorical(s));
  const staleSources = sources.filter((s) => s.stale && !isHistorical(s));
  const inactiveSources = sources.filter((s) => isHistorical(s));
  const active = activeSources.length;
  const stale = staleSources.length;
  const inactive = inactiveSources.length;
  const healthHistorical = health ? isHistorical(health) : true;
  const alerts = res.total || 0;
  const severities = B_('severity');
  const signatures = B_('signatures');
  const sigIds = Object.create(null);
  hits.forEach((ev) => {
    const a = (ev.data || {}).alert || {};
    if (a.signature && a.signature_id != null) sigIds[a.signature] = a.signature_id;
  });
  const bssids = B_('bssids');
  const vpn = B_('vpn_events');
  const honey = B_('honeypot_outcomes');
  const rf = B_('rf_events');
  const hosts = B_('hosts');
  const deviceHits = ((edge.devices || {}).hits) || [];
  const deviceAgg = (edge.devices || {}).aggregations || {};
  const deviceTotal = (deviceAgg.unique && deviceAgg.unique.value) || 0;
  const devicesLoading = !edge.devices;
  const seenDeviceMacs = new Set();
  const uniqueDeviceHits = deviceHits.filter((ev) => {
    const mac = ((ev.data || {}).device || {}).mac;
    if (!mac || seenDeviceMacs.has(mac)) return false;
    seenDeviceMacs.add(mac);
    return true;
  });
  const healthData = (edge.health && edge.health.data) || {};
  const hh = healthData.health || {};
  const sink = hh.sink || {};
  const capture = hh.capture || {};
  const detector = hh.detector || {};
  const mirror = hh.mirror || {};
  const vpnS = hh.vpn_suricata || {};
  const ingest = status.ingest || {};
  const cards = [
    ['Edge alerts', alerts, 'alerts from Wyrmwood sources'],
    ['Wireless IDS', sourceCount('wyrm-ids') + sourceCount('wyrm'), 'wireless signatures'],
    ['VPN', sourceCount('wyrm-vpn'), 'VPN lifecycle/auth'],
    ['Honeypot', sourceCount('wyrm-honeypot'), 'interaction alerts'],
    ['RF / jamming', sourceCount('wyrm-rf'), 'RF observations'],
    ['Devices', deviceTotal, 'wireless inventory'],
    ['Sensors', `${active}`, stale ? `${stale} stale` : (inactive ? `${inactive} historical` : 'all live')],
  ];
  const sigRows = signatures.length ? signatures.map((s) => {
    const sid = sigIds[s.key] != null ? sigIds[s.key] : '—';
    const sev = (hits.find((ev) => ((ev.data || {}).alert || {}).signature === s.key) || {});
    const a = (sev.data || {}).alert || {};
    const label = a.severity_label || ({1: 'CRITICAL', 2: 'HIGH', 3: 'MEDIUM', 4: 'LOW', 5: 'INFO'}[a.severity]) || 'INFO';
    return `<tr class="pivot" data-pivot-field="data.alert.signature" data-pivot-value="${C.esc(s.key)}" title="Hunt ${C.esc(s.key)}">
      <td><span class="badge s-${C.esc(label)}">${C.esc(label)}</span></td>
      <td>${C.esc(s.key)}</td><td class="dim">${C.esc(String(sid))}</td>
      <td class="dim">${C.esc(categoryCount(a.category || ''))}</td>
      <td class="num">${s.count}</td></tr>`;
  }).join('') : '<tr><td colspan="5" class="empty">no edge signatures in this window</td></tr>';
  const healthRows = sources.length ? sources.map((s) => {
    const historical = isHistorical(s);
    const state = historical ? 'historical' : (s.stale ? 'stale' : 'live');
    const stateCls = historical ? 's-INFO' : (s.stale ? 's-CRITICAL' : 's-LOW');
    return `<tr>
      <td><span class="sysdot ${historical ? 'inactive' : state}"></span>${C.esc(s.source)}${s.sensor_id ? ' · ' + C.esc(s.sensor_id) : ''}</td>
      <td class="dim">${C.esc(s.host || '')}</td>
      <td class="dim">${C.esc(s.last ? new Date(s.last).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'short' }) : '—')}</td>
      <td class="dim num">${s.count || 0}</td>
      <td><span class="badge ${stateCls}">${state}</span></td>
    </tr>`;
  }).join('') : '<tr><td colspan="5" class="empty">no Wyrmwood health telemetry</td></tr>';
  const latest = hits.slice(0, 12).map((ev) => {
    const d = ev.data || {};
    const a = d.alert || {};
    const w = d.wifi || {};
    const v = d.vpn || {};
    const hp = d.honeypot || {};
    const r = d.rf || {};
    const label = a.severity_label || ({1: 'CRITICAL', 2: 'HIGH', 3: 'MEDIUM', 4: 'LOW', 5: 'INFO'}[a.severity]) || 'INFO';
    const when = ev.timestamp ? new Date(ev.timestamp).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'medium' }) : '';
    const kv = [
      ['Category', a.category], ['Signature ID', a.signature_id],
      ['Sensor', ev.sensor_id],
      ['Source', d.src_ip], ['Destination', d.dest_ip],
      ['BSSID', w.bssid], ['SSID', w.ssid], ['Channel', w.channel],
      ['Vendor', w.vendor], ['VPN event', v.event],
      ['VPN peer', v.peer || v.remote_gateway],
      ['Honeypot', hp.outcome], ['Honeypot peer', hp.peer_ip],
      ['RF event', r.event], ['RF reason', r.reason],
    ].filter(([, v2]) => v2 !== undefined && v2 !== null && v2 !== '');
    return `<details class="edgealert">
      <summary><span class="badge s-${C.esc(label)}">${C.esc(label)}</span>
        <b>${C.esc(a.signature || 'alert')}</b>
        <span class="dim">${C.esc(ev.host || '')}${ev.sensor_id ? ' · ' + C.esc(ev.sensor_id) : ''}</span>
        <span class="dim edgewhen">${C.esc(when)}</span></summary>
      <div class="edgealertbody">
        <div class="kv">${kv.map(([k, v2]) => `<div><span>${C.esc(k)}</span><b>${C.esc(String(v2))}</b></div>`).join('')}</div>
        <div class="edgeactions">
          ${a.signature ? `<span class="pill" data-pivot-field="data.alert.signature" data-pivot-value="${C.esc(a.signature)}">hunt signature</span>` : ''}
          ${w.bssid ? `<span class="pill" data-pivot-field="data.wifi.bssid" data-pivot-value="${C.esc(w.bssid)}">hunt BSSID</span>` : ''}
          ${ev.host ? `<span class="pill" data-pivot-field="host" data-pivot-value="${C.esc(ev.host)}">hunt host</span>` : ''}
        </div>
      </div>
    </details>`;
  }).join('') || '<div class="empty">no recent edge alerts</div>';
  const deviceRows = uniqueDeviceHits.slice(0, 10).map((ev) => {
    const d = (ev.data || {}).device || {};
    const seen = d.last_seen ? new Date(d.last_seen).toLocaleString(
      undefined, { dateStyle: 'short', timeStyle: 'short' }) : '—';
    return `<tr>
      <td><span class="mono">${C.esc(d.mac || '')}</span></td>
      <td>${C.esc(d.kind || '')}</td>
      <td>${C.esc(d.vendor || '—')}</td>
      <td>${C.esc(d.ssid || (d.ssids || []).join(', ') || '—')}</td>
      <td class="dim">${C.esc(seen)}</td>
      <td class="num">${C.esc(String((d.counters || {}).frames || 0))}</td>
    </tr>`;
  }).join('') || `<tr><td colspan="6" class="empty">${devicesLoading ? 'loading device inventory…' : 'no device inventory yet'}</td></tr>`;
  const peerRows = hits.filter((ev) => {
    const d = ev.data || {};
    return !!(d.vpn || d.honeypot);
  }).slice(0, 10).map((ev) => {
    const d = ev.data || {};
    const vpn = d.vpn || {};
    const hp = d.honeypot || {};
    const when = ev.timestamp ? new Date(ev.timestamp).toLocaleString(
      undefined, { dateStyle: 'short', timeStyle: 'short' }) : '—';
    const component = d.vpn ? 'VPN' : 'Honeypot';
    const peer = vpn.peer || vpn.remote_gateway || hp.peer_ip || '—';
    const detail = d.vpn ? (vpn.event || '') : (hp.service || hp.outcome || '');
    return `<tr>
      <td>${C.esc(component)}</td>
      <td class="mono">${C.esc(peer)}</td>
      <td>${C.esc(detail)}</td>
      <td class="dim">${C.esc(when)}</td>
    </tr>`;
  }).join('') || '<tr><td colspan="4" class="empty">no VPN or honeypot peers yet</td></tr>';
  const signal = B_('over_time');
  return `<div class="panel edgepanel">
    <div class="edgehead">
      <div><div class="eyebrow">Wireless &amp; edge</div>
        <div class="edgesub">Wyrmwood wireless, RF, VPN and honeypot telemetry with sensor and capture health.</div></div>
      <div class="edgestate ${health && (health.stale || healthHistorical) ? 'bad' : ''}">
        <span class="sysdot"></span>${health ? (healthHistorical ? 'no live heartbeat' : health.stale ? 'sensor stale' : 'sensor live') : 'no heartbeat'}
        ${health && health.sensor_id ? `<span class="edgestate-sensor">${C.esc(health.sensor_id)}</span>` : ''}
        ${inactive ? `<span class="edgestate-note">${inactive} historical</span>` : ''}
      </div>
    </div>
    <div class="edgegrid edgegrid-6">
      ${cards.map(([label, value, sub]) => `<div class="edgecard">
        <div class="edgelabel">${label}</div>
        <div class="edgevalue">${C.esc(String(value))}</div>
        <div class="edgemeta">${C.esc(sub)}</div>
      </div>`).join('')}
    </div>
    <div class="grid edgecharts">
      ${C.panel('Edge alert pressure', C.histStacked(signal))}
      ${C.panel('Severity & categories', (severities.length ? C.severityBar(severities) : C.empty('no severity data')) +
        `<div class="edgecats">${B_('by_category').slice(0, 6).map((c) => `<span class="pill">${C.esc(c.key)} ${c.count}</span>`).join('') || '<span class="dim">no categories</span>'}</div>`)}
    </div>
    <div class="grid">
      ${C.panel('Signature analysis', `<table class="edgetable"><thead><tr><th>Sev</th><th>Signature</th><th>SID</th><th>Category hits</th><th>Count</th></tr></thead><tbody>${sigRows}</tbody></table>`)}
      ${C.panel('Top wireless targets', bssids.length ? bssids.map((b) => `<div class="bar pivot" data-pivot-field="data.wifi.bssid" data-pivot-value="${C.esc(b.key)}"><span class="nm">${C.esc(b.key)}</span><span class="tk"><span class="fl" style="width:${Math.round((b.count / Math.max(1, bssids[0].count)) * 100)}%"></span></span><span class="vl">${b.count}</span></div>`).join('') : C.empty('no BSSID telemetry'))}
    </div>
    <div class="grid">
      ${C.panel('VPN / honeypot / RF', `<div class="edgecols">
        <div><h4>VPN events</h4>${vpn.length ? vpn.map((x) => `<div class="bar"><span class="nm">${C.esc(x.key)}</span><span class="vl">${x.count}</span></div>`).join('') : C.empty('no VPN events')}</div>
        <div><h4>Honeypot outcomes</h4>${honey.length ? honey.map((x) => `<div class="bar"><span class="nm">${C.esc(x.key)}</span><span class="vl">${x.count}</span></div>`).join('') : C.empty('no honeypot events')}</div>
        <div><h4>RF observations</h4>${rf.length ? rf.map((x) => `<div class="bar"><span class="nm">${C.esc(x.key)}</span><span class="vl">${x.count}</span></div>`).join('') : C.empty('no RF events')}</div>
      </div>`)}
      ${C.panel('Reporting hosts', hosts.length ? hosts.map((h) => `<div class="bar pivot" data-pivot-field="host" data-pivot-value="${C.esc(h.key)}"><span class="nm">${C.esc(h.key)}</span><span class="vl">${h.count}</span></div>`).join('') : C.empty('no hosts'))}
    </div>
    <div class="grid">
      ${C.panel('Observed wireless devices',
        `<table class="edgetable"><thead><tr><th>MAC</th><th>Kind</th><th>Vendor</th><th>SSID</th><th>Last seen</th><th>Frames</th></tr></thead><tbody>${deviceRows}</tbody></table>`,
        '', `<span class="table-hint">${deviceTotal} tracked</span>`)}
      ${C.panel('VPN and honeypot peers',
        `<table class="edgetable"><thead><tr><th>Component</th><th>Peer</th><th>Event / service</th><th>When</th></tr></thead><tbody>${peerRows}</tbody></table>`,
        '', '<span class="table-hint">recent edge activity</span>')}
    </div>
    <details class="edge-more">
      <summary>Sensor system, capture loss and ingest hygiene</summary>
      <div class="edge-detail-grid">
        <div><h4>Sensor health</h4><table class="edgetable"><thead><tr><th>Source</th><th>Host</th><th>Last seen</th><th>Count</th><th>State</th></tr></thead><tbody>${healthRows}</tbody></table></div>
        <div><h4>Latest sensor telemetry</h4><div class="kv">
          ${[['Detector devices', detector.devices_tracked], ['Outbox pending', sink.outbox_pending], ['Outbox oldest (s)', sink.outbox_oldest_age_s], ['Outbox dropped', sink.dropped_total], ['Rate limited', sink.rate_limited], ['Mirror state', mirror.enabled == null ? '—' : (mirror.enabled ? 'enabled' : 'disabled')], ['Mirror interface', mirror.interface], ['Mirror promisc', mirror.promisc], ['Mirror packets', mirror.received_total], ['Mirror drops', mirror.drops_interface_total], ['Mirror restarts', mirror.restarts], ['VPN Suricata', vpnS.suricata_active == null ? '—' : (vpnS.suricata_active ? 'active' : 'inactive')], ['VPN interface', vpnS.interface], ['Capture state', capture.state], ['Kernel drops', capture.drops_kernel_total], ['Interface drops', capture.drops_interface_total], ['Packets received', capture.received_total], ['Capture restarts', capture.restarts]].map(([k, v]) => `<div><span>${k}</span><b>${v == null ? '—' : C.esc(String(v))}</b></div>`).join('')}
        </div><h4 style="margin-top:12px">Ingest quality</h4><div class="kv">
          <div><span>Accepted</span><b>${C.esc(String(ingest.accepted ?? '—'))}</b></div>
          <div><span>Rejected</span><b>${C.esc(String(ingest.rejected ?? '—'))}</b></div>
          <div><span>Alerts generated</span><b>${C.esc(String(ingest.alerts_generated ?? '—'))}</b></div>
          <div><span>Last reject</span><b>${C.esc(ingest.last_reject || '—')}</b></div>
        </div></div>
      </div>
    </details>
    <details class="edge-more" open>
      <summary>Recent edge alerts</summary>
      <div class="edgealerts">${latest}</div>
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
  const head = C.pagehead(
    'Wyrmwood',
    'Sensors & edge telemetry',
    'Wireless IDS, RF, VPN, honeypot, device inventory and capture health from the Wyrmwood sensor stack.',
    '<a class="btn" href="#/network">Open network map</a><a class="btn" href="#/hunting">Hunt edge events</a>');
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
