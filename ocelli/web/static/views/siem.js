// views/siem.js — renders from SERVER aggregations (/api/search), not client grouping
import * as C from '../components.js';
const B = (a) => (a && a.buckets) || [];
const V = (a) => (a && a.value) || 0;

function summ(e) {
  const d = e.data || {};
  switch (e.event_type) {
    case 'alert': return (d.alert && d.alert.signature) || 'alert';
    case 'dns': return (d.dns && (d.dns.query || d.dns.rrname)) || 'dns';
    case 'http': return (d.http && (d.http.url || d.http.hostname)) || 'http';
    case 'tls': return (d.tls && (d.tls.sni || d.tls.subject)) || 'tls';
    case 'ssh': return 'ssh';
    case 'flow': return d.src_ip ? `${d.src_ip} → ${d.dest_ip ?? ''}` : 'flow';
    case 'syslog': return d.message || 'syslog';
    case 'journald': return d.MESSAGE || d.message || 'journald';
    case 'auditd': return d.message || 'auditd';
    case 'nft': return d.message || 'nft';
    case 'fim': return `${d.change || ''} ${d.path || ''}`.trim();
    case 'sca': return `${d.path || ''} ${d.issue || ''}`.trim();
    case 'inventory': return `${d.system || ''} ${d.machine || ''}`.trim();
    case 'health': return d.status || 'health';
    case 'malware': return d.path || 'malware';
    default: return e.event_type;
  }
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

export function renderSiem(state, res, geo) {
  const agg = (res && res.aggregations) || {};
  const total = (res && res.total) || 0;
  const hits = (res && res.hits) || [];
  const types = B(agg.types);
  const alerts = (types.find((t) => t.key === 'alert') || {}).count || 0;
  const countries = B(agg.countries); const cmap = {}; countries.forEach((c) => (cmap[c.key] = c.count));
  const countriesDst = B(agg.countries_dst); const cmapDst = {}; countriesDst.forEach((c) => (cmapDst[c.key] = c.count));
  const hasGeo = countries.length > 0 || countriesDst.length > 0;
  const sources = B(agg.sources);
  const hist = B(agg.over_time);
  const srcCount = V(agg.src_card), hostCount = V(agg.hosts_card);
  const { page, pageSize } = state, pages = Math.max(1, Math.ceil(total / pageSize));
  const s = page * pageSize + 1, e = Math.min(total, (page + 1) * pageSize);

  const sortKey = state.sort && state.sort.key === 'timestamp' ? 'ts' : (state.sort && state.sort.key);
  const arrow = (k) => sortKey === k ? (state.sort.dir < 0 ? '▾' : '▴') : '';
  const sorted = (k) => sortKey === k ? ' class="sorted"' : '';
  const rows = hits.map((ev, i) => {
    const ts = ev.timestamp ? new Date(ev.timestamp).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'medium' }) : '';
    return `<tr data-idx="${i}"><td class="dim">${C.esc(ts)}</td><td><span class="et ${C.esc(ev.event_type)}">${C.esc(ev.event_type)}</span></td><td class="dim">${C.esc(ev.source || '')}</td><td class="dim">${C.esc(ev.host || '')}</td><td class="ti">${C.esc(summ(ev))}</td></tr>`;
  }).join('') || `<tr><td colspan="5" class="empty">no events</td></tr>`;

  const pills = types.map((t) => `<span class="pill${state.eventType === t.key ? ' on' : ''}" data-type="${C.esc(t.key)}">${C.esc(t.key)} ${t.count}</span>`).join('');

  const eventSpark = hist.map((b) => b.count || 0);
  const alertSpark = hist.map((b) => (b.series && b.series.alert) || 0);
  return `
    ${C.pagehead('Security operations', 'Security overview', 'Live event volume, alert pressure, source geography, and the newest telemetry across the monitored estate.')}
    <div class="kpis">
      ${C.stat('Events', total, { accent: true, spark: eventSpark, sparkColor: 'var(--primary)' })}
      ${C.stat('Alerts', alerts, { cls: 'crit', spark: alertSpark, sparkColor: 'var(--crit)' })}
      ${C.stat('Sources', srcCount, { sub: 'unique IPs' })}
      ${C.stat('Hosts', hostCount, { sub: 'reporting' })}
    </div>
    <div class="grid">
      ${C.panel('Events over time', C.histStacked(hist))}
      ${C.panel('Event types', C.donut(types))}
      ${C.panel('Top by ' + (state.groupField || 'data.src_ip'), pivotBars(sources, state.groupField || 'data.src_ip') + '<div class="mnote">Click a row to hunt that value.</div>')}
    </div>
    ${hasGeo ? C.panel('Attack origins — world map', C.worldMap(geo, cmap, cmapDst), 'style="margin-bottom:12px"') : ''}
    <div class="panel" style="padding:0">
      <div class="pills">${pills}</div>
      <table><thead><tr>
        <th data-k="ts"${sorted('ts')}>Time<span class="ar">${arrow('ts')}</span></th>
        <th data-k="event_type"${sorted('event_type')}>Type<span class="ar">${arrow('event_type')}</span></th>
        <th data-k="source"${sorted('source')}>Source<span class="ar">${arrow('source')}</span></th>
        <th data-k="host"${sorted('host')}>Host<span class="ar">${arrow('host')}</span></th><th>Summary</th>
      </tr></thead><tbody>${rows}</tbody></table>
      <div class="count"><span class="pager"><button class="pg" data-pg="-1" ${page <= 0 ? 'disabled' : ''}>‹</button> ${total ? `${s}–${e} of ${total}` : '0'} <button class="pg" data-pg="1" ${page >= pages - 1 ? 'disabled' : ''}>›</button></span></div>
    </div>`;
}
