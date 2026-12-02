// views/events.js — focused event table (type filters, search, paging)
import * as C from '../components.js';

const B = (a) => (a && a.buckets) || [];

function summ(e) {
  const d = e.data || {};
  switch (e.event_type) {
    case 'alert': return (d.alert && d.alert.signature) || 'alert';
    case 'dns': return (d.dns && (d.dns.query || d.dns.rrname)) || 'dns';
    case 'http': return (d.http && (d.http.url || d.http.hostname)) || 'http';
    case 'tls': return (d.tls && (d.tls.sni || d.tls.subject)) || 'tls';
    case 'flow': return d.src_ip ? `${d.src_ip} → ${d.dest_ip ?? ''}` : 'flow';
    case 'syslog': return d.message || 'syslog';
    case 'journald': return d.MESSAGE || d.message || 'journald';
    case 'fim': return `${d.change || ''} ${d.path || ''}`.trim();
    case 'sca': return `${d.path || ''} ${d.issue || ''}`.trim();
    case 'inventory': return `${d.system || ''} ${d.machine || ''}`.trim();
    case 'health': return d.status || 'health';
    default: return e.event_type;
  }
}

export function renderEvents(state) {
  const e = state.events || {};
  const data = e.data || {};
  const hits = data.hits || [];
  const total = data.total || 0;
  const pageSize = e.pageSize || 50;
  const page = e.page || 0;
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const start = page * pageSize + 1;
  const end = Math.min(total, (page + 1) * pageSize);
  const types = B(data.aggregations && data.aggregations.types);
  const alertCount = (types.find((t) => t.key === 'alert') || {}).count || 0;

  const pills = types.map((t) => `<span class="pill${e.eventType === t.key ? ' on' : ''}" data-event-type="${C.esc(t.key)}">${C.esc(t.key)} ${t.count}</span>`).join('');
  const rows = hits.map((ev, i) => {
    const ts = ev.timestamp ? new Date(ev.timestamp).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'medium' }) : '';
    return `<tr data-eidx="${i}"><td class="dim">${C.esc(ts)}</td><td><span class="et ${C.esc(ev.event_type)}">${C.esc(ev.event_type)}</span></td><td class="dim">${C.esc(ev.source || '')}</td><td class="dim">${C.esc(ev.host || '')}</td><td class="ti">${C.esc(summ(ev))}</td></tr>`;
  }).join('') || '<tr><td colspan="5" class="empty">no events</td></tr>';

  return `
    <div class="kpis">
      ${C.stat('Events', total, { accent: true })}
      ${C.stat('Event types', types.length, { sub: 'in range' })}
      ${C.stat('Alerts', alertCount)}
      ${C.stat('Page', total ? page + 1 : 0, { sub: total ? `of ${pages}` : '' })}
    </div>
    <div class="panel">
      <div class="huntbar">
        <input id="eventQ" class="search" placeholder="search events…" value="${C.esc(e.q || '')}">
        <button class="btn pri" data-event-search="1">Search</button>
        <button class="btn" data-event-clear="1">Clear</button>
      </div>
      <div class="pills">${pills || '<span class="dim">no event types in range</span>'}</div>
    </div>
    <div class="panel" style="padding:0">
      <table><thead><tr><th>Time</th><th>Type</th><th>Source</th><th>Host</th><th>Summary</th></tr></thead><tbody>${rows}</tbody></table>
      <div class="count"><span class="pager"><button class="pg" data-event-pg="-1" ${page <= 0 ? 'disabled' : ''}>‹</button> ${total ? `${start}–${end} of ${total}` : '0'} <button class="pg" data-event-pg="1" ${page >= pages - 1 ? 'disabled' : ''}>›</button></span></div>
    </div>`;
}
