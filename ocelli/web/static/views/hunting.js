// views/hunting.js — field/operator query builder over /api/search
import * as C from '../components.js';

const OPS = [
  ['contains', 'contains'], ['eq', 'equals'], ['startswith', 'starts with'],
  ['endswith', 'ends with'], ['gt', '>'], ['gte', '>='], ['lt', '<'],
  ['lte', '<='], ['exists', 'exists'],
];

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

function opts(values, sel) {
  return values.map((v) => `<option value="${C.esc(v)}"${v === sel ? ' selected' : ''}>${C.esc(v)}</option>`).join('');
}

export function renderHunting(state) {
  const h = state.hunt || {};
  const data = h.data || {};
  const hits = data.hits || [];
  const total = data.total || 0;
  const pageSize = h.pageSize || 25;
  const page = h.page || 0;
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const start = page * pageSize + 1;
  const end = Math.min(total, (page + 1) * pageSize);

  const fieldNames = (h.fields && h.fields.length) ? h.fields : ['data.src_ip', 'data.dest_ip', 'host', 'source', 'event_type'];
  const fieldOpts = (sel) => opts(fieldNames.includes(sel) || !sel ? fieldNames : [sel, ...fieldNames], sel);
  const filters = (h.filters || []).map((f, i) => `
    <div class="huntrow">
      <select class="sel" data-hf="field" data-i="${i}">${fieldOpts(f.field)}</select>
      <select class="sel" data-hf="op" data-i="${i}">${OPS.map(([v, l]) => `<option value="${v}"${(f.op || 'contains') === v ? ' selected' : ''}>${l}</option>`).join('')}</select>
      <input class="search" data-hf="value" data-i="${i}" value="${C.esc(f.value ?? '')}" placeholder="value">
      <button class="btn" data-hunt-del="${i}" title="Remove">✕</button>
    </div>`).join('');

  const typeNames = h.typeNames || ['alert', 'dns', 'flow', 'http', 'ssh', 'tls', 'syslog', 'journald', 'fim', 'auditd', 'nft', 'sca', 'inventory', 'malware'];

  const rows = hits.map((ev, i) => {
    const ts = ev.timestamp ? new Date(ev.timestamp).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'medium' }) : '';
    return `<tr data-hidx="${i}"><td class="dim">${C.esc(ts)}</td><td><span class="et ${C.esc(ev.event_type)}">${C.esc(ev.event_type)}</span></td><td class="dim">${C.esc(ev.source || '')}</td><td class="dim">${C.esc(ev.host || '')}</td><td class="ti">${C.esc(summ(ev))}</td></tr>`;
  }).join('') || '<tr><td colspan="5" class="empty">no matching events</td></tr>';

  return `
    <div class="kpis">
      ${C.stat('Matches', total, { accent: true })}
      ${C.stat('Conditions', (h.filters || []).length)}
      ${C.stat('Event type', h.eventType || 'any')}
      ${C.stat('Page', total ? page + 1 : 0, { sub: total ? `of ${pages}` : '' })}
    </div>
    <div class="panel">
      <h3>Hunt query</h3>
      <div class="huntbar">
        <input id="huntQ" class="search" placeholder="free-text search…" value="${C.esc(h.q || '')}">
        <select id="huntType" class="sel"><option value="">any event type</option>${opts(typeNames, h.eventType || '')}</select>
        <button class="btn pri" data-hunt="run">Run</button>
        <button class="btn" data-hunt="add">+ Condition</button>
        <button class="btn" data-hunt="clear">Clear</button>
      </div>
      <div class="huntfilters">${filters || '<div class="empty">No field conditions — use free-text or add one.</div>'}</div>
      <div class="huntbar" style="margin-top:10px"><button class="btn" data-hunt-save="1">Save hunt</button><span class="dim">${(h.saved || []).length} saved hunt(s)</span></div>
      <div class="savedhunts">${(h.saved || []).map((o) => `<div class="savedrow"><span class="sn">${C.esc(o.name)}</span><span class="st">hunt</span><button class="btn" data-hunt-load="${o.id}">Load</button><button class="btn" data-hunt-del="${o.id}" title="Delete">✕</button></div>`).join('') || '<div class="empty">No saved hunts yet.</div>'}</div>
    </div>
    <div class="panel" style="padding:0">
      <div class="pills"><span class="pill on">${total} match${total === 1 ? '' : 'es'}</span></div>
      <table><thead><tr><th>Time</th><th>Type</th><th>Source</th><th>Host</th><th>Summary</th></tr></thead><tbody>${rows}</tbody></table>
      <div class="count"><span class="pager"><button class="pg" data-hunt-pg="-1" ${page <= 0 ? 'disabled' : ''}>‹</button> ${total ? `${start}–${end} of ${total}` : '0'} <button class="pg" data-hunt-pg="1" ${page >= pages - 1 ? 'disabled' : ''}>›</button></span></div>
    </div>`;
}
