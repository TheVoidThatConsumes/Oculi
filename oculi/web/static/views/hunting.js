// views/hunting.js — field/operator query builder over /api/search
import * as C from '../components.js';
import { summarizeEvent } from '../lib/format.js';

const OPS = [
  ['contains', 'contains'], ['eq', 'equals'], ['startswith', 'starts with'],
  ['endswith', 'ends with'], ['gt', '>'], ['gte', '>='], ['lt', '<'],
  ['lte', '<='], ['exists', 'exists'],
];

function opts(values, sel) {
  return values.map((v) => `<option value="${C.esc(v)}"${v === sel ? ' selected' : ''}>${C.esc(v)}</option>`).join('');
}

export function renderHunting(state) {
  const h = state.hunt || {};
  const pageHead = () => C.pagehead(
    'Analyze',
    'Threat hunting',
    '',
    '<a class="btn" href="#/events">Open event explorer</a>',
  );
  if (!h.data) {
    return pageHead() + (h.error ? C.callout('bad', 'Hunt could not run', C.esc(h.error)) : C.loading('Loading hunt results…'));
  }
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
      <button class="btn" data-hunt-del="${i}" title="Remove">${C.icon('close')}</button>
    </div>`).join('');

  const typeNames = h.typeNames || ['alert', 'dns', 'flow', 'http', 'ssh', 'tls', 'syslog', 'journald', 'fim', 'auditd', 'nft', 'sca', 'inventory', 'malware'];

  const activeFilters = (h.filters || []).filter((f) =>
    f.field && (f.op === 'exists' || String(f.value ?? '').trim() !== ''));
  const queryChips = activeFilters.map((f) =>
    `<span class="filter-tag">${C.esc(f.field)} ${C.esc(f.op)}${f.op === 'exists' ? '' : ' ' + C.esc(f.value)}</span>`).join('');
  const rows = hits.map((ev, i) => {
    const ts = ev.timestamp ? new Date(ev.timestamp).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'medium' }) : '';
    const sm = summarizeEvent(ev, { mask: true });
    return `<tr data-hidx="${i}" tabindex="0" title="Open event details"><td class="dim">${C.esc(ts)}</td><td><span class="et ${C.esc(ev.event_type)}">${C.esc(ev.event_type)}</span></td><td class="dim">${C.esc(ev.source || '')}</td><td class="dim">${C.esc(ev.host || '')}</td><td class="ti"><span class="summary-primary" title="${C.esc(sm)}">${C.esc(sm)}</span></td></tr>`;
  }).join('') || `<tr><td colspan="5" class="empty">No events match this query in the selected range.${activeFilters.length ? ' Remove a condition or widen the range.' : ''} <a class="btn" href="#/hunting">Clear query</a> <a class="btn" href="#/events">Open event explorer</a></td></tr>`;

  return `
    ${pageHead()}
    ${h.searching ? '<div class="searching" role="status"><span class="spin"></span>Searching…</div>' : ''}
    ${h.error ? C.callout('bad', 'Search failed', C.esc(h.error)) : ''}
    <div class="kpis">
      ${C.stat('Matches', total, { accent: true, sub: 'retained events' })}
      ${C.stat('Conditions', (h.filters || []).length, { sub: 'field filters' })}
      ${C.stat('Event type', h.eventType || 'any')}
      ${C.stat('Page', total ? page + 1 : 0, { sub: total ? `of ${pages}` : '' })}
    </div>
    <div class="panel">
      <div class="panel-head"><h2>Hunt query</h2><div class="panel-action"><span class="table-hint">Results open in place; this query is not a dashboard</span></div></div>
      <div class="huntbar">
        <input id="huntQ" class="search" aria-label="Free-text hunt query" placeholder="free-text search…" value="${C.esc(h.q || '')}" list="huntFieldList" autocomplete="off">
        <select id="huntType" class="sel" aria-label="Event type"><option value="">any event type</option>${opts(typeNames, h.eventType || '')}</select>
        <button class="btn pri" data-hunt="run">Run</button>
        <button class="btn" data-hunt="add">+ Condition</button>
        <button class="btn" data-hunt="clear">Clear</button>
      </div>
      <datalist id="huntFieldList">${fieldNames.map((f) => `<option value="${C.esc(f)}"></option>`).join('')}</datalist>
      <div class="huntfilters">${filters || '<div class="empty">No field conditions — use free-text or add one.</div>'}</div>
      <div class="huntbar" style="margin-top:10px"><button class="btn" data-hunt-save="1" data-requires="save_search" title="Saved hunts store the query, not the results">Save hunt</button><span class="dim">${(h.saved || []).length} saved hunt(s)</span></div>
      <div class="savedhunts">${(h.saved || []).map((o) => `<div class="savedrow"><span class="sn">${C.esc(o.name)}</span><span class="st">hunt</span><button class="btn" data-hunt-load="${o.id}">Load</button><button class="btn" data-hunt-del="${o.id}" data-requires="save_search" title="Delete">${C.icon('close')}</button></div>`).join('') || '<div class="empty">No saved hunts yet.</div>'}</div>
    </div>
    <div class="panel panel-flush">
      <div class="pills"><span class="pill on">${total} match${total === 1 ? '' : 'es'}</span>${queryChips}${h.eventType ? `<span class="filter-tag">type ${C.esc(h.eventType)}</span>` : ''}${activeFilters.length || h.eventType ? '' : '<span class="pill">no field conditions</span>'}</div>
      <table><thead><tr><th>Time</th><th>Type</th><th>Collector</th><th>Host</th><th>Description</th></tr></thead><tbody>${rows}</tbody></table>
      <div class="count"><span class="pager"><button class="pg" data-hunt-pg="-1" aria-label="Previous hunt page" ${page <= 0 ? 'disabled' : ''}>${C.icon('chevron-left')}</button> ${total ? `${start}–${end} of ${total}` : '0'} <button class="pg" data-hunt-pg="1" aria-label="Next hunt page" ${page >= pages - 1 ? 'disabled' : ''}>${C.icon('chevron-right')}</button></span></div>
    </div>`;
}
