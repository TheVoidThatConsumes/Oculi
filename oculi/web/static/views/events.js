// views/events.js — focused event table (type filters, search, paging)
import * as C from '../components.js';
import { summarizeEvent } from '../lib/format.js';

const B = (a) => (a && a.buckets) || [];
const pageHead = () => C.pagehead(
  'Monitor',
  'Events',
  '',
  '<a class="btn" href="#/hunting">Open threat hunting</a>',
);

export function renderEvents(state) {
  const e = state.events || {};
  if (!e.data) {
    return pageHead() + (e.error ? C.callout('bad', 'Events could not be loaded', C.esc(e.error)) : C.loading('Loading events…'));
  }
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
  const overTime = B(data.aggregations && data.aggregations.over_time);

  const pills = types.map((t) => `<span class="pill${e.eventType === t.key ? ' on' : ''}" role="button" tabindex="0" aria-pressed="${e.eventType === t.key}" data-event-type="${C.esc(t.key)}">${C.esc(t.key)} ${t.count}</span>`).join('');
  const activeFilters = [
    e.eventType ? `type: ${e.eventType}` : '',
    e.host ? `host: ${e.host}` : '',
    e.source ? `source: ${e.source}` : '',
    e.q ? `search: ${e.q}` : '',
    e.bucket && e.bucket.since ? `time: ${e.bucket.since}${e.bucket.until ? ' – ' + e.bucket.until : ''}` : '',
  ].filter(Boolean);
  const rows = hits.map((ev, i) => {
    const ts = ev.timestamp ? new Date(ev.timestamp).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'medium' }) : '';
    const sm = summarizeEvent(ev, { mask: true });
    return `<tr data-eidx="${i}" tabindex="0" title="Open event details"><td class="dim" data-label="Time">${C.esc(ts)}</td><td data-label="Type"><span class="et ${C.esc(ev.event_type)}">${C.esc(ev.event_type)}</span></td><td class="dim" data-label="Collector">${C.esc(ev.source || '')}</td><td class="dim" data-label="Host">${C.esc(ev.host || '')}</td><td class="ti" data-label="Event"><span class="summary-primary" title="${C.esc(sm)}">${C.esc(sm)}</span></td></tr>`;
  }).join('') || `<tr><td colspan="5" class="empty">${activeFilters.length ? 'No events match the current filters.' : 'No events in this window.'}</td></tr>`;

  return `
    ${pageHead()}
    ${C.sampleNote(data.aggregations)}
    ${e.searching ? '<div class="searching" role="status"><span class="spin"></span>Searching…</div>' : ''}
    ${overTime.length ? C.panel('Event volume', C.histStacked(overTime)) : ''}
    ${e.error ? C.callout('bad', 'Search failed', C.esc(e.error)) : ''}
    <div class="kpis">
      ${C.stat('Events', total, { accent: true, sub: activeFilters.length ? activeFilters.join(' · ') : 'all event types' })}
      ${C.stat('Event types', types.length, { sub: 'in range' })}
      ${C.stat('Alerts', alertCount, { cls: 'crit', href: '#/alerts' })}
      ${C.stat('Page', total ? page + 1 : 0, { sub: total ? `of ${pages}` : '' })}
    </div>
    <div class="panel">
      <div class="panel-head"><h2>Filter by event type</h2><div class="panel-actions"><button class="btn" type="button" data-event-clear="1">Clear filters</button>${e.bucket ? '<button class="btn" type="button" data-event-bucket-clear="1">Clear time bucket</button>' : ''}</div></div>
      <div class="pills">${pills || '<span class="dim">no event types in range</span>'}</div>
      ${activeFilters.length ? `<div class="activefilters"><span>Active:</span>${activeFilters.map((x) => `<span class="filter-tag">${C.esc(x)}</span>`).join('')}</div>` : '<div class="table-hint">Use the search box and time range above. Click a type to filter this list.</div>'}
    </div>
    <div class="panel panel-flush">
      <div class="panel-head"><h2>Event stream</h2><div class="panel-action"><span class="table-hint">Click any row to inspect it in place</span></div></div>
      <table><thead><tr><th data-k="ts">Time</th><th data-k="event_type">Type</th><th data-k="source">Collector</th><th data-k="host">Host</th><th>Description</th></tr></thead><tbody>${rows}</tbody></table>
      <div class="count"><span class="pager"><button class="pg" data-event-pg="-1" aria-label="Previous events page" ${page <= 0 ? 'disabled' : ''}>${C.icon('chevron-left')}</button> ${total ? `${start}–${end} of ${total}` : '0'} <button class="pg" data-event-pg="1" aria-label="Next events page" ${page >= pages - 1 ? 'disabled' : ''}>${C.icon('chevron-right')}</button></span></div>
    </div>`;
}
