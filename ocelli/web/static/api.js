// api.js — client for the Ocelli server (mirrors Wazuh WzRequest / Kibana data plugin)
const base = location.origin;

export async function search(query) {
  const r = await fetch(base + '/api/search', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(query),
  });
  if (!r.ok) throw new Error('search HTTP ' + r.status);
  return r.json();
}

export function stream(onEvent, onState) {
  let es;
  try {
    es = new EventSource(base + '/stream');
    es.addEventListener('ocelli', (e) => { try { onEvent(JSON.parse(e.data)); } catch (_) {} });
    es.onopen = () => onState && onState(true);
    es.onerror = () => onState && onState(false);
  } catch (_) { onState && onState(false); }
  return es;
}

export async function getWorld() {
  try { const r = await fetch(base + '/static/worldgeo.json'); return r.ok ? await r.json() : []; }
  catch (_) { return []; }
}

export async function saveSearch(name, query) {
  const r = await fetch(base + '/api/searches', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name, query }) });
  return r.ok ? r.json() : null;
}
