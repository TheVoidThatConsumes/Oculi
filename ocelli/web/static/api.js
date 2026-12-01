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

export async function listObjects(type) {
  try { const r = await fetch(base + '/api/objects' + (type ? '?type=' + encodeURIComponent(type) : '')); return r.ok ? (await r.json()).objects : []; }
  catch (_) { return []; }
}
export async function getObject(id) {
  try { const r = await fetch(base + '/api/objects/' + id); return r.ok ? await r.json() : null; }
  catch (_) { return null; }
}
export async function createObject(type, name, payload) {
  try { const r = await fetch(base + '/api/objects', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ type, name, payload }) }); return r.ok ? await r.json() : null; }
  catch (_) { return null; }
}
export async function deleteObject(id) {
  try { await fetch(base + '/api/objects/' + id, { method: 'DELETE' }); } catch (_) {}
}

export async function fields() {
  try { const r = await fetch(base + '/api/fields'); return r.ok ? (await r.json()).fields : []; }
  catch (_) { return []; }
}

export async function cases() {
  try { const r = await fetch(base + '/api/cases'); return r.ok ? (await r.json()).cases : []; }
  catch (_) { return []; }
}
