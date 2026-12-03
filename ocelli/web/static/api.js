// api.js — client for the Ocelli server (mirrors Wazuh WzRequest / Kibana data plugin)
const base = location.origin;

async function req(path, opts = {}) {
  const r = await fetch(base + path, Object.assign({ credentials: 'same-origin' }, opts));
  if (r.status === 401) window.dispatchEvent(new Event('ocelli:unauthorized'));
  return r;
}

export async function search(query) {
  const r = await req('/api/search', {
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
  try { const r = await req('/static/worldgeo.json'); return r.ok ? await r.json() : []; }
  catch (_) { return []; }
}

export async function saveSearch(name, query) {
  const r = await req('/api/searches', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name, query }) });
  return r.ok ? r.json() : null;
}

export async function listObjects(type) {
  try { const r = await req('/api/objects' + (type ? '?type=' + encodeURIComponent(type) : '')); return r.ok ? (await r.json()).objects : []; }
  catch (_) { return []; }
}
export async function getObject(id) {
  try { const r = await req('/api/objects/' + id); return r.ok ? await r.json() : null; }
  catch (_) { return null; }
}
export async function createObject(type, name, payload) {
  try { const r = await req('/api/objects', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ type, name, payload }) }); return r.ok ? await r.json() : null; }
  catch (_) { return null; }
}
export async function deleteObject(id) {
  try { await req('/api/objects/' + id, { method: 'DELETE' }); } catch (_) {}
}

export async function fields() {
  try { const r = await req('/api/fields'); return r.ok ? (await r.json()).fields : []; }
  catch (_) { return []; }
}

export async function counts() {
  try { const r = await req('/counts'); return r.ok ? (await r.json()).counts : {}; }
  catch (_) { return {}; }
}

export async function cases(windowSeconds = 86400) {
  try {
    const r = await req('/api/cases?window_seconds=' + encodeURIComponent(windowSeconds));
    return r.ok ? (await r.json()).cases : [];
  } catch (_) { return []; }
}

export async function caseDetail(id) {
  try {
    const r = await req('/api/cases/' + encodeURIComponent(id));
    return r.ok ? await r.json() : null;
  } catch (_) { return null; }
}

export async function caseComment(id, body) {
  try {
    const r = await req('/api/cases/' + encodeURIComponent(id) + '/comments', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ body }),
    });
    return r.ok ? await r.json() : null;
  } catch (_) { return null; }
}

export function caseAttachmentUrl(id, attachmentId) {
  return base + '/api/cases/' + encodeURIComponent(id) + '/attachments/' +
    encodeURIComponent(attachmentId);
}

export async function caseAttachmentUpload(id, filename, contentB64, note) {
  try {
    const r = await req('/api/cases/' + encodeURIComponent(id) + '/attachments', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ filename, content_b64: contentB64, note }),
    });
    return r.ok ? await r.json() : null;
  } catch (_) { return null; }
}

export async function caseRelated(id, limit = 50) {
  try {
    const r = await req('/api/cases/' + encodeURIComponent(id) +
      '/related?limit=' + encodeURIComponent(limit));
    return r.ok ? await r.json() : null;
  } catch (_) { return null; }
}

export async function caseTimeline(id, limit = 200) {
  try {
    const r = await req('/api/cases/' + encodeURIComponent(id) +
      '/timeline?limit=' + encodeURIComponent(limit));
    return r.ok ? await r.json() : null;
  } catch (_) { return null; }
}

export async function mergeCase(target, source) {
  try {
    const r = await req('/api/cases/' + encodeURIComponent(target) + '/merge', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ source }),
    });
    return r.ok ? await r.json() : null;
  } catch (_) { return null; }
}

export async function caseExport(id) {
  try {
    const r = await req('/api/cases/' + encodeURIComponent(id) + '/export');
    return r.ok ? await r.json() : null;
  } catch (_) { return null; }
}

export async function caseEvidence(id, payload) {
  try {
    const r = await req('/api/cases/' + encodeURIComponent(id) + '/evidence', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return r.ok ? await r.json() : null;
  } catch (_) { return null; }
}

export async function reports() {
  try { const r = await req('/api/reports'); return r.ok ? (await r.json()).reports : []; }
  catch (_) { return []; }
}
export async function report(id) {
  try { const r = await req('/api/reports/' + encodeURIComponent(id)); return r.ok ? await r.json() : null; }
  catch (_) { return null; }
}
export async function saveReport(name, report) {
  try {
    const r = await req('/api/reports', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, report }) });
    return r.ok ? await r.json() : null;
  } catch (_) { return null; }
}
export async function reportDiff(base, target) {
  try {
    const r = await req('/api/reports/diff?base=' + encodeURIComponent(base) + '&target=' + encodeURIComponent(target));
    return r.ok ? await r.json() : null;
  } catch (_) { return null; }
}
export async function deleteReport(id) {
  try { await req('/api/reports/' + encodeURIComponent(id), { method: 'DELETE' }); } catch (_) {}
}
export async function alertsSummary() {
  try { const r = await req('/api/alerts'); return r.ok ? await r.json() : null; }
  catch (_) { return null; }
}

export async function status() {
  try { const r = await req('/api/status'); return r.ok ? await r.json() : null; }
  catch (_) { return null; }
}

export async function audit(limit = 50) {
  try {
    // Do not use req(): a 401 here means "not an admin", not "session
    // expired". Dispatching ocelli:unauthorized would incorrectly show the
    // login panel to a valid viewer.
    const r = await fetch(base + '/api/audit?limit=' + encodeURIComponent(limit), {
      credentials: 'same-origin',
    });
    return r.ok ? ((await r.json()).audit || []) : [];
  } catch (_) { return []; }
}

export async function updateAlert(eid, payload) {
  try {
    const r = await req('/api/alerts/' + encodeURIComponent(eid), {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return r.ok ? await r.json() : null;
  } catch (_) { return null; }
}

export async function updateCase(id, payload) {
  try {
    const r = await req('/api/cases/' + encodeURIComponent(id), {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return r.ok ? await r.json() : null;
  } catch (_) { return null; }
}

export async function mitre() {
  try { const r = await req('/api/mitre'); return r.ok ? await r.json() : null; }
  catch (_) { return null; }
}

export async function tabs() {
  try { const r = await req('/tabs'); return r.ok ? ((await r.json()).tabs || []) : []; }
  catch (_) { return []; }
}

export async function me() {
  try {
    const r = await req('/auth/me');
    // 401 = auth is enforced and we are not signed in; any other failure means
    // this server simply has no auth endpoint (keep the generic shell usable).
    if (r.status === 401) return null;
    if (!r.ok) return { username: 'local', role: 'admin', enforced: false };
    return await r.json();
  } catch (_) { return { username: 'local', role: 'admin', enforced: false }; }
}

export async function detections() {
  try {
    const r = await req('/api/detections');
    return r.ok ? await r.json() : { detections: [] };
  } catch (_) { return { detections: [] }; }
}

export async function authConfig() {
  try {
    const r = await req('/api/auth');
    return r.ok ? await r.json() : { oidc: { enabled: false }, local: true };
  } catch (_) { return { oidc: { enabled: false }, local: true }; }
}

export async function login(username, password, otp) {
  try {
    const r = await req('/auth/login', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password, otp: otp || undefined }),
    });
    const data = await r.json().catch(() => ({}));
    return { ok: r.ok, error: data.error || '', ...data };
  } catch (_) { return { ok: false, error: 'network' }; }
}

export async function logout() {
  try { await req('/auth/logout', { method: 'POST' }); } catch (_) {}
}
