// api.js — client for the Oculi server (mirrors Wazuh WzRequest / Kibana data plugin)
const base = typeof location !== 'undefined' ? location.origin : '';

async function req(path, opts = {}) {
  const controller = typeof AbortController === 'function' ? new AbortController() : null;
  const timeoutMs = Number(opts.timeout) > 0 ? Number(opts.timeout) : 25000;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  const init = Object.assign({ credentials: 'same-origin' }, opts);
  delete init.timeout;
  if (controller) init.signal = controller.signal;
  try {
    const r = await fetch(base + path, init);
    if (r.status === 401) window.dispatchEvent(new Event('oculi:unauthorized'));
    return r;
  } catch (e) {
    if (e && e.name === 'AbortError') {
      throw new Error('The server took too long to respond. Try again.');
    }
    if (e && /failed to fetch|networkerror|load failed/i.test(e.message || '')) {
      throw new Error('Oculi server is unreachable. Check that the service is running.');
    }
    throw e;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

// One plain-language surface for API failures. Views should store this text,
// not the browser's raw "Failed to fetch" or an unlabeled status code.
export function errorText(err, fallback = 'The request failed. Try again.') {
  const message = String((err && err.message) || err || '').trim();
  if (!message) return fallback;
  if (/failed to fetch|networkerror|load failed|network request failed/i.test(message)) {
    return 'Oculi server is unreachable. Check that the service is running.';
  }
  if (/timed out|timeout|aborted/i.test(message)) {
    return 'The server took too long to respond. Try again.';
  }
  return message;
}

// apiFetch is the control-plane path: it never throws and always distinguishes
// "the endpoint answered with an error" from "the endpoint is not there".
// Callers can therefore render a truthful unavailable/degraded state instead
// of an optimistic empty success.
const V1_TIMEOUT_MS = 15000;

function apiMessage(data, status) {
  if (data) {
    if (typeof data.error === 'string') return data.error;
    if (data.error && typeof data.error.message === 'string') return data.error.message;
    if (typeof data.message === 'string') return data.message;
    if (typeof data.detail === 'string') return data.detail;
  }
  if (status === 401) return 'Sign-in required.';
  if (status === 403) return 'You do not have permission to view this.';
  if (status === 404) return 'This feature is not available on this server.';
  if (status === 0) return 'Oculi server is unreachable. Check that the service is running.';
  if (status >= 500) return `Server error (HTTP ${status}). Try again.`;
  return `Request failed (HTTP ${status}).`;
}

export async function apiFetch(path, opts = {}) {
  const controller = typeof AbortController === 'function' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), opts.timeout || V1_TIMEOUT_MS) : null;
  const headers = Object.assign({ Accept: 'application/json' }, opts.headers || {});
  const init = {
    method: opts.method || 'GET',
    credentials: 'same-origin',
    cache: 'no-store',
    headers,
  };
  if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(opts.body);
  }
  if (controller) init.signal = controller.signal;
  try {
    const r = await fetch(base + path, init);
    if (r.status === 401) window.dispatchEvent(new Event('oculi:unauthorized'));
    const ctype = r.headers.get('content-type') || '';
    let data = null;
    if (r.status !== 204) {
      if (ctype.includes('application/json')) {
        data = await r.json().catch(() => null);
      } else {
        const text = await r.text().catch(() => '');
        if (text) {
          try { data = JSON.parse(text); } catch (_) { data = { message: text.slice(0, 500) }; }
        }
      }
    }
    return {
      ok: r.ok,
      status: r.status,
      data,
      error: r.ok ? '' : apiMessage(data, r.status),
    };
  } catch (e) {
    const aborted = e && e.name === 'AbortError';
    return {
      ok: false,
      status: 0,
      data: null,
      error: aborted
        ? 'The server took too long to respond. Try again.'
        : 'Oculi server is unreachable. Check that the service is running.',
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function capabilities() {
  return apiFetch('/api/v1/system/capabilities');
}

// VPN profile control is proxied through Oculi so the Wyrmwood control token
// stays on the server. Metadata is JSON; the artifact is fetched only when the
// user explicitly downloads it.
export async function vpnProfiles() {
  return apiFetch('/api/wyrm/profiles');
}

export async function issueVpnProfile(name, kind, ttlSeconds = 86400) {
  return apiFetch('/api/wyrm/profiles', {
    method: 'POST',
    body: { name, kind, ttl_seconds: ttlSeconds },
  });
}

export async function rotateVpnProfile(id, ttlSeconds = 86400) {
  return apiFetch(`/api/wyrm/profiles/${encodeURIComponent(id)}/rotate`, {
    method: 'POST',
    body: { ttl_seconds: ttlSeconds },
  });
}

export async function revokeVpnProfile(id) {
  return apiFetch(`/api/wyrm/profiles/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export async function mintVpnEnroll(id, payload = {}) {
  return apiFetch(`/api/wyrm/profiles/${encodeURIComponent(id)}/enroll`, {
    method: 'POST', body: payload,
  });
}

export async function fetchVpnProfileArtifact(id) {
  return req(`/api/wyrm/profiles/${encodeURIComponent(id)}/artifact`, {
    timeout: 60000,
  });
}

export async function deviceLabels() {
  return apiFetch('/api/v1/devices/labels');
}

export async function setDeviceLabel(mac, payload) {
  return apiFetch(`/api/v1/devices/labels/${encodeURIComponent(mac)}`, {
    method: 'POST', body: payload,
  });
}

export async function removeDeviceLabel(mac) {
  return apiFetch(`/api/v1/devices/labels/${encodeURIComponent(mac)}`, {
    method: 'DELETE',
  });
}

export async function wyrmActionCapabilities() {
  return apiFetch('/api/wyrm/actions/capabilities');
}

export async function startDeviceAction(kind, payload = {}) {
  return apiFetch(`/api/wyrm/actions/${encodeURIComponent(kind)}`, {
    method: 'POST', body: payload,
  });
}

export async function verifyWyrmVpn() {
  return apiFetch('/api/v1/wyrm/vpn/verify', {
    method: 'POST', body: {}, timeout: 60000,
  });
}

export async function setupState() {
  return apiFetch('/api/v1/system/setup');
}

// Optional non-secret draft endpoints. A 404/501 is rendered as an explicit
// unavailable state; the bootstrap POST below remains the only write that
// actually changes setup state.
export async function setupDraft() {
  return apiFetch('/api/v1/system/setup/draft');
}

export async function applySetupDraft() {
  return apiFetch('/api/v1/system/setup/draft/apply', { method: 'POST', body: {} });
}

export async function discardSetupDraft() {
  return apiFetch('/api/v1/system/setup/draft', { method: 'DELETE' });
}

export async function saveSetupDraft(draft) {
  return apiFetch('/api/v1/system/setup/draft', { method: 'PUT', body: draft || {} });
}

// The in-tree setup API creates the bootstrap administrator and returns the
// new setup state. Only the two documented fields are sent.
export async function setupAdmin(username, password) {
  return apiFetch('/api/v1/system/setup', {
    method: 'POST',
    body: { admin_username: username, password },
  });
}

export async function health() {
  return apiFetch('/health', { timeout: 6000 });
}

// Probe for the Oculi tab registration without treating a missing server as
// a successful empty answer. Web uses this to enter standalone mode.
export async function tabsProbe() {
  try {
    const r = await fetch(base + '/tabs', {
      credentials: 'same-origin', cache: 'no-store',
      headers: { Accept: 'application/json' },
    });
    if (!r.ok) return { ok: false, status: r.status, tabs: [] };
    const data = await r.json().catch(() => ({}));
    return { ok: true, status: r.status, tabs: Array.isArray(data.tabs) ? data.tabs : [] };
  } catch (_) {
    return { ok: false, status: 0, tabs: [] };
  }
}

export async function identityUsers() {
  return apiFetch('/api/v1/admin/identity/users');
}

export async function identitySsoUsers() {
  return apiFetch('/api/v1/admin/identity/sso-users');
}

export async function identitySsoResetPassword(id, password, reauth) {
  return apiFetch(`/api/v1/admin/identity/sso-users/${encodeURIComponent(id)}/password`, {
    method: 'POST', body: { password, reauth },
  });
}

export async function identitySsoCreate(user, reauth) {
  return apiFetch('/api/v1/admin/identity/sso-users', {
    method: 'POST', body: { ...user, reauth },
  });
}

export async function identitySsoSetEnabled(id, enabled, reauth) {
  return apiFetch(`/api/v1/admin/identity/sso-users/${encodeURIComponent(id)}/${enabled ? 'enable' : 'disable'}`, {
    method: 'POST', body: { reauth },
  });
}

export async function identitySsoDelete(id, reauth) {
  return apiFetch(`/api/v1/admin/identity/sso-users/${encodeURIComponent(id)}/delete`, {
    method: 'POST', body: { reauth },
  });
}

// Upsert one user. The server is expected to validate `reauth` before applying
// a role/status/password change; it is never persisted by the browser.
export async function identitySaveUser(user, reauth) {
  const body = { user };
  if (reauth && (reauth.password || reauth.otp)) body.reauth = reauth;
  return apiFetch('/api/v1/admin/identity/users', { method: 'PUT', body });
}

// Destructive and MFA operations carry the administrator re-authentication
// proof in the request body. The server must verify it before acting; a 401,
// 403, 404, or validation error is surfaced to the operator verbatim.
function identityAction(path, reauth) {
  const body = {};
  if (reauth && (reauth.password || reauth.otp)) body.reauth = reauth;
  return apiFetch(path, { method: 'POST', body });
}

export async function identityDeleteUser(username, reauth) {
  const body = {};
  if (reauth && (reauth.password || reauth.otp)) body.reauth = reauth;
  return apiFetch('/api/v1/admin/identity/users/' + encodeURIComponent(username), {
    method: 'DELETE',
    body,
  });
}

export async function identityEnableMfa(username, reauth) {
  return identityAction('/api/v1/admin/identity/users/' + encodeURIComponent(username) + '/mfa/enable', reauth);
}

export async function identityDisableMfa(username, reauth) {
  return identityAction('/api/v1/admin/identity/users/' + encodeURIComponent(username) + '/mfa/disable', reauth);
}

export async function identityResetRecoveryCodes(username, reauth) {
  return identityAction('/api/v1/admin/identity/users/' + encodeURIComponent(username) + '/mfa/recovery', reauth);
}

/* ===== protection ===== */

export async function protection() {
  return apiFetch('/api/v1/admin/protection');
}

// Save the flat contract shape {target,schedule,retention,offsite}. Some
// in-tree control planes route PUT slowly; fall back to POST only on a clear
// 404/405 for the PUT itself, never after an auth or validation failure.
export async function saveProtection(config, reauth) {
  const body = { ...config };
  if (reauth && (reauth.password || reauth.otp)) body.reauth = reauth;
  let res = await apiFetch('/api/v1/admin/protection', { method: 'PUT', body });
  if (res.status === 404 || res.status === 405) {
    res = await apiFetch('/api/v1/admin/protection', { method: 'POST', body });
  }
  return res;
}

export async function testProtection(config) {
  return apiFetch('/api/v1/admin/protection/test', { method: 'POST', body: config || {} });
}

// Secrets are write-only. They are sent exactly once, with a fresh
// re-authentication proof, and are never included in the GET/PUT config or
// placed in a URL.
export async function storeProtectionCredentials(kind, credentials, reauth) {
  return apiFetch('/api/v1/admin/protection/credentials', {
    method: 'POST',
    body: { kind, credentials: credentials || {}, reauth: reauth || {} },
  });
}

export async function startProtectionBackup(reauth) {
  const body = reauth && (reauth.password || reauth.otp) ? { reauth } : {};
  return apiFetch('/api/v1/admin/protection/backup', { method: 'POST', body });
}

export async function startProtectionVerify(reauth) {
  const body = reauth && (reauth.password || reauth.otp) ? { reauth } : {};
  return apiFetch('/api/v1/admin/protection/verify', { method: 'POST', body });
}

export async function protectionJob(id) {
  return apiFetch('/api/v1/admin/jobs/' + encodeURIComponent(id));
}

export async function restoreProtection(snapshot, confirm, reauth) {
  const body = { snapshot, confirm };
  if (reauth && (reauth.password || reauth.otp)) body.reauth = reauth;
  return apiFetch('/api/v1/admin/protection/restore', { method: 'POST', body });
}

export async function preflightProtectionLiveRestore(snapshot) {
  return apiFetch('/api/v1/admin/protection/live-restore/preflight', {
    method: 'POST', body: { snapshot },
  });
}

// Strong step-up: the server requires the local password even for a fresh SSO
// session. The service restarts during cutover, so a dropped response does not
// prove failure.
export async function startProtectionLiveRestore(snapshot, reauth) {
  return apiFetch('/api/v1/admin/protection/live-restore', {
    method: 'POST',
    body: { snapshot, confirm: 'LIVE-RESTORE', reauth: reauth || {} },
  });
}

// The recovery-kit endpoint is not part of the minimal in-tree control plane
// yet. The UI calls it only on explicit request and renders the 404 as an
// unavailable state; it never invents a kit.
export async function requestRecoveryKit(reauth) {
  const body = reauth && (reauth.password || reauth.otp) ? { reauth } : {};
  return apiFetch('/api/v1/admin/protection/recovery-kit', { method: 'POST', body });
}

export async function search(query) {
  let r;
  try {
    r = await req('/api/search', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(query),
    });
  } catch (e) {
    if (e && /timed out/i.test(e.message || '')) {
      throw new Error('Search timed out. Narrow the time range or query.');
    }
    throw e;
  }
  if (!r.ok) {
    let detail = '';
    try {
      const data = await r.json();
      detail = (data && (data.error || data.detail)) || '';
    } catch (_) { /* non-JSON error body */ }
    if (r.status === 401) throw new Error('Your session expired. Sign in again.');
    if (r.status === 403) throw new Error('You do not have permission to search events.');
    if (r.status === 404) throw new Error('Search is not available on this server.');
    if (r.status === 504) {
      throw new Error(detail || 'Search timed out. Narrow the time range or query.');
    }
    if (r.status >= 500) {
      throw new Error(detail || `Search is temporarily unavailable (HTTP ${r.status}). Try again.`);
    }
    throw new Error(detail || ('Search failed (HTTP ' + r.status + ').'));
  }
  return r.json();
}

export function stream(onEvent, onState) {
  let es;
  try {
    es = new EventSource(base + '/stream');
    es.addEventListener('oculi', (e) => { try { onEvent(JSON.parse(e.data)); } catch (_) {} });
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
  const r = await req('/api/reports');
  if (!r.ok) throw new Error(apiMessage(null, r.status));
  return (await r.json()).reports;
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
export async function alertReviewCandidates() {
  try {
    const r = await req('/api/alerts/review-candidates');
    return r.ok ? ((await r.json()).candidates || []) : [];
  } catch (_) { return []; }
}

export async function alertsSummary(since, until) {
  const q = new URLSearchParams();
  if (since) q.set('since', since);
  if (until) q.set('until', until);
  const suffix = q.toString() ? '?' + q.toString() : '';
  try { const r = await req('/api/alerts' + suffix); return r.ok ? await r.json() : null; }
  catch (_) { return null; }
}

export async function status() {
  try { const r = await req('/api/status'); return r.ok ? await r.json() : null; }
  catch (_) { return null; }
}

export async function audit(limit = 50) {
  try {
    // Do not use req(): a 401 here means "not an admin", not "session
    // expired". Dispatching oculi:unauthorized would incorrectly show the
    // login panel to a valid viewer.
    const r = await fetch(base + '/api/audit?limit=' + encodeURIComponent(limit), {
      credentials: 'same-origin',
    });
    return r.ok ? ((await r.json()).audit || []) : [];
  } catch (_) { return []; }
}

// First-class case object API (v1). These return the full apiFetch envelope
// so the UI can distinguish an empty list from a failed request.
export async function v1CaseList(status = '') {
  const suffix = status ? '?status=' + encodeURIComponent(status) : '';
  return apiFetch('/api/v1/cases' + suffix);
}

export async function v1CaseGet(id) {
  return apiFetch('/api/v1/cases/' + encodeURIComponent(id));
}

export async function v1CaseCreate(payload) {
  return apiFetch('/api/v1/cases', { method: 'POST', body: payload });
}

export async function v1CaseUpdate(id, payload) {
  return apiFetch('/api/v1/cases/' + encodeURIComponent(id),
    { method: 'POST', body: payload });
}

export async function v1CaseObservable(id, payload) {
  return apiFetch('/api/v1/cases/' + encodeURIComponent(id) + '/observables',
    { method: 'POST', body: payload });
}

export async function contentPacks(limit = 20) {
  return apiFetch('/api/v1/content/packs?limit=' + encodeURIComponent(limit));
}

export async function v1AlertAck(ids, payload = {}) {
  return apiFetch('/api/v1/alerts/ack',
    { method: 'POST', body: { ids, ...payload } });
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
      timeout: 30000,
    });
    const data = await r.json().catch(() => ({}));
    return { ok: r.ok, status: r.status, error: data.error || '', ...data };
  } catch (e) {
    const timedOut = e && (e.name === 'AbortError'
      || /took too long|timed out/i.test(e.message || ''));
    return { ok: false, status: 0, error: timedOut ? 'timeout' : 'network' };
  }
}

export async function changePassword(currentPassword, newPassword, confirmPassword, otp) {
  try {
    const r = await req('/auth/password', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        current_password: currentPassword,
        new_password: newPassword,
        confirm_password: confirmPassword,
        otp: otp || undefined,
      }),
    });
    const data = await r.json().catch(() => ({}));
    return { ok: r.ok, status: r.status, error: data.error || '', ...data };
  } catch (_) { return { ok: false, status: 0, error: 'network' }; }
}

export async function logout() {
  try { await req('/auth/logout', { method: 'POST' }); } catch (_) {}
}
