// views/setup.js — resumable 5-stage first-run wizard.
//
// The in-tree setup API is deliberately small: GET returns completion state and
// per-step status, POST creates the bootstrap administrator. Network/TLS and
// data/protection are reviewed here as safe-default guidance; they are applied
// by the installer/control plane, not faked by this page.
import * as C from '../components.js';
import * as api from '../api.js';
import * as store from '../store.js';
import { normalizeCapabilities, passwordStrength, normalizeSetupDraft, sanitizeSetupDraft } from '../lib/format.js';
import { ensureCapabilities } from './settings.js';

const STEPS = [
  { id: 'system', label: 'System check', optional: false },
  { id: 'admin', label: 'Admin identity', optional: false },
  { id: 'tls', label: 'Network & TLS', optional: true },
  { id: 'data', label: 'Data & protection', optional: true },
  { id: 'review', label: 'Review & finish', optional: false },
];
const DRAFT_KEY = 'gossamer.setupDraft.v1';
let setupPromise = null;
let lastWiredStep = null;

function safeStep(n) {
  const v = Number(n);
  return Number.isInteger(v) && v >= 0 && v < STEPS.length ? v : 0;
}

function capsOf(state) {
  return normalizeCapabilities((state.capabilities && state.capabilities.data) || {});
}

function plainRemote() {
  const host = location.hostname || '';
  return location.protocol !== 'https:' && !['localhost', '127.0.0.1', '::1'].includes(host);
}

function checked(id) {
  const el = document.getElementById(id);
  return !!(el && el.checked);
}

function setupData(state) {
  return (state.setup && state.setup.data) || {};
}

function draftState(state) {
  return state.setupDraft || { status: 'idle', http: 0, data: null, error: '' };
}

function draftAvailable(state) {
  return draftState(state).status === 'ok';
}

function draftValues(state) {
  return normalizeSetupDraft(draftState(state).data);
}

function draftRaw(state) {
  const data = draftState(state).data;
  return (data && typeof data === 'object') ? data : {};
}

function draftSectionPresent(state, key) {
  const section = draftRaw(state)[key];
  return !!(section && typeof section === 'object' && Object.keys(section).length);
}

function draftUnavailableCallout(state) {
  const d = draftState(state);
  if (d.status === 'ok') return '';
  if (d.status === 'loading' || d.status === 'idle') return C.loading('Reading setup draft…');
  if (d.status === 'unavailable') {
    return C.callout('warn', 'Setup draft API not available',
      `The control plane answered HTTP ${C.esc(d.http || 404)} for <span class="mono">GET /api/v1/system/setup/draft</span>. Network/TLS and data/protection stay review-only; no draft is saved and nothing is applied.`);
  }
  if (d.status === 'forbidden') {
    return C.callout('warn', 'Administrator access required for setup drafts',
      C.esc(d.error || 'The draft endpoint rejected this session. No draft is shown and no change was attempted.'));
  }
  return C.callout('warn', 'Setup draft state unavailable',
    C.esc(d.error || 'The draft request failed. Nothing is saved or applied.'));
}

function draftStatusLine(state, section) {
  const d = draftState(state);
  if (d.notice && d.noticeSection === section) {
    return `<span id="setup${section === 'tls' ? 'Tls' : 'Data'}DraftStatus" class="action-msg ${C.esc(d.noticeKind || '')}" role="status" aria-live="polite" tabindex="-1">${C.esc(d.notice)}</span>`;
  }
  return `<span id="setup${section === 'tls' ? 'Tls' : 'Data'}DraftStatus" class="action-msg" role="status" aria-live="polite" tabindex="-1"></span>`;
}

function defaultTlsHostname() {
  const host = location.hostname || '';
  return ['localhost', '127.0.0.1', '::1'].includes(host) ? '' : host;
}

function draftFailureText(section, res) {
  const label = section === 'tls' ? 'Network & TLS' : 'Data & protection';
  if (res.status === 404 || res.status === 501) {
    return `The setup draft endpoint is not available in this control plane (HTTP ${res.status}). ${label} was not saved; the review-only guidance remains.`;
  }
  if (res.status === 401 || res.status === 403) {
    return `Step-up verification failed or administrator access is required (HTTP ${res.status}): ${res.error || 'the server rejected the request'}. ${label} was not saved.`;
  }
  return res.error || `The control plane rejected the ${label} draft. Nothing was saved or applied.`;
}

function stepState(data, id) {
  const rows = Array.isArray(data && data.steps) ? data.steps : [];
  const row = rows.find((s) => s && s.id === id);
  return row ? String(row.state || 'pending').toLowerCase() : 'unknown';
}

function stepBadge(state) {
  if (state === 'complete' || state === 'configured') return 'yes';
  if (state === 'pending' || state === 'draft') return 'warn';
  if (state === 'optional') return 'unknown';
  return 'unknown';
}

function stepText(state) {
  if (state === 'complete') return 'complete';
  if (state === 'configured') return 'configured';
  if (state === 'pending') return 'pending';
  if (state === 'draft') return 'draft saved';
  if (state === 'optional') return 'optional';
  return 'not reported';
}

function adminComplete(data) {
  return !!data.complete || ['complete', 'configured'].includes(stepState(data, 'admin'));
}

function serverStep(data) {
  if (data && data.complete) return 4;
  if (stepState(data, 'system') !== 'complete') return 0;
  if (!adminComplete(data)) return 1;
  if (stepState(data, 'tls') === 'pending') return 2;
  const protection = stepState(data, 'protection');
  if (protection !== 'configured' && protection !== 'complete') return 3;
  return 4;
}

function readDraft() {
  try {
    const raw = localStorage.getItem(DRAFT_KEY);
    if (!raw) return null;
    const data = JSON.parse(raw);
    return data && typeof data === 'object' ? data : null;
  } catch (_) { return null; }
}

function writeDraft(patch = {}) {
  try {
    const current = readDraft() || {};
    const next = {
      step: patch.step !== undefined ? safeStep(patch.step) : safeStep(current.step || 0),
      admin_username: patch.admin_username !== undefined
        ? String(patch.admin_username).slice(0, 64)
        : (current.admin_username || ''),
      skipped: { ...(current.skipped || {}), ...(patch.skipped || {}) },
      done: patch.done === true,
      updated: Date.now(),
    };
    // Passwords are deliberately never copied into the draft.
    localStorage.setItem(DRAFT_KEY, JSON.stringify(next));
  } catch (_) { /* storage is optional */ }
}

function clearDraft() {
  try { localStorage.removeItem(DRAFT_KEY); } catch (_) { /* optional */ }
}

function pageHead(actions = '') {
  return C.pagehead('Setup', 'Deployment setup',
    'Five short stages. Optional stages can be skipped, safe defaults are shown, and the wizard resumes where it left off.',
    actions || '<button type="button" class="btn" data-setup-refresh>Refresh</button>');
}

function setupFailure(state, title, body) {
  return `${pageHead()}
    <div class="setup-shell">
      ${C.callout('warn', title, body, '<button type="button" class="btn" data-setup-refresh>Retry</button>')}
      ${C.emptyState('No dead end: use what already works',
        'Supply Chain does not require Oculi. When the Oculi control plane is available, this setup page collects the bootstrap administrator and points to the remaining configuration.',
        '<a class="btn pri" href="#/sc-overview">Open Supply Chain</a><a class="btn" href="#/headless">Headless status</a>')}
    </div>`;
}

function standaloneSetup() {
  return `${pageHead('<a class="btn" href="#/sc-overview">Open Supply Chain</a><a class="btn" href="#/headless">Headless status</a>')}
    <div class="setup-shell">
      ${C.callout('warn', 'Oculi control plane not available',
        'This Web is running without an Oculi control plane. Setup calls are not attempted. Supply Chain findings, stored reports, and uploaded report rendering still work.',
        '<a class="btn pri" href="#/sc-overview">Open Supply Chain</a><a class="btn" href="#/headless">Headless status</a>')}
      ${C.emptyState('Oculi setup is not available in standalone Web',
        'This Web is running without an Oculi control plane. No setup API was called and no administrator was created.',
        '<a class="btn" href="#/headless">Headless status</a>')}
      <div class="panel"><h3>Connect an Oculi deployment</h3>
        <p class="dim">Install the Oculi server and point it at the <span class="mono">gossamer-web</span> assets. Oculi registers the SIEM tab through
          <span class="mono">GET /tabs</span> and exposes this setup API. No shell command is required from this page, and no SIEM data is fabricated while Oculi is absent.</p>
      </div>
    </div>`;
}

function stepper(step) {
  return C.stepper(STEPS, step, { clickable: true, label: 'Setup progress' });
}

function stageHeader(step, lede) {
  const meta = STEPS[step] || STEPS[0];
  return `<div class="setup-stage-head"><div class="eyebrow">Stage ${step + 1} of ${STEPS.length}</div><h2 id="setupStageTitle" tabindex="-1">${C.esc(meta.label)}</h2><p class="setup-lede">${lede}</p></div>`;
}

function navButtons(step, opts = {}) {
  const back = step > 0 ? `<button type="button" class="btn" data-setup-back>Back</button>` : '';
  const skip = opts.skipLabel ? `<button type="button" class="btn" data-setup-skip>${C.esc(opts.skipLabel)}</button>` : '';
  const next = opts.nextLabel ? `<button type="button" class="btn pri" data-setup-next>${C.esc(opts.nextLabel)}</button>` : '';
  return `<div class="setup-actions">${back}<span class="spacer"></span>${skip}${next}${opts.extra || ''}</div>`;
}

function systemStage(state, data) {
  const caps = capsOf(state);
  const capsState = (state.capabilities && state.capabilities.status) || 'unknown';
  const setupApi = state.setup && state.setup.status === 'ok' ? 'complete' : 'unknown';
  const rows = [
    C.capabilityRow('Setup API', setupApi === 'complete' ? 'yes' : 'warn', 'GET /api/v1/system/setup'),
    C.capabilityRow('Setup draft API', draftAvailable(state) ? 'yes' : draftState(state).status === 'loading' ? 'unknown' : 'warn', 'GET/PUT /api/v1/system/setup/draft'),
    C.capabilityRow('Capabilities API', capsState === 'available' ? 'yes' : capsState === 'unknown' ? 'unknown' : 'warn', 'GET /api/v1/system/capabilities'),
    C.capabilityRow('Storage', caps.storage.state, caps.storage.backend || ''),
    C.capabilityRow('Identity', caps.identity.state, [caps.identity.local === 'yes' ? 'local' : '', caps.identity.oidc === 'yes' ? 'OIDC' : '', caps.identity.saml === 'yes' ? 'SAML' : ''].filter(Boolean).join(' · ')),
    C.capabilityRow('TLS', stepBadge(stepState(data, 'tls')), stepText(stepState(data, 'tls'))),
    C.capabilityRow('Protection', stepBadge(stepState(data, 'protection')), stepText(stepState(data, 'protection'))),
    C.capabilityRow('Web consumer', caps.web),
    C.capabilityRow('Offline-first', caps.offline),
  ].join('');
  const warnings = [];
  if (capsState !== 'available') {
    warnings.push(C.callout('warn', 'Capability checks are limited',
      'The capabilities endpoint did not answer successfully. You can continue, but Settings will remain unavailable until it does. No capability is treated as healthy by default.'));
  }
  if (data && data.complete) {
    warnings.push(C.callout('ok', 'Setup is already complete', 'An administrator exists according to the control plane. You can review the stages or leave without changing anything.'));
  }
  return `${stageHeader(0, 'Confirm what this Oculi build can do before creating the first administrator.')}
    ${warnings.join('')}
    <div class="panel"><h3>System check</h3><div class="cap-list">${rows}</div>
      <div class="mnote">Checks are read-only. Missing capabilities are shown as warnings, never as success.</div>
    </div>
    <div class="setup-defaults"><h3>Safe defaults</h3>
      <ul class="setup-list">
        <li>Keep the dashboard on loopback until TLS and administrator access are in place.</li>
        <li>Use TLS for any listener that receives sensors over a network.</li>
        <li>Retention defaults to 30 days when the server does not report a value.</li>
        <li>Protection is optional at setup, but an off-site copy and an offline recovery kit are required before relying on it.</li>
      </ul>
    </div>
    ${navButtons(0, { nextLabel: 'Continue' })}`;
}

function adminStage(state, data) {
  const caps = capsOf(state);
  const draft = readDraft() || {};
  if (adminComplete(data)) {
    return `${stageHeader(1, 'The bootstrap administrator is already recorded by the control plane.')}
      ${C.callout('ok', 'Administrator already configured',
        'Oculi reports an administrator. This wizard will not attempt a second bootstrap call, which the server rejects with HTTP 409.',
        '<button type="button" class="btn" data-setup-next>Continue</button>')}
      <div class="panel"><h3>Identity providers</h3>
        ${C.capabilityRow('Local identity', caps.identity.local)}
        ${C.capabilityRow('OIDC', caps.identity.oidc)}
        ${C.capabilityRow('SAML', caps.identity.saml)}
        <div class="mnote">Role and password changes are managed from Settings › Identity & Access after sign-in.</div>
      </div>`;
  }
  const ssoOnly = caps.identity.local === 'no' && (caps.identity.oidc === 'yes' || caps.identity.saml === 'yes');
  const open = plainRemote();
  return `${stageHeader(1, 'Create the first local administrator. This is the only setup stage that writes to the control plane.')}
    ${open ? C.callout('bad', 'Plain HTTP on a non-loopback address',
      'The administrator password would be sent over an unencrypted connection. Move the dashboard to loopback or TLS before continuing, or acknowledge the transport risk below.') : ''}
    ${ssoOnly ? C.callout('warn', 'Local sign-in is reported as disabled',
      'SSO is configured, but Oculi’s bootstrap setup API creates a local administrator. Create one here so you can sign in and finish configuration, or skip and use your identity provider if it already works.') : ''}
    <form id="setupAdminForm" class="setup-card" novalidate>
      <div class="form-grid">
        ${C.field({ id: 'setupAdminUser', label: 'Administrator username', value: draft.admin_username || 'admin', required: true, autocomplete: 'username', help: 'Letters, numbers, dot, dash, or underscore.' })}
        ${C.field({ id: 'setupAdminPass', label: 'Password', type: 'password', required: true, autocomplete: 'new-password', help: 'At least 12 characters. Never stored by this browser.' })}
        ${C.field({ id: 'setupAdminConfirm', label: 'Confirm password', type: 'password', required: true, autocomplete: 'new-password' })}
      </div>
      <div id="setupPasswordHint" class="password-hint" aria-live="polite"></div>
      ${open ? C.field({ id: 'setupHttpAck', label: 'I understand this password will cross a plain HTTP connection.', type: 'checkbox', help: 'Only enable this on a trusted local network. TLS or loopback is strongly preferred.' }) : ''}
      <div id="setupAdminError" class="form-error" role="alert"></div>
      <div class="setup-actions">
        <button type="button" class="btn" data-setup-back>Back</button>
        <span class="spacer"></span>
        <button type="button" class="btn" data-setup-skip data-setup-skip-admin>Skip for now</button>
        <button type="submit" class="btn pri" id="setupAdminSubmit">Create administrator</button>
      </div>
      <div class="mnote">The password is read from this form and sent once to <span class="mono">POST /api/v1/system/setup</span>. It is not written to local storage, a URL, or the Web state store.</div>
    </form>`;
}

function fail(message, fieldId) {
  const err = new Error(message);
  err.fieldId = fieldId;
  throw err;
}

function draftFormId(section) {
  return section === 'tls' ? 'setupTlsForm' : 'setupDataForm';
}

function draftErrorId(section) {
  return section === 'tls' ? 'setupTlsDraftError' : 'setupDataDraftError';
}

function draftStatusId(section) {
  return section === 'tls' ? 'setupTlsDraftStatus' : 'setupDataDraftStatus';
}

function clearDraftInvalid(section) {
  const form = document.getElementById(draftFormId(section));
  if (!form) return;
  form.querySelectorAll('[aria-invalid="true"]').forEach((el) => el.removeAttribute('aria-invalid'));
}

function showDraftError(section, err) {
  const box = document.getElementById(draftErrorId(section));
  if (box) box.textContent = api.errorText(err, 'The request failed.');
  const status = document.getElementById(draftStatusId(section));
  if (status) {
    status.className = 'action-msg bad';
    status.textContent = 'Draft not saved.';
  }
  if (err.fieldId) {
    const field = document.getElementById(err.fieldId);
    if (field) {
      field.setAttribute('aria-invalid', 'true');
      field.focus();
    }
  } else {
    const form = document.getElementById(draftFormId(section));
    const first = form && form.querySelector('input:not([type="hidden"]), select');
    if (first) first.focus();
  }
}

function readTlsDraft() {
  const enabled = checked('setupTlsEnabled');
  const mode = val('setupTlsMode') || 'self-signed';
  if (!['self-signed', 'existing', 'disabled'].includes(mode)) {
    fail('Choose a valid certificate source.', 'setupTlsMode');
  }
  if (enabled && mode === 'disabled') {
    fail('Choose a certificate source or turn off TLS for this draft.', 'setupTlsMode');
  }
  const hostname = val('setupTlsHostname').trim();
  if (enabled && !hostname) fail('A public hostname is required when TLS is enabled.', 'setupTlsHostname');
  if (hostname && (hostname.includes('://') || /[\s/\\]/.test(hostname)
    || !/^[A-Za-z0-9.:\-\[\]]{1,253}$/.test(hostname))) {
    fail('Hostname must not include a scheme, path, spaces, or invalid characters.', 'setupTlsHostname');
  }
  const listenHost = val('setupTlsListen').trim() || '127.0.0.1';
  if (!/^[A-Za-z0-9.:\-\[\]]{1,64}$/.test(listenHost)) {
    fail('Listener bind address must be a hostname or IP address without a scheme or path.', 'setupTlsListen');
  }
  const port = Number(val('setupTlsPort'));
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    fail('HTTPS port must be an integer between 1 and 65535.', 'setupTlsPort');
  }
  const certPath = val('setupTlsCertPath').trim();
  if (certPath.length > 512 || /[\u0000-\u001f]/.test(certPath) || /-----BEGIN/.test(certPath)) {
    fail('Certificate path must be a path, not certificate contents.', 'setupTlsCertPath');
  }
  if (enabled && mode === 'existing' && !certPath) {
    fail('A certificate path is required when using an existing certificate.', 'setupTlsCertPath');
  }
  return {
    enabled: enabled && mode !== 'disabled',
    mode,
    hostname,
    listen_host: listenHost,
    port,
    cert_path: certPath,
  };
}

function validateDraftEndpoint(value, kind) {
  const v = String(value || '').trim();
  if (!v) fail('An off-site endpoint/server is required for the selected target kind.', 'setupDraftOffsiteEndpoint');
  if (v.length > 512 || /\s/.test(v)) fail('Off-site endpoint must be 512 characters or fewer and contain no whitespace.', 'setupDraftOffsiteEndpoint');
  if (kind === 'smb') {
    if (v.includes('://') || /[\s/\\]/.test(v)) {
      fail('SMB endpoint must be a hostname or IP address, not a URL or path.', 'setupDraftOffsiteEndpoint');
    }
    return v;
  }
  let url;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(v) ? v : `https:${'//'}${v}`);
  } catch (_) {
    fail('S3 endpoint must be a hostname or an HTTP(S) URL.', 'setupDraftOffsiteEndpoint');
  }
  if (!['http:', 'https:'].includes(url.protocol)) {
    fail('S3 endpoint must use HTTP or HTTPS.', 'setupDraftOffsiteEndpoint');
  }
  if (url.username || url.password || url.search || url.hash) {
    fail('Do not embed credentials, query strings, or fragments in the endpoint.', 'setupDraftOffsiteEndpoint');
  }
  return v;
}

function readDataDraft() {
  const retention = Number(val('setupDraftRetention'));
  if (!Number.isInteger(retention) || retention < 1 || retention > 3650) {
    fail('Retention must be an integer between 1 and 3650 days.', 'setupDraftRetention');
  }
  const backend = val('setupDraftStorage').trim();
  if (backend && !/^[A-Za-z0-9_-]{1,64}$/.test(backend)) {
    fail('Storage backend must use letters, numbers, dash, or underscore.', 'setupDraftStorage');
  }
  const enabled = checked('setupDraftProtectionEnabled');
  const offsiteKind = val('setupDraftOffsiteKind') || 'none';
  if (!['none', 'smb', 's3', 'usb'].includes(offsiteKind)) {
    fail('Choose a valid off-site target kind.', 'setupDraftOffsiteKind');
  }
  if (!enabled && offsiteKind !== 'none') {
    fail('Enable the protection draft or set the off-site kind to none.', 'setupDraftProtectionEnabled');
  }
  const needsEndpoint = offsiteKind === 'smb' || offsiteKind === 's3';
  const endpoint = needsEndpoint ? validateDraftEndpoint(val('setupDraftOffsiteEndpoint'), offsiteKind) : '';
  const bucket = (offsiteKind === 'smb' || offsiteKind === 's3') ? val('setupDraftOffsiteBucket').trim() : '';
  if ((offsiteKind === 'smb' || offsiteKind === 's3') && !bucket) {
    fail(offsiteKind === 'smb' ? 'A share is required for an SMB off-site draft.' : 'A bucket is required for an S3 off-site draft.', 'setupDraftOffsiteBucket');
  }
  if (bucket.length > 255) fail('Bucket/share must be 255 characters or fewer.', 'setupDraftOffsiteBucket');
  const region = offsiteKind === 's3' ? val('setupDraftOffsiteRegion').trim() : '';
  if (region && !/^[A-Za-z0-9-]{1,64}$/.test(region)) {
    fail('Region must use letters, numbers, or dashes.', 'setupDraftOffsiteRegion');
  }
  const path = offsiteKind === 'none' ? '' : val('setupDraftOffsitePath').trim();
  if (path.length > 512 || /[\u0000-\u001f]/.test(path) || path.includes('..')) {
    fail('Path/prefix must be 512 characters or fewer and must not contain control characters or "..".', 'setupDraftOffsitePath');
  }
  return {
    data: {
      retention_days: retention,
      storage_backend: backend,
    },
    protection: {
      enabled,
      offsite_kind: offsiteKind,
      offsite_endpoint: endpoint,
      offsite_bucket: bucket,
      offsite_region: region,
      offsite_path: path,
    },
  };
}

function tlsDraftForm(state) {
  if (!draftAvailable(state)) return '';
  const d = draftValues(state).tls;
  const hostname = d.hostname || defaultTlsHostname();
  const listenOptions = [
    { value: '127.0.0.1', label: 'Loopback only (recommended)' },
    { value: '0.0.0.0', label: 'All IPv4 interfaces' },
    { value: '::', label: 'All IPv6 interfaces' },
  ];
  if (d.listen_host && !listenOptions.some((o) => o.value === d.listen_host)) {
    listenOptions.push({ value: d.listen_host, label: d.listen_host });
  }
  return `<form id="setupTlsForm" class="setup-card" novalidate>
    <div class="panel"><h3>Network &amp; TLS draft</h3>
      <div class="form-grid">
        ${C.field({ id: 'setupTlsEnabled', label: 'Require TLS for the dashboard', type: 'checkbox', checked: d.enabled, help: 'Draft intent only. Saving does not turn TLS on.' })}
        ${C.field({ id: 'setupTlsMode', label: 'Certificate source', type: 'select', value: d.mode, options: [
          { value: 'self-signed', label: 'Self-signed certificate' },
          { value: 'existing', label: 'Existing certificate' },
          { value: 'disabled', label: 'TLS disabled for now' },
        ], help: 'The installer or Oculi service must apply the certificate after review.' })}
        ${C.field({ id: 'setupTlsListen', label: 'Listener bind address', type: 'select', value: d.listen_host, options: listenOptions, help: 'Draft bind intent. Keep loopback until TLS and administrator access are in place.' })}
        ${C.field({ id: 'setupTlsHostname', label: 'Public hostname', value: hostname, required: d.enabled, autocomplete: 'off', help: 'Hostname only, no scheme or path. Used for the certificate and sensor enrollment.' })}
        ${C.field({ id: 'setupTlsPort', label: 'HTTPS port', type: 'number', value: d.port, min: 1, max: 65535, help: 'Draft listener port. No listener is bound by this form.' })}
        ${C.field({ id: 'setupTlsCertPath', label: 'Certificate path on server', value: d.cert_path, optional: true, autocomplete: 'off', help: 'A path, not certificate contents. Private keys and passwords never belong in a draft.' })}
      </div>
      <div class="setup-draft-strip">${C.statusPill('warn', 'draft only')}<span>Draft saved, not applied. The listener and certificate stay unchanged until the installer/Oculi service applies them and the control plane reports the result.</span></div>
      <div id="setupTlsDraftError" class="form-error" role="alert"></div>
      <div class="setup-actions"><button type="submit" class="btn pri" id="setupTlsDraftSave">Save draft</button>${draftStatusLine(state, 'tls')}</div>
      <div class="mnote">This form never writes to <span class="mono">POST /api/v1/system/setup</span>. The administrator bootstrap call remains unchanged and submits only the username and password.</div>
    </div>
  </form>`;
}

function dataDraftForm(state) {
  if (!draftAvailable(state)) return '';
  const v = draftValues(state);
  const d = v.data;
  const off = v.protection;
  const storageOptions = [
    { value: '', label: 'Server default' },
    { value: 'sqlite', label: 'SQLite' },
    { value: 'postgres', label: 'PostgreSQL' },
  ];
  if (d.storage_backend && !storageOptions.some((o) => o.value === d.storage_backend)) {
    storageOptions.push({ value: d.storage_backend, label: d.storage_backend });
  }
  return `<form id="setupDataForm" class="setup-card" novalidate>
    <div class="panel"><h3>Data &amp; protection draft</h3>
      <fieldset class="fieldset"><legend>Retention &amp; storage</legend>
        <div class="form-grid">
          ${C.field({ id: 'setupDraftRetention', label: 'Retention (days)', type: 'number', value: d.retention_days, min: 1, max: 3650, help: 'Draft target. The server remains authoritative until the policy is applied.' })}
          ${C.field({ id: 'setupDraftStorage', label: 'Storage backend', type: 'select', value: d.storage_backend, options: storageOptions, help: 'Backend choice only. Database URLs and passwords are never accepted here.' })}
        </div>
      </fieldset>
      <fieldset class="fieldset"><legend>Protection intent</legend>
        ${C.field({ id: 'setupDraftProtectionEnabled', label: 'Enable the protection draft', type: 'checkbox', checked: off.enabled, help: 'Draft only. This page does not configure a backup target or claim a backup exists.' })}
        ${C.field({ id: 'setupDraftOffsiteKind', label: 'Intended off-site target kind', type: 'select', value: off.offsite_kind, options: [
          { value: 'none', label: 'None (local only)' },
          { value: 'smb', label: 'SMB share' },
          { value: 's3', label: 'S3-compatible' },
          { value: 'usb', label: 'Removable media moved off-site' },
        ], help: 'Intent only. Off-site state is reported by the control plane after the target is configured and verified.' })}
        <div class="form-grid" data-setup-offsite-fields${off.offsite_kind === 'none' ? ' hidden' : ''}>
          ${C.field({ id: 'setupDraftOffsiteEndpoint', label: 'Endpoint / server', value: off.offsite_endpoint, optional: true, autocomplete: 'off', help: 'Host or HTTP(S) URL. Do not include credentials in the URL.' })}
          ${C.field({ id: 'setupDraftOffsiteBucket', label: 'Bucket / share', value: off.offsite_bucket, optional: true, autocomplete: 'off' })}
          ${C.field({ id: 'setupDraftOffsiteRegion', label: 'Region (S3)', value: off.offsite_region, optional: true, autocomplete: 'off' })}
          ${C.field({ id: 'setupDraftOffsitePath', label: 'Path / prefix', value: off.offsite_path, optional: true, autocomplete: 'off' })}
        </div>
        <div class="field-help">No passwords, keys, or tokens are accepted in this draft. Configure write-only credentials after sign-in in Settings › Protection.</div>
      </fieldset>
      <div class="setup-draft-strip">${C.statusPill('warn', 'draft only')}<span>Draft saved, not applied. Retention, storage, and protection state stay exactly as the control plane reports them.</span></div>
      <div id="setupDataDraftError" class="form-error" role="alert"></div>
      <div class="setup-actions"><button type="submit" class="btn pri" id="setupDataDraftSave">Save draft</button>${draftStatusLine(state, 'data')}</div>
      <div class="mnote">The draft endpoint stores non-secret fields only. It never changes the administrator bootstrap call or applies a network, TLS, retention, or protection change.</div>
    </div>
  </form>`;
}

async function saveDraftStage(section, btn) {
  const isTls = section === 'tls';
  clearDraftInvalid(section);
  const errorBox = document.getElementById(draftErrorId(section));
  if (errorBox) errorBox.textContent = '';
  let patch;
  try {
    patch = isTls ? readTlsDraft() : readDataDraft();
  } catch (err) {
    showDraftError(section, err);
    return;
  }
  const base = sanitizeSetupDraft(draftRaw(store.state));
  const next = { ...base, [isTls ? 'tls' : 'data']: { ...(base[isTls ? 'tls' : 'data'] || {}), ...(isTls ? patch : patch.data) } };
  if (!isTls) next.protection = { ...(base.protection || {}), ...patch.protection };
  btn.disabled = true;
  btn.textContent = 'Saving…';
  const status = document.getElementById(draftStatusId(section));
  if (status) { status.className = 'action-msg'; status.textContent = 'Saving draft…'; }
  const res = await api.saveSetupDraft(sanitizeSetupDraft(next));
  const rejected = res.ok && res.data && (res.data.ok === false || res.data.success === false);
  if (!res.ok || rejected) {
    const text = rejected
      ? ((res.data && (res.data.error || res.data.message)) || 'The control plane reported that the draft was not saved. Nothing was applied.')
      : draftFailureText(section, res);
    if (errorBox) errorBox.textContent = text;
    if (status) { status.className = 'action-msg ' + (res.status === 404 || res.status === 501 || rejected ? 'warn' : 'bad'); status.textContent = text; }
    btn.disabled = false;
    btn.textContent = 'Save draft';
    return;
  }
  const returned = res.data && typeof res.data === 'object'
    ? (res.data.draft && typeof res.data.draft === 'object' ? res.data.draft : res.data)
    : null;
  const data = returned && Object.keys(returned).length
    ? { ...base, ...sanitizeSetupDraft(returned) }
    : next;
  const label = isTls ? 'Network & TLS' : 'Data & protection';
  store.set({
    setupDraft: {
      status: 'ok',
      http: res.status,
      data,
      error: '',
      at: Date.now(),
      notice: `${label} draft saved, not applied.`,
      noticeKind: 'warn',
      noticeSection: section,
    },
  });
  C.toast(`${label} draft saved; nothing was applied.`, 'warn', 9000);
  setTimeout(() => {
    const el = document.getElementById(draftStatusId(section));
    if (el) el.focus();
  }, 0);
}

function draftReviewPanel(state) {
  if (!draftAvailable(state)) {
    const callout = draftUnavailableCallout(state);
    return callout ? `<div class="panel"><h3>Drafts</h3>${callout}</div>` : '';
  }
  const tls = draftSectionPresent(state, 'tls');
  const data = draftSectionPresent(state, 'data') || draftSectionPresent(state, 'protection');
  if (!tls && !data) {
    return `<div class="panel"><h3>Saved drafts · not applied</h3><p class="dim">No setup draft has been saved. Optional stages remain skippable and nothing is reported as applied.</p></div>`;
  }
  return `<div class="panel setup-draft-summary"><h3>Saved drafts · not applied</h3>
    ${tls ? '<div class="kv"><span>Network &amp; TLS</span><b>draft saved, not applied</b></div>' : ''}
    ${data ? '<div class="kv"><span>Data &amp; protection</span><b>draft saved, not applied</b></div>' : ''}
    <div class="mnote">A saved draft is intent only. It is not a listener change, certificate reload, retention policy, or protection target. Apply it through the installer/Oculi service and re-check the control plane.</div>
  </div>`;
}

function tlsStage(state, data) {
  const tls = stepState(data, 'tls');
  const host = location.hostname || 'this host';
  const remote = plainRemote();
  const editable = draftAvailable(state);
  return `${stageHeader(2, editable
    ? 'Record the listener and TLS intent as a draft. Saving the draft does not bind a listener, load a certificate, or apply network changes.'
    : 'Review the listener and TLS posture. The setup draft API is not available, so this stage stays review-only; no network or certificate change is attempted.')}
    ${remote ? C.callout('warn', 'Plain HTTP on a non-loopback address',
      'The dashboard is currently served over HTTP on a host that is not loopback. Put TLS in front of Oculi before accepting remote sensors or administrators.') : ''}
    ${draftUnavailableCallout(state)}
    ${tlsDraftForm(state)}
    <div class="grid2">
      <div class="panel"><h3>Current listener</h3>
        <div class="kv"><span>Origin</span><b class="mono">${C.esc(location.origin)}</b></div>
        <div class="kv"><span>Protocol</span><b>${C.esc(location.protocol.replace(':', '') || 'unknown')}</b></div>
        <div class="kv"><span>Host</span><b class="mono">${C.esc(host)}</b></div>
        <div class="kv"><span>TLS state</span><b>${C.capabilityBadge(stepBadge(tls), stepText(tls))}</b></div>
        <div class="mnote">The control plane reports TLS as ${C.esc(stepText(tls))}. The draft above is not applied state. Certificate and listener changes are applied by the installer/Oculi service, not by this wizard.</div>
      </div>
      <div class="panel"><h3>Recommended posture</h3>
        <ul class="setup-list">
          <li>Bind the dashboard to loopback unless remote administration is intentional.</li>
          <li>Use a certificate your administrators can verify; do not disable verification to make a browser warning go away.</li>
          <li>Keep the sensor ingest endpoint on TLS as well. A protected dashboard with plaintext ingest still leaks events.</li>
          <li>Set a stable hostname before enrolling sensors so certificates and bookmarks do not change.</li>
        </ul>
      </div>
    </div>
    ${navButtons(2, { skipLabel: 'Skip optional step', nextLabel: 'Continue' })}`;
}

function dataStage(state, data) {
  const caps = capsOf(state);
  const protection = stepState(data, 'protection');
  const editable = draftAvailable(state);
  return `${stageHeader(3, editable
    ? 'Record retention, storage, and protection intent as a draft. Saving the draft does not change policy, configure a target, or claim a backup exists.'
    : 'Review retention and protection defaults. The setup draft API is not available, so this stage stays review-only and can be finished after sign-in.')}
    ${draftUnavailableCallout(state)}
    ${dataDraftForm(state)}
    <div class="grid2">
      <div class="panel"><h3>Data</h3>
        <div class="kv"><span>Storage</span><b>${C.capabilityBadge(caps.storage.state, caps.storage.backend || undefined)}</b></div>
        <div class="kv"><span>Default retention</span><b>30 days</b></div>
        <div class="kv"><span>Retention source</span><b>Oculi server policy</b></div>
        <div class="mnote">Retention is enforced by the server. The draft above is not a policy change. If the control plane does not report a retention value, this wizard shows the safe default rather than claiming it is configured.</div>
      </div>
      <div class="panel"><h3>Protection</h3>
        <div class="kv"><span>Protection capability</span><b>${C.capabilityBadge(caps.backup.state)}</b></div>
        <div class="kv"><span>Off-site backup</span><b>${C.capabilityBadge(caps.backup.offsite === 'no' ? 'warn' : caps.backup.offsite, caps.backup.offsite === 'no' ? 'absent' : undefined)}</b></div>
        <div class="kv"><span>Setup step</span><b>${C.capabilityBadge(stepBadge(protection), stepText(protection))}</b></div>
        <div class="mnote">Local protection is not an off-site backup. Configure a target, verify a backup, and store the recovery kit offline from Settings › Protection after the administrator signs in.</div>
      </div>
    </div>
    <div class="setup-defaults"><h3>Safe defaults</h3>
      <ul class="setup-list">
        <li>Keep 30 days of events unless policy or storage capacity requires otherwise.</li>
        <li>Prefer local protection plus a separate off-site target; mark off-site only when it actually exists.</li>
        <li>Do not consider setup complete until a recovery kit is stored offline.</li>
      </ul>
    </div>
    ${navButtons(3, { skipLabel: 'Skip optional step', nextLabel: 'Continue' })}`;
}

function summaryRows(state, data) {
  const draft = readDraft() || {};
  const skipped = draft.skipped || {};
  const tlsDraft = draftSectionPresent(state, 'tls');
  const dataDraft = draftSectionPresent(state, 'data');
  const tlsState = stepState(data, 'tls');
  const protectionState = stepState(data, 'protection');
  const rows = [
    ['System check', 'complete', 'Capabilities and setup API checked'],
    ['Admin identity', adminComplete(data) ? 'complete' : skipped.admin ? 'skipped' : 'pending',
      adminComplete(data) ? 'Administrator recorded by Oculi' : 'Bootstrap administrator is not recorded'],
    ['Network & TLS', tlsDraft ? 'draft' : tlsState === 'complete' ? 'complete' : skipped.tls ? 'skipped' : stepText(tlsState),
      tlsDraft ? 'Draft saved; live TLS is unchanged until applied' : tlsState === 'complete' ? 'TLS reported complete' : 'Listener/certificate work remains installer-managed'],
    ['Data & protection', dataDraft ? 'draft' : protectionState === 'configured' || protectionState === 'complete' ? 'complete' : skipped.data ? 'skipped' : 'optional',
      dataDraft ? 'Draft saved; retention and protection are unchanged until applied' : 'Configure retention, off-site protection, and a recovery kit from Settings'],
  ];
  return rows.map(([label, st, detail]) => `<div class="setup-summary-row"><span>${C.esc(label)}</span>${C.capabilityBadge(stepBadge(st === 'skipped' ? 'optional' : st === 'pending' ? 'pending' : st), st)}<span class="dim">${C.esc(detail)}</span></div>`).join('');
}

function reviewStage(state, data) {
  if (data.complete) return completionScreen(state, data);
  const draft = readDraft() || {};
  const skipped = draft.skipped || {};
  const adminDone = adminComplete(data);
  return `${stageHeader(4, 'Review what is complete, what was skipped, and what remains before leaving setup.')}
    ${!adminDone ? C.callout('warn', 'Setup is not complete',
      'No bootstrap administrator is recorded. Oculi will keep the setup surface available, but administrative pages remain unavailable until an administrator exists. You can go back or continue to Supply Chain without pretending setup finished.',
      '<button type="button" class="btn" data-setup-step="1">Return to admin identity</button>') : ''}
    <div class="panel setup-review"><h3>Stage summary</h3>${summaryRows(state, data)}
      <div class="mnote">Skipped optional stages remain available in Settings. No skipped stage is reported as complete, and a saved draft is not applied state.</div>
    </div>
    ${draftReviewPanel(state)}
    <div class="panel"><h3>Finish</h3>
      <p class="dim">Oculi records setup completion when the administrator exists; there is no separate finalization call to fake. If you continue now, the setup surface stays reachable at <span class="mono">#/setup</span>.</p>
      <div class="setup-actions">
        <button type="button" class="btn" data-setup-back>Back</button>
        <span class="spacer"></span>
        ${!adminDone && !skipped.admin ? '<a class="btn" href="#/setup?step=1">Finish admin setup</a>' : ''}
        <a class="btn pri" href="${state.siemAvailable ? '#/overview' : '#/sc-overview'}">Continue to Web</a>
      </div>
    </div>`;
}

function firstRunChecklist(state) {
  const rows = [
    ['Connect your identity provider', 'OIDC, SAML, and SCIM keep users and roles out of local scripts.', '#/settings/identity', 'Identity'],
    ['Add a data source', 'Enable a sensor, collector, or agent and confirm events are arriving.', '#/settings/sensors', 'Sensors'],
    ['Choose retention', 'Set the hot retention window before production data accumulates.', '#/settings/data', 'Data'],
    ['Verify backup', 'Run one backup and store the recovery kit offline.', '#/settings/protection', 'Protection'],
    ['Review the first alert', 'Triage one alert and confirm the case workflow fits your team.', '#/alerts', 'Alerts'],
  ];
  return `<div class="panel"><h3>First-run checklist</h3>
    <div class="setup-next">${rows.map(([title, copy, href, label]) => `<div class="setup-next-row">
      <div><b>${C.esc(title)}</b><span>${C.esc(copy)}</span></div>
      <a class="btn" href="${C.esc(href)}">${C.esc(label)}</a>
    </div>`).join('')}</div>
    <div class="mnote">These are the operational steps that turn a working server into a usable security workflow. Optional steps stay available in Settings.</div>
  </div>`;
}

function completionScreen(state, data) {
  // The draft API always returns a document; only `configured` means one
  // was actually saved.
  const drafts = Boolean(draftRaw(state).configured)
    && (draftSectionPresent(state, 'tls')
      || draftSectionPresent(state, 'data'));
  return `<div class="setup-complete">
    <div class="setup-checkmark" aria-hidden="true">✓</div>
    <div class="eyebrow">Setup</div>
    <h2>Setup complete</h2>
    <p>An administrator is recorded by the control plane. Optional stages can be finished from Settings at any time.</p>
    ${drafts ? C.callout('warn', 'Saved drafts are not applied',
      'The Network/TLS and Data & protection drafts are stored on the server but have not changed the live configuration. Applying writes the safe subset to the server config and needs a restart; the rest stays with the installer.',
      '<button type="button" class="btn pri" data-setup-draft-apply>Apply drafts</button><button type="button" class="btn" data-setup-draft-discard>Discard drafts</button>') : ''}
    <div class="setup-complete-actions">
      <a class="btn pri" href="${state.siemAvailable ? '#/overview' : '#/sc-overview'}">${state.siemAvailable ? 'Open SIEM' : 'Open Supply Chain'}</a>
      <a class="btn" href="#/settings">Open Settings</a>
      <a class="btn" href="#/settings/protection">Protection</a>
      <a class="btn" href="#/sc-overview">Supply Chain</a>
    </div>
  </div>
  <div class="panel"><h3>Recorded stages</h3>${summaryRows(state, data)}
    <div class="mnote">This page is a read-back of the control plane. It does not claim network, TLS, or protection work that the server did not report.</div>
    <div class="setup-actions"><button type="button" class="btn" data-setup-step="0">Review setup checks</button><button type="button" class="btn" data-setup-refresh>Refresh</button></div>
  </div>
  ${firstRunChecklist(state)}
  ${draftReviewPanel(state)}`;
}

export function renderSetup(state) {
  if (!state.siemAvailable) return standaloneSetup();
  const status = (state.setup && state.setup.status) || 'idle';
  if (status === 'loading' || status === 'idle') {
    return `${pageHead()}<div class="setup-shell">${C.loading('Reading setup state…')}</div>`;
  }
  if (status === 'unavailable') {
    const http = Number((state.setup && state.setup.http) || 0);
    const detail = http === 404 || http === 501
      ? 'The setup API is not available on this server.'
      : http >= 500
        ? `The setup API returned a server error (HTTP ${C.esc(http)}).`
        : http
          ? `The setup API returned HTTP ${C.esc(http)}.`
          : 'The setup API did not answer.';
    return setupFailure(state, 'Oculi setup API is unavailable',
      `${detail} No administrator creation or configuration write was attempted.`);
  }
  if (status === 'forbidden') {
    return setupFailure(state, 'Administrator access required',
      C.esc((state.setup && state.setup.error) || 'The setup endpoint rejected this session. No changes were attempted.'));
  }
  if (status === 'error') {
    return setupFailure(state, 'Setup state unavailable',
      C.esc((state.setup && state.setup.error) || 'The setup request failed.'));
  }
  const data = setupData(state);
  const step = safeStep(state.setupStep);
  return `${pageHead()}
    <div class="setup-shell">
      ${stepper(step)}
      <div class="setup-stage" aria-live="polite">
        ${step === 0 ? systemStage(state, data)
          : step === 1 ? adminStage(state, data)
            : step === 2 ? tlsStage(state, data)
              : step === 3 ? dataStage(state, data)
                : reviewStage(state, data)}
      </div>
    </div>`;
}

export async function loadSetup(force = false) {
  if (!store.state.siemAvailable) {
    store.set({ setup: { status: 'unavailable', http: 0, data: null, error: 'Oculi server is unreachable. Check that the service is running.', at: Date.now() } });
    return;
  }
  if (setupPromise) return setupPromise;
  const current = store.state.setup || {};
  if (!current.data || force) {
    const draftCurrent = store.state.setupDraft || {};
    store.set({
      setup: { ...current, status: current.data ? current.status : 'loading', error: '' },
      setupDraft: {
        ...draftCurrent,
        status: draftCurrent.status === 'ok' && !force ? 'ok' : 'loading',
        error: '',
      },
    });
  }
  // The optional draft is loaded in parallel and never blocks the bootstrap
  // administrator flow. If it is slow or absent, the setup page still works
  // and renders the explicit review-only fallback.
  api.setupDraft().then((draftRes) => {
    if (draftRes.ok) {
      const rawDraft = draftRes.data && typeof draftRes.data === 'object'
        ? (draftRes.data.draft && typeof draftRes.data.draft === 'object' ? draftRes.data.draft : draftRes.data)
        : {};
      store.set({
        setupDraft: {
          status: 'ok',
          http: draftRes.status,
          data: sanitizeSetupDraft(rawDraft),
          error: '',
          at: Date.now(),
        },
      });
    } else {
      const draftStatus = draftRes.status === 404 || draftRes.status === 501 ? 'unavailable'
        : draftRes.status === 401 || draftRes.status === 403 ? 'forbidden' : 'error';
      store.set({
        setupDraft: {
          ...(store.state.setupDraft || {}),
          status: draftStatus,
          http: draftRes.status,
          error: draftRes.error,
          at: Date.now(),
        },
      });
    }
  }).catch((e) => {
    store.set({
      setupDraft: {
        ...(store.state.setupDraft || {}),
        status: 'error',
        http: 0,
        error: api.errorText(e, 'The setup draft request failed.'),
        at: Date.now(),
      },
    });
  });
  setupPromise = (async () => {
    const [, res] = await Promise.all([ensureCapabilities(force), api.setupState()]);
    if (res.ok) {
      store.set({ setup: { status: 'ok', http: res.status, data: res.data || {}, error: '', at: Date.now() } });
      const data = res.data || {};
      if (store.state.setupStep === null) {
        const draft = readDraft();
        let step = serverStep(data);
        if (!data.complete && draft && draft.done !== true && Number.isInteger(draft.step)) {
          step = Math.max(step, safeStep(draft.step));
        }
        store.set({ setupStep: safeStep(step) });
      }
      if (data.complete) {
        clearDraft();
        if (store.state.setupStep === null) store.set({ setupStep: 4 });
      }
    } else {
      const status = res.status === 404 || res.status === 501 ? 'unavailable'
        : res.status === 401 || res.status === 403 ? 'forbidden' : 'error';
      store.set({ setup: { ...(store.state.setup || {}), status, http: res.status, error: res.error, at: Date.now() } });
    }
  })().finally(() => { setupPromise = null; });
  return setupPromise;
}

function currentStep() {
  return safeStep(store.state.setupStep);
}

function moveTo(step) {
  const n = safeStep(step);
  const username = (document.getElementById('setupAdminUser') || {}).value || '';
  writeDraft({ step: n, admin_username: username });
  store.set({ setupStep: n });
}

function stageFocus() {
  const step = currentStep();
  if (lastWiredStep === step && document.activeElement !== document.body) return;
  lastWiredStep = step;
  const heading = document.getElementById('setupStageTitle');
  if (heading) setTimeout(() => heading.focus(), 0);
}

function updateStrength() {
  const input = document.getElementById('setupAdminPass');
  const hint = document.getElementById('setupPasswordHint');
  if (!input || !hint) return;
  const info = passwordStrength(input.value);
  hint.className = 'password-hint ' + info.label;
  hint.textContent = input.value
    ? `Password strength: ${info.label}${info.issues.length ? ' — ' + info.issues.join('; ') : ''}`
    : '';
}

function toggleOffsiteDraftFields(value) {
  document.querySelectorAll('[data-setup-offsite-fields]').forEach((box) => {
    box.hidden = value === 'none';
  });
}

export function wireSetup() {
  document.querySelectorAll('[data-setup-draft-apply]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', async () => {
      b.disabled = true;
      const res = await api.applySetupDraft();
      b.disabled = false;
      if (!res.ok) { C.toast(res.error || 'The drafts could not be applied.', 'bad', 9000); return; }
      const data = res.data || {};
      C.toast(`Applied ${ (data.applied || []).length } setting(s). Restart Oculi to use them.`, 'ok', 9000);
      if ((data.skipped || []).length) C.toast('Skipped: ' + data.skipped.join('; '), 'warn', 12000);
      loadSetup(true);
    });
  });
  document.querySelectorAll('[data-setup-draft-discard]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', async () => {
      b.disabled = true;
      const res = await api.discardSetupDraft();
      b.disabled = false;
      if (!res.ok) { C.toast(res.error || 'The drafts could not be discarded.', 'bad'); return; }
      C.toast('Saved drafts discarded.', 'ok');
      loadSetup(true);
    });
  });
  document.querySelectorAll('[data-setup-refresh]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', () => loadSetup(true).then(() => C.toast('Setup state refreshed.', 'ok')));
  });
  document.querySelectorAll('[data-step-go]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', () => moveTo(parseInt(b.dataset.stepGo, 10)));
  });
  document.querySelectorAll('[data-setup-step]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', () => moveTo(parseInt(b.dataset.setupStep, 10)));
  });
  document.querySelectorAll('[data-setup-next]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', () => moveTo(Math.min(4, currentStep() + 1)));
  });
  document.querySelectorAll('[data-setup-back]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', () => moveTo(Math.max(0, currentStep() - 1)));
  });
  document.querySelectorAll('[data-setup-skip]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', () => {
      const step = currentStep();
      const id = (STEPS[step] && STEPS[step].id) || 'optional';
      const username = (document.getElementById('setupAdminUser') || {}).value || '';
      writeDraft({ step: Math.min(4, step + 1), admin_username: username, skipped: { [id]: true } });
      store.set({ setupStep: Math.min(4, step + 1) });
      C.toast('Optional step skipped. Any saved draft remains unapplied and no setting was changed.', 'warn', 7000);
    });
  });
  const pass = document.getElementById('setupAdminPass');
  if (pass && !pass._wired) { pass._wired = true; pass.addEventListener('input', updateStrength); }
  const form = document.getElementById('setupAdminForm');
  if (form && !form._wired) {
    form._wired = true;
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const err = document.getElementById('setupAdminError');
      const btn = document.getElementById('setupAdminSubmit');
      if (err) err.textContent = '';
      const username = ((document.getElementById('setupAdminUser') || {}).value || '').trim();
      const password = (document.getElementById('setupAdminPass') || {}).value || '';
      const confirm = (document.getElementById('setupAdminConfirm') || {}).value || '';
      if (!/^[A-Za-z0-9._-]{2,64}$/.test(username)) {
        if (err) err.textContent = 'Username must be 2–64 letters, numbers, dot, dash, or underscore.';
        return;
      }
      if (password.length < 12) {
        if (err) err.textContent = 'Password must be at least 12 characters.';
        return;
      }
      if (password !== confirm) {
        if (err) err.textContent = 'Passwords do not match.';
        return;
      }
      if (plainRemote() && !checked('setupHttpAck')) {
        if (err) err.textContent = 'Acknowledge the plain-HTTP transport risk, or move to loopback/TLS first.';
        return;
      }
      if (btn) { btn.disabled = true; btn.textContent = 'Creating…'; }
      const res = await api.setupAdmin(username, password);
      if (res.ok) {
        C.toast('Administrator created.', 'ok');
        writeDraft({ step: 2, admin_username: username, skipped: { admin: false } });
        store.set({
          setup: { status: 'ok', http: res.status, data: res.data || setupData(store.state), error: '', at: Date.now() },
          setupStep: 2,
        });
        return;
      }
      if (res.status === 409) {
        C.toast('Setup is already complete; no second administrator was created.', 'warn', 9000);
        await loadSetup(true);
        store.set({ setupStep: setupData(store.state).complete ? 4 : 2 });
        return;
      }
      if (err) err.textContent = res.error || 'The control plane rejected the administrator setup.';
      if (btn) { btn.disabled = false; btn.textContent = 'Create administrator'; }
    });
  }
  const tlsForm = document.getElementById('setupTlsForm');
  if (tlsForm && !tlsForm._wired) {
    tlsForm._wired = true;
    tlsForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const btn = document.getElementById('setupTlsDraftSave');
      if (btn) saveDraftStage('tls', btn);
    });
  }
  const dataForm = document.getElementById('setupDataForm');
  if (dataForm && !dataForm._wired) {
    dataForm._wired = true;
    dataForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const btn = document.getElementById('setupDataDraftSave');
      if (btn) saveDraftStage('data', btn);
    });
  }
  const offsiteKind = document.getElementById('setupDraftOffsiteKind');
  if (offsiteKind && !offsiteKind._wired) {
    offsiteKind._wired = true;
    offsiteKind.addEventListener('change', () => toggleOffsiteDraftFields(offsiteKind.value));
    toggleOffsiteDraftFields(offsiteKind.value);
  }
  updateStrength();
  stageFocus();
  C.wireDialogs(document);
}
