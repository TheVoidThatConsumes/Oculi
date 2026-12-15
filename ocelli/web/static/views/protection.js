// views/protection.js — encrypted backup/restore control surface.
//
// Every render path is capability-gated. A missing endpoint produces an
// explicit unavailable state, destructive actions require a typed phrase plus
// re-authentication fields, and a job id is never invented: progress comes
// from GET /api/v1/admin/jobs/{id}, with a visible degraded state when that
// endpoint is missing.
import * as C from '../components.js';
import * as api from '../api.js';
import * as store from '../store.js';
import {
  normalizeCapabilities, normalizeProtection, normalizeRecoveryKit, recoveryKitText,
  normalizeTargetSecurity, capState, fmtBytes, fmtDuration, fmtDate, timeAgo,
  jobIdFrom, jobTerminal, jobSucceeded, protectionKind, scheduleSummary, rpoInfo,
  firstDefined,
} from '../lib/format.js';
import { ensureCapabilities, controlPlaneBanner, settingsSubnav } from './settings.js';

const KIT_ACK_KEY = 'gossamer.recoveryKitAcknowledged.v1';
let protPromise = null;
let pollTimer = null;
let pollToken = 0;
let activeJob = null;
let progressDegraded = '';
let saveNotice = '';
let saveNoticeKind = '';
let credNotice = '';
let credNoticeKind = '';

function capsOf(state) {
  return normalizeCapabilities((state.capabilities && state.capabilities.data) || {});
}

function capsAvailable(state) {
  return state.capabilities && state.capabilities.status === 'available';
}

function pageHead(actions = '') {
  return C.pagehead('Settings', 'Protection',
    'Encrypted backups, off-site copies, verification, and restore points. The Ocelli control plane remains authoritative for every operation.',
    actions);
}

function refreshAction() {
  return '<button type="button" class="btn" data-protection-refresh>Refresh</button>';
}

function blocked(state, title, body) {
  return `${pageHead(refreshAction())}
    ${settingsSubnav('protection')}
    ${controlPlaneBanner(state)}
    ${C.emptyState(title, body, refreshAction())}`;
}

function readAcks() {
  try {
    const raw = sessionStorage.getItem(KIT_ACK_KEY);
    const list = raw ? JSON.parse(raw) : [];
    return new Set(Array.isArray(list) ? list : []);
  } catch (_) { return new Set(); }
}

function ackKit(id) {
  try {
    const acks = readAcks();
    acks.add(String(id || 'kit'));
    sessionStorage.setItem(KIT_ACK_KEY, JSON.stringify([...acks]));
  } catch (_) { /* session storage is optional */ }
}

function dialogRoot() {
  let root = document.getElementById('dialogRoot');
  if (!root) {
    root = document.createElement('div');
    root.id = 'dialogRoot';
    document.body.appendChild(root);
  }
  return root;
}

function msg(text, kind = '') {
  const el = document.getElementById('protectionActionMsg');
  if (!el) return;
  el.className = 'action-msg' + (kind ? ' ' + kind : '');
  el.textContent = text || '';
}

function saveMsg(text, kind = '') {
  const el = document.getElementById('protectionSaveMsg');
  if (!el) return;
  el.className = 'action-msg' + (kind ? ' ' + kind : '');
  el.textContent = text || '';
}

function kitWarning(p, prot) {
  if (!p) return '';
  const kitAcked = p.recoveryKit && readAcks().has(String(p.recoveryKit.id || 'kit'));
  if (p.recoveryKit && !kitAcked) {
    return C.callout('bad', 'Recovery kit is waiting to be stored',
      'The control plane returned a recovery kit. It is shown <b>once</b>. Reveal it now, store it offline, and never email it or keep it on the protected host.',
      `<button type="button" class="btn pri" data-protection-reveal-kit>Reveal recovery kit</button>`);
  }
  if (kitAcked || (prot && prot.kitAcknowledgedAt)) {
    return C.callout('ok', 'Recovery kit acknowledged in this session',
      'Confirm the offline copy is readable and stored away from this host. The control plane has not yet reported a durable acknowledgement.',
      '');
  }
  if (p.status.recoveryKitAcknowledged) {
    return C.callout('ok', 'Recovery kit marked as stored',
      'The control plane reports that a recovery kit has been acknowledged. Confirm the offline copy still exists before relying on this status.',
      '');
  }
  const passwordMissing = p.status.passwordSet === false;
  return C.callout(passwordMissing ? 'bad' : 'warn',
    passwordMissing ? 'Backup password is not set' : 'Recovery kit not confirmed',
    passwordMissing
      ? 'The control plane reports no protection password. Encrypted backups cannot be created or restored in this state.'
      : 'Without the recovery kit, an encrypted backup cannot be restored if the primary host is lost. Request a kit, store it offline, and verify it is not stored on this machine.',
    `<button type="button" class="btn" data-protection-request-kit>Request recovery kit</button>`);
}

function offsiteWarning(p) {
  if (!p || p.offsiteConfigured) return '';
  return C.callout('warn', 'Off-site copy absent',
    'This protection target is local-only. A fire, theft, or ransomware event that destroys the host also destroys the backup. A local backup is never counted as off-site.',
    '<span class="cap-badge warn"><span class="d" aria-hidden="true"></span>off-site: absent</span>');
}

function extraWarning(p) {
  if (!p || !p.warning) return '';
  // The in-tree control plane emits the same local-only sentence that the
  // off-site callout already covers. Do not repeat it as a second warning.
  if (p.offsiteConfigured === false && /local backup only/i.test(p.warning)) return '';
  return C.callout('warn', 'Protection warning', C.esc(p.warning));
}

function statusCards(p) {
  const rpo = rpoInfo(p);
  const off = p.offsiteConfigured;
  const lastCls = p.status.lastSuccess ? (rpo.state === 'warn' ? 'med' : '') : 'crit';
  const lastSize = firstDefined(p.status.size, p.snapshots.length ? p.snapshots[0].size : null);
  const sec = normalizeTargetSecurity(p.target);
  const tlsState = sec.tls === 'yes' ? 'yes' : sec.tls === 'no' ? 'warn' : 'unknown';
  const tlsLabel = sec.tls === 'yes' ? 'encrypted' : sec.tls === 'no' ? 'unencrypted' : 'not reported';
  const kind = String((p.target && p.target.kind) || 'local').toLowerCase();
  const versionState = versionTone(kind, sec.version);
  return `<div class="kpis">
      ${C.stat('Last success', p.status.lastSuccess ? timeAgo(p.status.lastSuccess) : 'never',
        { cls: lastCls, sub: p.status.lastSuccess ? fmtDate(p.status.lastSuccess) : 'no successful snapshot' })}
      ${C.stat('Last failure', p.status.lastFailure ? timeAgo(p.status.lastFailure) : 'none',
        { cls: p.status.lastFailure ? 'crit' : '', sub: p.status.lastFailure ? fmtDate(p.status.lastFailure) : 'no failure reported' })}
      ${C.stat('Snapshot size', fmtBytes(lastSize), { sub: 'last reported' })}
      ${C.stat('Duration', fmtDuration(p.status.durationSeconds), { sub: 'last reported' })}
      ${C.stat('Restore points', p.snapshots.length, { accent: true, sub: 'visible snapshots' })}
    </div>
    <div class="status-grid prot-status">
      <div class="status-card"><span class="status-label">Off-site</span>${C.statusPill(off ? 'yes' : 'warn', off ? 'configured' : 'absent')}<span class="status-detail">${off ? 'An off-site target is reported by the control plane.' : 'Local-only. Configure an off-site target before relying on this backup.'}</span></div>
      <div class="status-card"><span class="status-label">Recovery point objective (RPO)</span>${C.statusPill(rpo.state, rpo.label)}<span class="status-detail">${C.esc(rpo.detail)}</span></div>
      <div class="status-card"><span class="status-label">Schedule</span><span class="status-value">${C.esc(scheduleSummary(p.schedule))}</span><span class="status-detail">Retention: daily ${C.esc(p.retention.daily ?? '—')} · weekly ${C.esc(p.retention.weekly ?? '—')} · monthly ${C.esc(p.retention.monthly ?? '—')}</span></div>
      <div class="status-card"><span class="status-label">Target</span><span class="status-value">${C.esc(protectionKind(p.target.kind))}</span><span class="status-detail">${C.esc(targetSummary(p.target))}</span></div>
      <div class="status-card"><span class="status-label">Target security</span><span class="status-value">${C.statusPill(tlsState, tlsLabel)} ${C.statusPill(versionState, sec.version ? `v ${sec.version}` : 'version not reported')}</span><span class="status-detail">${kind === 's3' ? C.statusPill(sec.objectLock === 'yes' ? 'yes' : sec.objectLock === 'no' ? 'no' : 'unknown', sec.objectLock === 'yes' ? 'object lock on' : sec.objectLock === 'no' ? 'object lock off' : 'object lock not reported') + ' ' : ''}Reported by the control plane; unknown is never treated as protected.</span></div>
    </div>`;
}

function targetSummary(t) {
  if (!t || !t.kind) return 'not reported';
  if (t.kind === 'local' || t.kind === 'usb') return t.path || t.mount || 'path not reported';
  if (t.kind === 'smb') return [t.host, t.share, t.path || t.subpath].filter(Boolean).join(' / ') || 'share not reported';
  if (t.kind === 's3') return [t.bucket, t.prefix || t.path].filter(Boolean).join(' / ') || 'bucket not reported';
  return t.path || t.host || '';
}

function versionTone(kind, version) {
  const v = String(version || '').toLowerCase();
  if (!v || v === 'auto' || v === 'auto-negotiate') return 'unknown';
  if (kind === 'smb') {
    if (v.startsWith('3')) return 'yes';
    if (v.startsWith('2')) return 'warn';
    return 'unknown';
  }
  if (/v?4/.test(v)) return 'yes';
  if (/v?2/.test(v)) return 'warn';
  return 'unknown';
}

// Read-only transport indicators. A missing field is "not reported", never a
// green check. The control plane remains authoritative.
function targetIndicators(t, kind) {
  const sec = normalizeTargetSecurity(t);
  const tlsState = sec.tls === 'yes' ? 'yes' : sec.tls === 'no' ? 'warn' : 'unknown';
  const tlsLabel = sec.tls === 'yes' ? 'TLS / encryption on'
    : sec.tls === 'no' ? 'TLS / encryption off' : 'TLS / encryption not reported';
  const versionToneState = versionTone(kind, sec.version);
  const versionLabel = sec.version ? `version ${sec.version}` : 'version not reported';
  const lockState = sec.objectLock === 'yes' ? 'yes' : sec.objectLock === 'no' ? 'no' : 'unknown';
  const lockLabel = sec.objectLock === 'yes' ? 'object lock on'
    : sec.objectLock === 'no' ? 'object lock off' : 'object lock not reported';
  return `<div class="target-indicators" aria-label="Target security indicators reported by the control plane">
    ${C.statusPill(tlsState, tlsLabel)}
    ${C.statusPill(versionToneState, versionLabel)}
    ${kind === 's3' ? C.statusPill(lockState, lockLabel) : ''}
    <span class="field-help">Reported by the control plane. “Not reported” is not treated as protected.</span>
  </div>`;
}

function targetFieldset(p) {
  const t = p.target || {};
  const kind = String(t.kind || 'local').toLowerCase();
  const sec = normalizeTargetSecurity(t);
  const endpointIsHttp = /^http:\/\//i.test(String(t.endpoint || ''));
  const secretPlaceholder = (has) => has ? 'stored — leave blank to keep' : 'not set';
  const smbVersion = String(firstDefined(t.smb_version, t.version, 'auto') || 'auto');
  const smbOptions = [
    { value: 'auto', label: 'Auto-negotiate' },
    { value: '3.1.1', label: 'SMB 3.1.1' },
    { value: '3.0', label: 'SMB 3.0' },
    { value: '2.1', label: 'SMB 2.1' },
  ];
  if (!smbOptions.some((o) => o.value === smbVersion)) smbOptions.push({ value: smbVersion, label: smbVersion });
  const s3Version = String(firstDefined(t.api_version, t.signature_version, t.version, 'auto') || 'auto');
  const s3Options = [
    { value: 'auto', label: 'Auto' },
    { value: 'v4', label: 'Signature v4' },
    { value: 'v2', label: 'Signature v2' },
  ];
  if (!s3Options.some((o) => o.value === s3Version)) s3Options.push({ value: s3Version, label: s3Version });
  return `<fieldset class="fieldset prot-fieldset"><legend>Backup target</legend>
    ${C.choiceCards('targetKind', [
      { value: 'local', label: 'Local disk', help: 'A path on this host. Not off-site.' },
      { value: 'usb', label: 'USB / removable', help: 'A mounted removable volume.' },
      { value: 'smb', label: 'SMB share', help: 'Network-attached storage.' },
      { value: 's3', label: 'S3-compatible', help: 'Object storage, optionally off-site.' },
    ], kind, { label: 'Backup target type' })}
    <div class="target-fields" data-target-fields="local"${kind === 'local' ? '' : ' hidden'}>
      ${C.field({ id: 'targetLocalPath', label: 'Repository path', value: t.path || '', placeholder: '/var/lib/ocelli/backups', help: 'An existing directory owned by the Ocelli service.' })}
    </div>
    <div class="target-fields" data-target-fields="usb"${kind === 'usb' ? '' : ' hidden'}>
      ${C.field({ id: 'targetUsbPath', label: 'USB mount path', value: t.path || t.mount || '', placeholder: '/media/ocelli-backup', help: 'The mounted volume. Removal of the device interrupts backups.' })}
    </div>
    <div class="target-fields" data-target-fields="smb"${kind === 'smb' ? '' : ' hidden'}>
      <div class="form-grid">
        ${C.field({ id: 'targetSmbHost', label: 'Server / host', value: t.host || '', placeholder: 'nas.internal', required: true })}
        ${C.field({ id: 'targetSmbShare', label: 'Share', value: t.share || '', placeholder: 'ocelli-backups', required: true })}
        ${C.field({ id: 'targetSmbPath', label: 'Path in share', value: firstDefined(t.path, t.subpath, ''), optional: true, placeholder: 'ocelli/', help: 'Optional subdirectory inside the share.' })}
        ${C.field({ id: 'targetSmbUser', label: 'Username', value: t.username || '', autocomplete: 'off' })}
        ${C.field({ id: 'targetSmbDomain', label: 'Domain', value: t.domain || '', optional: true, autocomplete: 'off' })}
        ${C.field({ id: 'targetSmbPassword', label: 'Password', type: 'password', value: '', autocomplete: 'new-password', placeholder: secretPlaceholder(t.has_password || t.password_set), help: 'Write-only. Sent only to the credentials endpoint; never echoed, put in a URL, or stored in the browser.' })}
        ${C.field({ id: 'targetSmbVersion', label: 'Protocol version', type: 'select', value: smbVersion, options: smbOptions })}
        ${C.field({ id: 'targetSmbTls', label: 'Require SMB signing/encryption', type: 'checkbox', checked: sec.tls !== 'no', help: 'Request encrypted transport. The negotiated result is shown below when the control plane reports it.' })}
      </div>
      ${targetIndicators(t, 'smb')}
    </div>
    <div class="target-fields" data-target-fields="s3"${kind === 's3' ? '' : ' hidden'}>
      <div class="form-grid">
        ${C.field({ id: 'targetS3Endpoint', label: 'Endpoint', value: t.endpoint || '', placeholder: 's3.example.invalid', required: true, help: 'Host or HTTPS URL. Do not embed credentials in the endpoint.' })}
        ${C.field({ id: 'targetS3Bucket', label: 'Bucket', value: t.bucket || '', placeholder: 'ocelli-backups', required: true })}
        ${C.field({ id: 'targetS3Region', label: 'Region', value: t.region || '', optional: true, placeholder: 'us-east-1' })}
        ${C.field({ id: 'targetS3Prefix', label: 'Path / prefix', value: firstDefined(t.prefix, t.path, ''), optional: true, placeholder: 'ocelli/', help: 'Optional key prefix inside the bucket.' })}
        ${C.field({ id: 'targetS3AccessKey', label: 'Access key ID', value: firstDefined(t.access_key_id, t.access_key, ''), autocomplete: 'off', help: 'Not a secret. The secret access key is write-only and never echoed.' })}
        ${C.field({ id: 'targetS3SecretKey', label: 'Secret access key', type: 'password', value: '', autocomplete: 'new-password', placeholder: secretPlaceholder(t.has_secret_key || t.secret_key_set), help: 'Write-only. Sent only to the credentials endpoint; never echoed, put in a URL, or stored in the browser.' })}
        ${C.field({ id: 'targetS3Version', label: 'Signature / API version', type: 'select', value: s3Version, options: s3Options })}
        ${C.field({ id: 'targetS3Tls', label: 'Require TLS (HTTPS)', type: 'checkbox', checked: sec.tls === 'yes' || (sec.tls !== 'no' && !endpointIsHttp), help: 'The control plane reports the actual transport below.' })}
        ${C.field({ id: 'targetS3ObjectLock', label: 'Request object lock', type: 'checkbox', checked: t.object_lock === true, help: 'Requires a bucket with object lock enabled. The reported state is shown below, not assumed.' })}
      </div>
      ${targetIndicators(t, 's3')}
    </div>
  </fieldset>`;
}

function scheduleFieldset(p) {
  const s = p.schedule || {};
  const mode = String(s.mode || s.frequency || (s.at ? 'daily' : 'daily')).toLowerCase();
  return `<fieldset class="fieldset prot-fieldset"><legend>Schedule</legend>
    <div class="form-grid">
      ${C.field({ id: 'scheduleMode', label: 'Frequency', type: 'select', value: mode, options: [
        { value: 'manual', label: 'Manual only' },
        { value: 'hourly', label: 'Hourly' },
        { value: 'daily', label: 'Daily' },
        { value: 'weekly', label: 'Weekly' },
      ], help: 'A schedule is not a substitute for an off-site target.' })}
      ${C.field({ id: 'scheduleAt', label: 'Time (HH:MM)', type: 'time', value: s.at || '03:30', optional: true })}
      ${C.field({ id: 'scheduleDay', label: 'Weekday', type: 'select', value: s.day || 'Sunday', optional: true, options: ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'] })}
    </div>
    ${C.field({ id: 'scheduleEnabled', label: 'Enable scheduled backups', type: 'checkbox', checked: s.enabled !== false && mode !== 'manual', help: 'Scheduled backups run inside the Ocelli service; Web does not run a daemon.' })}
  </fieldset>`;
}

function retentionFieldset(p) {
  const r = p.retention || {};
  return `<fieldset class="fieldset prot-fieldset"><legend>Retention</legend>
    <div class="form-grid">
      ${C.field({ id: 'retentionDaily', label: 'Daily snapshots', type: 'number', value: r.daily ?? 14, min: 0, max: 3650 })}
      ${C.field({ id: 'retentionWeekly', label: 'Weekly snapshots', type: 'number', value: r.weekly ?? 8, min: 0, max: 520 })}
      ${C.field({ id: 'retentionMonthly', label: 'Monthly snapshots', type: 'number', value: r.monthly ?? 12, min: 0, max: 120 })}
    </div>
    <div class="field-help">At least one retention bucket must keep a snapshot. Pruning is applied by the protection engine, not by this page.</div>
  </fieldset>`;
}

function offsiteFieldset(p) {
  const o = p.offsite || {};
  return `<fieldset class="fieldset prot-fieldset"><legend>Off-site intent</legend>
    <div class="form-grid">
      ${C.field({ id: 'offsiteKind', label: 'Intended off-site target kind', type: 'select', value: o.kind || 'none', options: [
        { value: 'none', label: 'None (local only)' },
        { value: 'smb', label: 'SMB share' },
        { value: 's3', label: 'S3-compatible' },
        { value: 'usb', label: 'Removable media moved off-site' },
      ], help: 'This records intent only. It does not mark the deployment as off-site.' })}
    </div>
    <div class="field-help">Off-site state is reported by the control plane. Saving this intent never turns the off-site indicator green; only a configured, server-reported target does that. The local-only warning stays in place until then.</div>
  </fieldset>`;
}

function configForm(p) {
  return `<form id="protectionForm" class="prot-form" novalidate>
    <div class="panel"><h2>Configuration</h2>
      ${targetFieldset(p)}
      <div class="grid2">${scheduleFieldset(p)}${retentionFieldset(p)}</div>
      ${offsiteFieldset(p)}
      <div class="prot-save"><button type="submit" class="btn pri" id="protectionSave">Save configuration</button><span id="protectionSaveMsg" class="action-msg ${C.esc(saveNoticeKind)}" role="status" aria-live="polite">${C.esc(saveNotice)}</span></div>
      <div class="mnote">Saving sends non-secret configuration only. Secret passwords and keys are handled separately below and never appear in the GET/PUT protection payload.</div>
    </div>
  </form>`;
}

function credentialsPanel(p) {
  const t = p.target || {};
  const kind = String(t.kind || 'local').toLowerCase();
  const applies = kind === 'smb' || kind === 's3';
  return `<div class="panel" id="protectionCredentials">
    <h2>Write-only credentials</h2>
    <p class="dim">Credentials are written through <span class="mono">POST /api/v1/admin/protection/credentials</span> with <span class="mono">{kind, credentials, reauth}</span>. They are never echoed, included in the GET/PUT configuration, placed in a URL, or stored in local storage.</p>
    <div id="protectionCredTarget" class="field-help">${applies ? `Selected target: ${C.esc(protectionKind(kind))}. Enter a new secret in the selected target fields above. A blank secret is never sent.` : 'Select an SMB or S3 target to store credentials. Local disk and USB targets do not use credentials.'}</div>
    <fieldset class="fieldset"><legend>Re-authenticate as administrator</legend>
      <div class="form-grid">
        ${C.field({ id: 'protReauthPassword', label: 'Your current password (optional for a fresh SSO session)', type: 'password', optional: true, autocomplete: 'current-password', help: 'Used only when the admin session is older than 15 minutes; never persisted.' })}
        ${C.field({ id: 'protReauthOtp', label: 'Authenticator code', type: 'text', autocomplete: 'one-time-code', inputmode: 'numeric', optional: true })}
      </div>
    </fieldset>
    <div class="prot-actions"><button type="button" class="btn pri" data-protection-store-credentials id="protectionStoreCredentials"${applies ? '' : ' disabled'}>Store credentials</button><span id="protectionCredMsg" class="action-msg ${C.esc(credNoticeKind)}" role="status" aria-live="polite" tabindex="-1">${C.esc(credNotice)}</span></div>
    <div class="mnote">If the credentials endpoint is unavailable, the page says so explicitly and the local-only warning above remains in force. A blank secret is never sent and never erases a stored credential.</div>
  </div>`;
}

function actionsPanel() {
  return `<div class="panel"><h2>Operations</h2>
    <div class="prot-actions">
      <button type="button" class="btn" data-protection-test id="protectionTest">Test connection</button>
      <button type="button" class="btn pri" data-protection-backup id="protectionBackup">Backup now</button>
      <button type="button" class="btn" data-protection-verify id="protectionVerify">Verify latest</button>
    </div>
    <div id="protectionActionMsg" class="action-msg" role="status" aria-live="polite"></div>
    <div id="protectionJob" class="job-slot" aria-live="polite">${activeJob ? C.jobProgress(activeJob) : ''}${progressDegraded ? C.callout('warn', 'Job progress unavailable', C.esc(progressDegraded)) : ''}</div>
    <div class="mnote">Job state comes from <span class="mono">GET /api/v1/admin/jobs/{id}</span>. If that endpoint is missing, the page says so rather than assuming the job succeeded. Backup and verify do not overwrite live data; restore is staged separately.</div>
  </div>`;
}

function snapshotTable(p) {
  const rows = p.snapshots.map((s, i) => `<tr>
    <td class="mono">${C.esc(s.id || '—')}</td>
    <td>${C.esc(s.time ? fmtDate(s.time) : 'not reported')}<div class="row-sub">${C.esc(s.time ? timeAgo(s.time) : '')}</div></td>
    <td>${C.esc(s.hostname || '—')}</td>
    <td>${C.esc(fmtBytes(s.size))}</td>
    <td class="dim">${C.esc((s.paths || []).join(', ') || '—')}</td>
    <td class="row-actions"><button type="button" class="btn" data-protection-restore="${i}">Restore</button></td>
  </tr>`).join('');
  return `<div class="panel"><h2>Restore points</h2>
    ${p.snapshots.length ? `<table class="table-scroll"><thead><tr><th>Snapshot</th><th>Created</th><th>Host</th><th>Size</th><th>Paths</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead><tbody>${rows}</tbody></table>` : C.emptyState('No restore points',
      'No snapshots are visible from the control plane. Run a backup only after the target and recovery kit are in place.',
      '<button type="button" class="btn" data-protection-backup>Backup now</button>')}
    <div class="mnote">Restore stages the selected snapshot into a recovery area; it does not overwrite live data in this control plane. Review the staged data before switching anything over.</div>
  </div>`;
}

function liveRestorePanel(p) {
  const lr = (p.raw && p.raw.live_restore) || {};
  const state = String(lr.state || 'none').toLowerCase();
  const available = lr.available !== false;
  const snapshots = p.snapshots || [];
  let banner = '';
  if (state === 'running') {
    banner = C.callout('warn', 'Live cutover in progress',
      'Ocelli is restoring the selected snapshot into a side database. The service may stop and restart. This page may disconnect; reload after the service returns.');
  } else if (state === 'succeeded') {
    const events = lr.verification && lr.verification.events;
    banner = C.callout('ok', 'Live cutover succeeded',
      `Snapshot ${C.esc(lr.snapshot || 'unknown')} is live${events !== undefined && events !== null ? `; ${C.esc(events)} events verified` : ''}. Pre-cutover database: ${C.esc(lr.pre_cutover_db || 'retained')}.`);
  } else if (state === 'failed') {
    banner = C.callout('bad', 'Live cutover failed',
      `${C.esc(lr.error || 'The cutover did not complete.')} ${lr.pre_cutover_db ? `Pre-cutover database: ${C.esc(lr.pre_cutover_db)}.` : ''} ${lr.maintenance && lr.maintenance.enabled ? 'Maintenance mode is still active; inspect the run log before retrying.' : ''}`);
  } else if (state === 'preflight-failed') {
    banner = C.callout('warn', 'Live cutover preflight failed',
      C.esc(lr.error || 'The last preflight did not pass. No services were stopped.'));
  }
  if (!available) {
    banner += C.callout('warn', 'Live cutover helper not installed',
      'The headless helper <span class="mono">ocelli-restore-live</span> is not available. Staging restore remains available.');
  }
  if (lr.maintenance && lr.maintenance.enabled && state !== 'failed') {
    banner += C.callout('warn', 'Maintenance mode is active',
      C.esc(lr.maintenance.reason || 'A maintenance operation is in progress.'));
  }
  const disabled = (!available || !snapshots.length) ? ' disabled' : '';
  return `<div class="panel"><h2>Live cutover</h2>
    <p class="dim">Staging restore never touches live data. Live cutover stops Ocelli, restores into a side PostgreSQL database, verifies row security and grants, renames the databases, starts the service, and rolls back on failure. It requires a maintenance window and the exact phrase <span class="mono">LIVE-RESTORE</span>.</p>
    ${banner}
    <div class="form-grid">
      ${C.field({ id: 'liveRestoreSnapshot', label: 'Snapshot to make live', type: 'select', value: snapshots[0] ? snapshots[0].id : '', options: snapshots.map((s) => ({ value: s.id || '', label: `${s.id || 'snapshot'} — ${s.time ? fmtDate(s.time) : 'time not reported'}` })), help: 'The restore is verified in a side database before any database is renamed.' })}
    </div>
    <div class="prot-actions">
      <button type="button" class="btn" data-protection-live-preflight${disabled}>Preflight live cutover</button>
      <button type="button" class="btn danger" data-protection-live-start${disabled}>Start live cutover</button>
      <span id="liveRestoreResult" class="action-msg" role="status" aria-live="polite"></span>
    </div>
    <div class="mnote">The API returns before the service stops. After a restart, reload this page to read the durable cutover result. The pre-cutover database is kept for rollback.</div>
  </div>`;
}

async function runLivePreflight(btn) {
  const out = document.getElementById('liveRestoreResult');
  const snapshot = val('liveRestoreSnapshot');
  if (!snapshot) { if (out) out.textContent = 'Select a snapshot first.'; return; }
  btn.disabled = true; btn.textContent = 'Checking…';
  const res = await api.preflightProtectionLiveRestore(snapshot);
  btn.disabled = false; btn.textContent = 'Preflight live cutover';
  if (!res.ok) {
    if (out) out.textContent = res.error || 'Preflight request failed.';
    return;
  }
  const data = res.data || {};
  const checks = Array.isArray(data.checks) ? data.checks : [];
  const failed = checks.filter((c) => c && c.ok === false);
  if (data.ok && !failed.length) {
    if (out) out.textContent = `Preflight passed for ${snapshot}. Live cutover is ready for a maintenance window.`;
  } else {
    if (out) out.textContent = `Preflight failed: ${failed.map((c) => c.name).join(', ') || data.error || 'see control-plane logs'}. No services were stopped.`;
  }
}

function openLiveRestoreDialog() {
  const snapshot = val('liveRestoreSnapshot');
  if (!snapshot) return;
  const body = `<div class="callout bad" role="alert"><div class="callout-body"><div class="callout-title">Live data will be replaced</div><div class="callout-text">Ocelli will stop, restore <span class="mono">${C.esc(snapshot)}</span> into a side database, verify it, and rename databases. If any step fails, it rolls back. Do not close the host or interrupt PostgreSQL during the window.</div></div></div>
    <div class="confirm-box"><span class="confirm-label">Type <code>LIVE-RESTORE</code> to confirm</span>
      <input class="search" id="liveRestoreConfirm" autocomplete="off" spellcheck="false" aria-describedby="liveRestoreConfirmHelp">
      <div class="field-help" id="liveRestoreConfirmHelp">Case-sensitive. This phrase applies to this request only.</div>
    </div>
    <fieldset class="fieldset"><legend>Re-authenticate as administrator</legend>
      <div class="form-grid">
        ${C.field({ id: 'liveRestorePassword', label: 'Your current password (optional for a fresh SSO session)', type: 'password', optional: true, autocomplete: 'current-password', help: 'Live cutover accepts a session created in the last 5 minutes, or a local password/OTP.' })}
        ${C.field({ id: 'liveRestoreOtp', label: 'Authenticator code', type: 'text', autocomplete: 'one-time-code', inputmode: 'numeric', optional: true })}
      </div>
    </fieldset>
    <div id="liveRestoreError" class="form-error" role="alert"></div>`;
  dialogRoot().innerHTML = C.dialog({
    id: 'liveRestoreDialog', title: 'Start live cutover', eyebrow: 'Maintenance',
    body,
    actions: `<button type="button" class="btn" data-dialog-close>Cancel</button><button type="button" class="btn danger" id="liveRestoreSubmit">Start live cutover</button>`,
  });
  C.openDialog('liveRestoreDialog');
  const btn = document.getElementById('liveRestoreSubmit');
  if (!btn) return;
  btn.addEventListener('click', async () => {
    const err = document.getElementById('liveRestoreError');
    const typed = (document.getElementById('liveRestoreConfirm') || {}).value || '';
    if (typed !== 'LIVE-RESTORE') { if (err) err.textContent = 'Type exactly: LIVE-RESTORE'; return; }
    const password = (document.getElementById('liveRestorePassword') || {}).value || '';
    const otp = (document.getElementById('liveRestoreOtp') || {}).value || '';
    btn.disabled = true; btn.textContent = 'Starting…';
    if (err) err.textContent = '';
    const res = await api.startProtectionLiveRestore(snapshot, { password, otp });
    if (!res.ok) {
      if (err) err.textContent = res.error || `The control plane rejected the cutover (HTTP ${res.status}). Nothing was changed.`;
      btn.disabled = false; btn.textContent = 'Start live cutover';
      return;
    }
    C.closeDialog('liveRestoreDialog');
    C.toast('Live cutover requested. The service may restart; reload after it returns.', 'warn', 12000);
    const out = document.getElementById('liveRestoreResult');
    if (out) out.textContent = 'Cutover requested. The service may stop and restart; reload this page after it returns.';
  });
}

export function renderProtection(state) {
  if (!state.siemAvailable || !capsAvailable(state)) {
    return blocked(state, 'Protection is unavailable',
      !state.siemAvailable
        ? 'This Web is running standalone. Ocelli owns protection and recovery; Supply Chain remains available without it.'
        : 'The Ocelli control plane is not available, so no protection state was loaded and no operation was attempted.');
  }
  const caps = capsOf(state);
  const prot = state.protection || { status: 'idle' };
  const page = (body) => `${pageHead(refreshAction())}${settingsSubnav('protection')}${controlPlaneBanner(state)}${body}`;

  if (prot.status === 'idle' || prot.status === 'loading') {
    return page(C.loading('Loading protection state…'));
  }
  if (prot.status === 'unavailable') {
    return page(`${C.emptyState('Protection API not available',
      `${C.esc(prot.error || 'The protection endpoint did not answer successfully.')} ` +
      `The control plane answered HTTP ${C.esc(prot.http || 404)} for <span class="mono">GET /api/v1/admin/protection</span>. No backup or restore was attempted.`,
      refreshAction())}
      <div class="panel"><h2>Advertised capability</h2>
        ${C.capabilityRow('Protection', caps.backup.state, caps.backup.targets.length ? caps.backup.targets.join(', ') : '')}
        ${C.capabilityRow('Off-site backup', caps.backup.offsite === 'no' ? 'warn' : caps.backup.offsite, caps.backup.offsite === 'no' ? 'not configured' : '', caps.backup.offsite === 'no' ? 'absent' : undefined)}
      </div>`);
  }
  if (prot.status === 'forbidden') {
    return page(C.callout('warn', 'Administrator access required',
      C.esc(prot.error || 'The protection endpoint rejected this session. No operation was attempted.'),
      refreshAction()));
  }
  if (prot.status === 'error') {
    return page(C.callout('bad', 'Protection state unavailable',
      C.esc(prot.error || 'The protection request failed.'),
      refreshAction()));
  }

  const p = normalizeProtection(prot.data);
  return page(`
    ${kitWarning(p, prot)}
    ${offsiteWarning(p)}
    ${extraWarning(p)}
    ${statusCards(p)}
    ${configForm(p)}
    ${credentialsPanel(p)}
    ${actionsPanel()}
    ${liveRestorePanel(p)}
    ${snapshotTable(p)}
    <div id="protectionDialogs"></div>`);
}

/* ===== form reading / validation ===== */

function val(id) {
  const el = document.getElementById(id);
  return el ? el.value : '';
}

function checked(id) {
  const el = document.getElementById(id);
  return !!(el && el.checked);
}

function numVal(id, fallback = 0) {
  const raw = val(id).trim();
  if (raw === '') return fallback;
  const n = Number(raw);
  return Number.isFinite(n) ? n : NaN;
}

function selectedTarget() {
  const el = document.querySelector('input[name="targetKind"]:checked');
  return el ? el.value : 'local';
}

function trim(id) {
  return val(id).trim();
}

function requireValue(value, label) {
  if (!value) throw new Error(`${label} is required.`);
  return value;
}

function validateHost(value, label) {
  const v = requireValue(String(value || '').trim(), label);
  if (v.length > 255) throw new Error(`${label} is too long.`);
  if (/[\s/\\]/.test(v) || v.includes('://')) {
    throw new Error(`${label} must be a hostname or IP address, not a URL or path.`);
  }
  if (/[\u0000-\u001f]/.test(v)) throw new Error(`${label} contains control characters.`);
  return v;
}

function validateShare(value) {
  const v = requireValue(String(value || '').trim(), 'Share');
  if (v.length > 80) throw new Error('Share must be 80 characters or fewer.');
  if (/[\\/\u0000-\u001f]/.test(v)) throw new Error('Share must not contain slashes or control characters.');
  return v;
}

function validateRelativePath(value, label) {
  const v = String(value || '').trim();
  if (v.length > 512) throw new Error(`${label} must be 512 characters or fewer.`);
  if (/[\u0000-\u001f]/.test(v) || v.includes('..')) {
    throw new Error(`${label} must not contain control characters or "..".`);
  }
  return v;
}

function validateEndpoint(value) {
  const v = requireValue(String(value || '').trim(), 'Endpoint');
  if (v.length > 512) throw new Error('Endpoint is too long.');
  if (/\s/.test(v)) throw new Error('Endpoint must not contain whitespace.');
  let url;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(v) ? v : `https:${'//'}${v}`);
  } catch (_) {
    throw new Error('Endpoint must be a hostname or an HTTP(S) URL.');
  }
  if (!['http:', 'https:'].includes(url.protocol)) {
    throw new Error('Endpoint must use HTTP or HTTPS.');
  }
  if (url.username || url.password) {
    throw new Error('Do not embed credentials in the endpoint URL. Use the write-only credential fields.');
  }
  if (!url.hostname) throw new Error('Endpoint must include a hostname.');
  return v;
}

function validateBucket(value) {
  const v = requireValue(String(value || '').trim(), 'Bucket');
  if (v.length < 3 || v.length > 63) throw new Error('Bucket must be 3–63 characters.');
  if (!/^[a-z0-9][a-z0-9.-]*[a-z0-9]$/.test(v) || v.includes('..')) {
    throw new Error('Bucket must use lowercase letters, numbers, dots, or dashes, and start/end with a letter or number.');
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) throw new Error('Bucket must not be an IP address.');
  return v;
}

function validateRegion(value) {
  const v = String(value || '').trim();
  if (v && !/^[A-Za-z0-9-]{1,64}$/.test(v)) throw new Error('Region must use letters, numbers, or dashes.');
  return v;
}

function validateAccessKeyId(value) {
  const v = String(value || '').trim();
  if (v.length > 128) throw new Error('Access key ID must be 128 characters or fewer.');
  if (/\s/.test(v)) throw new Error('Access key ID must not contain whitespace.');
  return v;
}

function readProtectionForm() {
  const kind = selectedTarget();
  const target = { kind };
  if (kind === 'local' || kind === 'usb') {
    target.path = trim(kind === 'local' ? 'targetLocalPath' : 'targetUsbPath');
    if (!target.path) throw new Error('A repository path is required.');
  } else if (kind === 'smb') {
    target.host = validateHost(val('targetSmbHost'), 'SMB server');
    target.share = validateShare(val('targetSmbShare'));
    target.path = validateRelativePath(val('targetSmbPath'), 'Path in share');
    target.username = trim('targetSmbUser');
    target.domain = trim('targetSmbDomain');
    target.version = val('targetSmbVersion') || 'auto';
    target.tls = checked('targetSmbTls');
    if (!['auto', '3.1.1', '3.0', '2.1'].includes(target.version)) {
      throw new Error('Choose a valid SMB protocol version.');
    }
    // targetSmbPassword is deliberately not read here. It is write-only and
    // sent only through storeProtectionCredentials().
  } else if (kind === 's3') {
    target.endpoint = validateEndpoint(val('targetS3Endpoint'));
    target.bucket = validateBucket(val('targetS3Bucket'));
    target.region = validateRegion(val('targetS3Region'));
    target.prefix = validateRelativePath(val('targetS3Prefix'), 'Path / prefix');
    target.access_key_id = validateAccessKeyId(val('targetS3AccessKey'));
    target.version = val('targetS3Version') || 'auto';
    target.tls = checked('targetS3Tls');
    target.object_lock = checked('targetS3ObjectLock');
    if (!['auto', 'v4', 'v2'].includes(target.version)) {
      throw new Error('Choose a valid S3 signature version.');
    }
    if (target.tls && /^http:\/\//i.test(target.endpoint)) {
      throw new Error('TLS is required, but the endpoint uses plain HTTP.');
    }
    // targetS3SecretKey is deliberately not read here. It is write-only.
  }
  const mode = val('scheduleMode') || 'daily';
  const enabled = checked('scheduleEnabled') && mode !== 'manual';
  const at = val('scheduleAt');
  if (enabled && !at) throw new Error('A backup time is required when the schedule is enabled.');
  const schedule = { enabled, mode, at, day: val('scheduleDay') };
  const retention = {
    daily: numVal('retentionDaily', 14),
    weekly: numVal('retentionWeekly', 8),
    monthly: numVal('retentionMonthly', 12),
  };
  if ([retention.daily, retention.weekly, retention.monthly].some((n) => !Number.isFinite(n) || n < 0)) {
    throw new Error('Retention values must be non-negative numbers.');
  }
  if (retention.daily + retention.weekly + retention.monthly <= 0) {
    throw new Error('Keep at least one snapshot in a retention bucket.');
  }
  const offsiteKind = val('offsiteKind') || 'none';
  if (!['none', 'smb', 's3', 'usb'].includes(offsiteKind)) throw new Error('Choose a valid off-site target kind.');
  const offsite = {
    intended: offsiteKind !== 'none',
    kind: offsiteKind === 'none' ? null : offsiteKind,
  };
  return { target, schedule, retention, offsite };
}

/* ===== write-only credentials ===== */

function readProtectionReauth() {
  return {
    password: val('protReauthPassword'),
    otp: val('protReauthOtp'),
  };
}

function typedCredential(kind) {
  if (kind === 'smb') {
    const password = val('targetSmbPassword');
    return password ? { password } : null;
  }
  if (kind === 's3') {
    const secret = val('targetS3SecretKey');
    return secret ? { secret_key: secret } : null;
  }
  return null;
}

function clearCredentialInputs() {
  ['targetSmbPassword', 'targetS3SecretKey', 'protReauthPassword', 'protReauthOtp'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.value = '';
  });
}

/* ===== job progress ===== */

function setJobDom(job, degraded = '') {
  activeJob = job || activeJob;
  progressDegraded = degraded;
  const box = document.getElementById('protectionJob');
  if (!box) return;
  box.innerHTML = (activeJob ? C.jobProgress(activeJob) : '')
    + (degraded ? C.callout('warn', 'Job progress unavailable', C.esc(degraded)) : '');
}

export function stopProtectionPolling() {
  const wasPolling = !!pollTimer;
  pollToken += 1;
  if (pollTimer) clearTimeout(pollTimer);
  pollTimer = null;
  if (wasPolling && activeJob && !jobTerminal(activeJob.state)) {
    progressDegraded = 'Progress polling paused when you left the page. The job may still be running; refresh protection status to check.';
  }
}

export function resetProtectionJob() {
  stopProtectionPolling();
  activeJob = null;
  progressDegraded = '';
}

function startProtectionJob(id, kind) {
  stopProtectionPolling();
  const token = pollToken;
  const started = Date.now();
  let misses = 0;
  setJobDom({ id, state: 'queued', progress: 0, message: `${kind} submitted; waiting for progress…` });
  const tick = async () => {
    if (token !== pollToken) return;
    if (Date.now() - started > 15 * 60 * 1000) {
      pollTimer = null;
      setJobDom(activeJob, 'Progress polling stopped after 15 minutes. The job may still be running; refresh status to check.');
      return;
    }
    const res = await api.protectionJob(id);
    if (token !== pollToken) return;
    if (!res.ok) {
      misses += 1;
      if (res.status === 401 || res.status === 403) {
        pollTimer = null;
        setJobDom(activeJob, 'Administrator access required to read job progress. The operation may still be running.');
        return;
      }
      if (res.status === 404 && misses >= 2) {
        pollTimer = null;
        setJobDom(activeJob, `Job progress endpoint returned HTTP 404 for job ${id}. The job may still be running, but this page cannot verify it; refresh protection status to confirm.`);
        return;
      }
      if (misses >= 4) {
        pollTimer = null;
        setJobDom(activeJob, `Could not read job progress: ${res.error || 'control plane unreachable'}. The job may still be running.`);
        return;
      }
    } else {
      misses = 0;
      const job = Object.assign({ id }, res.data || {});
      setJobDom(job);
      if (jobTerminal(job.state)) {
        activeJob = job;
        pollTimer = null;
        if (jobSucceeded(job.state)) {
          C.toast(`${kind} completed.`, 'ok');
          loadProtection(true);
        } else {
          C.toast(`${kind} failed: ${job.message || 'see job details'}`, 'bad');
        }
        return;
      }
    }
    pollTimer = setTimeout(tick, 1200);
  };
  pollTimer = setTimeout(tick, 600);
}

/* ===== dialogs ===== */

function openKitDialog(kit) {
  if (!kit) return;
  const text = recoveryKitText(kit);
  const body = `<div class="callout bad" role="alert"><div class="callout-body"><div class="callout-title">Store this offline now</div>
    <div class="callout-text">This recovery kit is shown once. Anyone with it can recover the encrypted backups. Do not email it, paste it into chat, or keep it on the protected host.</div></div></div>
    <div class="confirm-box kit-box"><div class="confirm-label">Recovery kit ${C.esc(kit.id || '')}</div>
      ${kit.downloadUrl
        ? `<p class="dim">Download the encrypted kit, then store it offline with the recovery passphrase. The control plane does not display the passphrase.</p>
           <a class="btn pri" href="${C.esc(kit.downloadUrl)}" download data-protection-kit-download>Download encrypted kit</a>`
        : `<pre class="kit-codes" tabindex="0" aria-label="Recovery kit codes">${C.esc(text || 'The control plane did not return readable kit material.')}</pre>`}
    </div>
    <div id="kitError" class="form-error" role="alert"></div>`;
  dialogRoot().innerHTML = C.dialog({
    id: 'kitDialog', title: 'Recovery kit', eyebrow: 'Shown once', body,
    actions: `${kit.downloadUrl ? '' : '<button type="button" class="btn" data-protection-kit-download>Download kit</button>'}<button type="button" class="btn pri" data-protection-kit-done data-autofocus>I stored it offline</button>`,
  });
  const d = C.openDialog('kitDialog');
  if (d) {
    d.addEventListener('close', () => {
      // Remove the secret from the DOM whether the dialog was acknowledged
      // or dismissed. The warning remains until it is acknowledged.
      setTimeout(() => { const root = document.getElementById('dialogRoot'); if (root && root.contains(d)) root.innerHTML = ''; }, 0);
    }, { once: true });
  }
  const dl = d && d.querySelector('[data-protection-kit-download]');
  if (dl && !kit.downloadUrl) dl.addEventListener('click', () => {
    try {
      const payload = `OCELLI RECOVERY KIT\nCreated: ${kit.created || new Date().toISOString()}\nStore offline. Anyone with this kit can recover the encrypted backups.\n\n${text}\n`;
      const blob = new Blob([payload], { type: 'text/plain' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `ocelli-recovery-kit-${kit.id || 'kit'}.txt`;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    } catch (_) {
      const err = document.getElementById('kitError');
      if (err) err.textContent = 'Download failed. Select the kit text and copy it to offline media.';
    }
  });
  const done = d && d.querySelector('[data-protection-kit-done]');
  if (done) done.addEventListener('click', () => {
    ackKit(kit.id || 'kit');
    C.closeDialog('kitDialog');
    C.toast('Recovery kit acknowledged. Confirm the offline copy is readable.', 'ok');
    const current = store.state.protection || {};
    const data = current.data ? { ...current.data } : current.data;
    if (data) {
      delete data.recovery_kit;
      delete data.recoveryKit;
    }
    store.set({ protection: { ...current, data, kitAcknowledgedAt: Date.now() } });
  });
}

function openKitRequestDialog() {
  const body = `<p>Requesting a new recovery kit is a sensitive operation. Re-authenticate and type <code>REVEAL</code> to confirm.</p>
    <div class="confirm-box"><span class="confirm-label">Type <code>REVEAL</code> to confirm</span>
      <input class="search" id="kitConfirm" autocomplete="off" spellcheck="false" data-autofocus aria-describedby="kitConfirmHelp">
      <div class="field-help" id="kitConfirmHelp">This request may invalidate or rotate the previous kit. The control plane remains authoritative.</div>
    </div>
    <fieldset class="fieldset"><legend>Re-authenticate as administrator</legend>
      <div class="form-grid">
        ${C.field({ id: 'reauthPassword', label: 'Your current password (optional for a fresh SSO session)', type: 'password', optional: true, autocomplete: 'current-password' })}
        ${C.field({ id: 'reauthOtp', label: 'Authenticator code', type: 'text', autocomplete: 'one-time-code', inputmode: 'numeric', optional: true })}
      </div>
    </fieldset>
    <div id="kitRequestError" class="form-error" role="alert"></div>`;
  dialogRoot().innerHTML = C.dialog({
    id: 'kitRequestDialog', title: 'Request recovery kit', eyebrow: 'Protection',
    body, actions: `<button type="button" class="btn" data-dialog-close>Cancel</button><button type="button" class="btn pri" id="kitRequestSubmit">Request kit</button>`,
  });
  C.openDialog('kitRequestDialog');
  const btn = document.getElementById('kitRequestSubmit');
  btn.addEventListener('click', async () => {
    const err = document.getElementById('kitRequestError');
    if (val('kitConfirm') !== 'REVEAL') { if (err) err.textContent = 'Type exactly: REVEAL'; return; }
    const reauth = { password: val('reauthPassword'), otp: val('reauthOtp') };
    btn.disabled = true; btn.textContent = 'Requesting…';
    const res = await api.requestRecoveryKit(reauth);
    if (res.ok) {
      const kit = normalizeRecoveryKit(res.data && (res.data.recovery_kit || res.data.kit || res.data));
      C.closeDialog('kitRequestDialog');
      if (kit) {
        store.set({ protection: { ...(store.state.protection || {}), data: { ...(store.state.protection && store.state.protection.data), recovery_kit: res.data.recovery_kit || res.data } } });
        openKitDialog(kit);
      } else {
        C.toast('The control plane accepted the request but returned no kit material; nothing was displayed.', 'warn', 9000);
      }
    } else {
      if (err) err.textContent = res.status === 404
        ? 'Recovery kit endpoint is not available in this control plane (HTTP 404). No kit was generated.'
        : (res.error || 'The control plane rejected the request.');
      btn.disabled = false; btn.textContent = 'Request kit';
    }
  });
}

function openRestoreDialog(snapshot) {
  const phrase = 'RESTORE';
  const body = `<p>Restore snapshot <b class="mono">${C.esc(snapshot.id)}</b> from ${C.esc(fmtDate(snapshot.time))} into the recovery staging area.</p>
    <div class="callout warn" role="alert"><div class="callout-body"><div class="callout-title">Restore is a destructive-adjacent operation</div><div class="callout-text">Staged data can overwrite or replace active data during promotion. Confirm the snapshot id, keep the current backup, and have the recovery kit available before continuing.</div></div></div>
    <div class="confirm-box"><span class="confirm-label">Type <code>${phrase}</code> to confirm</span>
      <input class="search" id="restoreConfirm" autocomplete="off" spellcheck="false" data-autofocus aria-describedby="restoreConfirmHelp">
      <div class="field-help" id="restoreConfirmHelp">Case-sensitive. This phrase applies to this restore request only.</div>
    </div>
    <label class="checkline" for="restoreAck"><input type="checkbox" id="restoreAck"><span>I have a current backup and an offline recovery kit.</span></label>
    <fieldset class="fieldset"><legend>Re-authenticate as administrator</legend>
      <div class="form-grid">
        ${C.field({ id: 'reauthPassword', label: 'Your current password (optional for a fresh SSO session)', type: 'password', optional: true, autocomplete: 'current-password' })}
        ${C.field({ id: 'reauthOtp', label: 'Authenticator code', type: 'text', autocomplete: 'one-time-code', inputmode: 'numeric', optional: true })}
      </div>
    </fieldset>
    <div id="restoreError" class="form-error" role="alert"></div>`;
  dialogRoot().innerHTML = C.dialog({
    id: 'restoreDialog', title: 'Restore snapshot', eyebrow: 'Danger zone',
    body, actions: `<button type="button" class="btn" data-dialog-close>Cancel</button><button type="button" class="btn danger" id="restoreSubmit">Start staged restore</button>`,
  });
  C.openDialog('restoreDialog');
  const btn = document.getElementById('restoreSubmit');
  btn.addEventListener('click', async () => {
    const err = document.getElementById('restoreError');
    if (val('restoreConfirm') !== phrase) { if (err) err.textContent = `Type exactly: ${phrase}`; return; }
    if (!checked('restoreAck')) { if (err) err.textContent = 'Confirm that you have a current backup and an offline recovery kit.'; return; }
    const reauth = { password: val('reauthPassword'), otp: val('reauthOtp') };
    btn.disabled = true; btn.textContent = 'Starting…';
    const res = await api.restoreProtection(snapshot.id, phrase, reauth);
    if (res.ok) {
      C.closeDialog('restoreDialog');
      const jobId = jobIdFrom(res.data);
      if (jobId) {
        C.toast('Restore job queued.', 'ok');
        startProtectionJob(jobId, 'Restore');
      } else {
        C.toast('Restore request was accepted but no job id was returned. Refresh status to verify.', 'warn', 9000);
      }
    } else {
      if (err) err.textContent = res.error || 'The control plane rejected the restore.';
      btn.disabled = false; btn.textContent = 'Start staged restore';
    }
  });
}

/* ===== actions ===== */

async function runTestConnection(btn) {
  const kind = selectedTarget();
  if (typedCredential(kind)) {
    msg('A new secret is present in the form. Store credentials first; the connection test uses the credentials already held by the control plane and this page does not send the secret to the test endpoint.', 'warn');
    return;
  }
  let config;
  try { config = readProtectionForm(); }
  catch (e) { msg(api.errorText(e, 'The request failed.'), 'bad'); return; }
  btn.disabled = true; btn.textContent = 'Testing…';
  msg('Testing the target through the control plane…');
  const res = await api.testProtection(config);
  btn.disabled = false; btn.textContent = 'Test connection';
  if (!res.ok) {
    if (res.status === 404 || res.status === 501) {
      msg(`Connection test endpoint is not available in this control plane (HTTP ${res.status}). No test result was fabricated; the off-site/local-only warning above remains in force.`, 'warn');
      return;
    }
    if (res.status === 401 || res.status === 403) {
      msg(`Step-up verification failed or administrator access is required (HTTP ${res.status}): ${res.error || 'the server rejected the request'}. No test result was fabricated.`, 'bad');
      return;
    }
    msg(res.error || 'Connection test failed.', 'bad');
    return;
  }
  const data = res.data || {};
  const jobId = jobIdFrom(data);
  if (jobId) { startProtectionJob(jobId, 'Connection test'); msg('Connection test job queued.'); return; }
  if (data.ok === false || data.success === false) {
    msg(data.message || 'The control plane reported that the target is not reachable.', 'bad');
    return;
  }
  msg(data.message || `Connection test succeeded${data.latency_ms ? ` (${data.latency_ms} ms)` : ''}.`, 'ok');
}

function setCredMsg(text, kind = '') {
  const el = document.getElementById('protectionCredMsg');
  if (!el) return;
  el.className = 'action-msg' + (kind ? ' ' + kind : '');
  el.textContent = text || '';
}

async function storeCredentials(btn) {
  const kind = selectedTarget();
  if (!['smb', 's3'].includes(kind)) {
    setCredMsg('Select an SMB or S3 target before storing credentials. Local disk and USB targets do not use credentials.', 'warn');
    return;
  }
  const credentials = typedCredential(kind);
  if (!credentials) {
    setCredMsg(kind === 'smb'
      ? 'Enter a new SMB password. A blank field is never sent and does not erase the stored password.'
      : 'Enter a new secret access key. A blank field is never sent and does not erase the stored secret.', 'bad');
    const id = kind === 'smb' ? 'targetSmbPassword' : 'targetS3SecretKey';
    const field = document.getElementById(id);
    if (field) field.focus();
    return;
  }
  const reauth = readProtectionReauth();
  btn.disabled = true;
  btn.textContent = 'Storing…';
  setCredMsg('Sending the credential once to the control plane…');
  const res = await api.storeProtectionCredentials(kind, credentials, reauth);
  const rejected = res.ok && res.data && (res.data.ok === false || res.data.success === false);
  if (!res.ok || rejected) {
    const unavailable = res.status === 404 || res.status === 501;
    const stepUp = res.status === 401 || res.status === 403;
    const serverMessage = rejected && res.data
      ? (res.data.error || res.data.message || 'The control plane reported that the credentials were not stored.')
      : '';
    const text = unavailable
      ? `Credential endpoint is not available in this control plane (HTTP ${res.status}). Nothing was stored. The local-only warning above remains in force.`
      : stepUp
        ? `Step-up verification failed or administrator access is required (HTTP ${res.status}): ${res.error || 'the server rejected the re-authentication'}. Nothing was stored.`
        : (serverMessage || res.error || 'The control plane rejected the credentials. Nothing was stored.');
    credNotice = text;
    credNoticeKind = unavailable ? 'warn' : 'bad';
    setCredMsg(text, credNoticeKind);
    btn.disabled = false;
    btn.textContent = 'Store credentials';
    if (unavailable) clearCredentialInputs();
    return;
  }
  credNotice = 'Credentials stored by the control plane. Secret and re-authentication fields were cleared from this page.';
  credNoticeKind = 'ok';
  C.toast('Credentials stored. Secrets were cleared from the form.', 'ok');
  clearCredentialInputs();
  await loadProtection(true);
}

async function runJobAction(btn, kind) {
  const original = btn.textContent;
  btn.disabled = true; btn.textContent = 'Starting…';
  msg(`Starting ${kind.toLowerCase()}…`);
  const res = kind === 'Backup' ? await api.startProtectionBackup() : await api.startProtectionVerify();
  btn.disabled = false; btn.textContent = original;
  if (!res.ok) {
    msg(res.error || `${kind} could not start.`, 'bad');
    return;
  }
  const jobId = jobIdFrom(res.data);
  if (!jobId) {
    msg(`${kind} request was accepted but no job id was returned. Refresh protection status to confirm; no progress is available.`, 'warn');
    return;
  }
  msg(`${kind} job started.`);
  startProtectionJob(jobId, kind);
}

async function saveConfig(e) {
  e.preventDefault();
  const btn = document.getElementById('protectionSave');
  saveNotice = ''; saveNoticeKind = '';
  saveMsg('');
  const pendingSecret = !!typedCredential(selectedTarget());
  let config;
  try { config = readProtectionForm(); }
  catch (err) { saveMsg(api.errorText(err, 'The request failed.'), 'bad'); return; }
  btn.disabled = true; btn.textContent = 'Saving…';
  saveMsg('Saving non-secret configuration through the control plane…');
  const res = await api.saveProtection(config);
  btn.disabled = false; btn.textContent = 'Save configuration';
  if (res.ok) {
    saveNotice = pendingSecret
      ? 'Configuration confirmed by the control plane. The typed secret was not sent; use Store credentials below.'
      : 'Configuration confirmed by the control plane.';
    saveNoticeKind = pendingSecret ? 'warn' : 'ok';
    saveMsg(saveNotice, saveNoticeKind);
    C.toast('Protection configuration saved.', pendingSecret ? 'warn' : 'ok', pendingSecret ? 9000 : 6000);
    await loadProtection(true);
  } else {
    saveMsg(res.error || 'The control plane rejected the configuration. Nothing was saved.', 'bad');
  }
}

/* ===== loading / wiring ===== */

export async function loadProtection(force = false) {
  const state = store.state;
  if (!state.siemAvailable) {
    store.set({ protection: { status: 'unavailable', http: 0, data: null, error: 'Ocelli server is unreachable. Check that the service is running.' } });
    return;
  }
  await ensureCapabilities(force);
  const capsState = store.state.capabilities || {};
  if (capsState.status !== 'available') {
    store.set({ protection: { status: 'unavailable', http: capsState.http || 0, data: null, error: 'Ocelli server is unreachable. Check that the service is running.' } });
    return;
  }
  const caps = normalizeCapabilities(capsState.data || {});
  if (capState(caps, 'backup') === 'no') {
    store.set({ protection: { status: 'unavailable', http: 200, data: null, error: 'The control plane does not advertise backup/protection.' } });
    return;
  }
  if (protPromise) return protPromise;
  const current = store.state.protection || {};
  if (!current.data) store.set({ protection: { ...current, status: 'loading', error: '' } });
  protPromise = (async () => {
    const res = await api.protection();
    if (res.ok) {
      store.set({ protection: { status: 'ok', http: res.status, data: res.data, error: '', at: Date.now() } });
    } else {
      const status = res.status === 404 || res.status === 501 ? 'unavailable'
        : res.status === 401 || res.status === 403 ? 'forbidden' : 'error';
      store.set({ protection: { ...(store.state.protection || {}), status, http: res.status, error: res.error, at: Date.now() } });
    }
  })().finally(() => { protPromise = null; });
  return protPromise;
}

function updateCredentialTarget(kind) {
  const applies = kind === 'smb' || kind === 's3';
  const btn = document.getElementById('protectionStoreCredentials');
  if (btn) btn.disabled = !applies;
  const note = document.getElementById('protectionCredTarget');
  if (note) {
    note.textContent = applies
      ? `Selected target: ${protectionKind(kind)}. Enter a new secret in the selected target fields above. A blank secret is never sent. Saved credentials remain until the control plane replaces them.`
      : 'Select an SMB or S3 target to store credentials. Local disk and USB targets do not use credentials.';
  }
}

function wireTargetToggles() {
  document.querySelectorAll('input[name="targetKind"]').forEach((r) => {
    if (r._wired) return;
    r._wired = true;
    r.addEventListener('change', () => {
      document.querySelectorAll('[data-target-fields]').forEach((box) => {
        box.hidden = box.dataset.targetFields !== r.value;
      });
      document.querySelectorAll('.choice').forEach((c) => {
        const input = c.querySelector('input[name="targetKind"]');
        c.classList.toggle('on', !!(input && input.checked));
      });
      clearCredentialInputs();
      updateCredentialTarget(r.value);
    });
  });
}

export function wireProtection() {
  document.querySelectorAll('[data-protection-refresh]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', () => loadProtection(true).then(() => C.toast('Protection state refreshed.', 'ok')));
  });
  const form = document.getElementById('protectionForm');
  if (form && !form._wired) { form._wired = true; form.addEventListener('submit', saveConfig); }
  wireTargetToggles();
  updateCredentialTarget(selectedTarget());
  const credBtn = document.querySelector('[data-protection-store-credentials]');
  if (credBtn && !credBtn._wired) { credBtn._wired = true; credBtn.addEventListener('click', () => storeCredentials(credBtn)); }
  const test = document.querySelector('[data-protection-test]');
  if (test && !test._wired) { test._wired = true; test.addEventListener('click', () => runTestConnection(test)); }
  const backup = document.querySelectorAll('[data-protection-backup]');
  backup.forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', () => runJobAction(b, 'Backup'));
  });
  const verify = document.querySelector('[data-protection-verify]');
  if (verify && !verify._wired) { verify._wired = true; verify.addEventListener('click', () => runJobAction(verify, 'Verify')); }
  document.querySelectorAll('[data-protection-restore]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', () => {
      const p = normalizeProtection((store.state.protection && store.state.protection.data) || {});
      const snap = p.snapshots[parseInt(b.dataset.protectionRestore, 10)];
      if (snap) openRestoreDialog(snap);
    });
  });
  const reveal = document.querySelector('[data-protection-reveal-kit]');
  if (reveal && !reveal._wired) {
    reveal._wired = true;
    reveal.addEventListener('click', () => {
      const p = normalizeProtection((store.state.protection && store.state.protection.data) || {});
      if (p.recoveryKit) openKitDialog(p.recoveryKit);
    });
  }
  const request = document.querySelector('[data-protection-request-kit]');
  if (request && !request._wired) {
    request._wired = true;
    request.addEventListener('click', openKitRequestDialog);
  }
  const livePre = document.querySelector('[data-protection-live-preflight]');
  if (livePre && !livePre._wired) {
    livePre._wired = true;
    livePre.addEventListener('click', () => runLivePreflight(livePre));
  }
  const liveStart = document.querySelector('[data-protection-live-start]');
  if (liveStart && !liveStart._wired) {
    liveStart._wired = true;
    liveStart.addEventListener('click', openLiveRestoreDialog);
  }
  C.wireDialogs(document);
}
