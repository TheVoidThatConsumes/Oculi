// views/settings.js — control-plane landing, Identity, Data, Sensors, System,
// and Danger Zone. All server state is capability-gated: a 404 or unreachable
// control plane renders an explicit unavailable state, never an empty success.
import * as C from '../components.js';
import * as api from '../api.js';
import * as store from '../store.js';
import { normalizeCapabilities, capState, fmtDate, fmtDuration, timeAgo, firstDefined, exactConfirm, normalizeMfaEnrollment, buildOtpauthUri, nodeState } from '../lib/format.js';
import { renderHealthPanels } from './status.js';
import { renderContentRegistry } from './content.js';

const PAGE_META = {
  identity: {
    title: 'Identity & Access',
    sub: 'Administrators, analysts, local accounts, and federated sign-in.',
  },
  data: {
    title: 'Data & Retention',
    sub: 'Event retention, storage, and the backup window for this deployment.',
  },
  sensors: {
    title: 'Sensors & Integrations',
    sub: 'Collector liveness, ingestion health, and identity-provider connections.',
  },
  system: {
    title: 'System',
    sub: 'Capabilities, runtime facts, TLS, retention, updates, and backup state.',
  },
  danger: {
    title: 'Danger Zone',
    sub: 'Destructive operations, only where the connected control plane advertises them.',
  },
};

const SUBNAV = [
  ['identity', 'Identity'],
  ['data', 'Data & retention'],
  ['sensors', 'Sensors'],
  ['protection', 'Protection'],
  ['system', 'System'],
  ['danger', 'Danger zone'],
];

let capsPromise = null;
let identityPromise = null;
let statusPromise = null;
let vpnPromise = null;
let contentPromise = null;

function capsOf(state) {
  return normalizeCapabilities((state.capabilities && state.capabilities.data) || {});
}

function capsStatus(state) {
  return (state.capabilities && state.capabilities.status) || 'unknown';
}

function hasCaps(state) {
  return capsStatus(state) === 'available';
}

function isBlocked(state) {
  return !state.siemAvailable || !hasCaps(state);
}

function stateLabel(value, yes = 'available', no = 'not available', unknown = 'not reported') {
  if (value === 'yes') return yes;
  if (value === 'no') return no;
  return unknown;
}

function connectBody(state) {
  if (!state.siemAvailable) {
    return `This Web is running standalone. Oculi registers the SIEM tab through
      <span class="mono">GET /tabs</span> and owns this control plane. Supply Chain
      continues to work without Oculi.`;
  }
  return `The control plane endpoint <span class="mono">GET /api/v1/system/capabilities</span>
    did not answer successfully. Settings cannot be read or changed in this build.`;
}

export function controlPlaneBanner(state) {
  if (!state.siemAvailable) {
    return C.callout('warn', 'Oculi control plane not available',
      `${connectBody(state)}<div class="callout-note">Install or connect the Oculi server to manage identity, retention, sensors, and system state.</div>`,
      '<a class="btn pri" href="#/sc-overview">Open Supply Chain</a><button type="button" class="btn" data-settings-refresh>Retry</button>');
  }
  const cs = capsStatus(state);
  if (cs === 'loading' || cs === 'unknown') return C.loading('Checking Oculi control plane…');
  if (cs === 'unavailable') {
    const http = Number((state.capabilities && state.capabilities.http) || 0);
    const detail = http === 404 || http === 501
      ? 'The capabilities endpoint is not available on this server.'
      : http >= 500
        ? `The capabilities endpoint returned a server error (HTTP ${C.esc(http)}).`
        : http
          ? `The capabilities endpoint returned HTTP ${C.esc(http)}.`
          : 'The capabilities endpoint did not answer.';
    return C.callout('warn', 'Oculi server is unreachable',
      `${connectBody(state)} ${detail}`,
      '<button type="button" class="btn" data-settings-refresh>Retry</button>');
  }
  if (cs === 'forbidden') {
    return C.callout('warn', 'Administrator access required',
      `The control plane answered HTTP ${C.esc((state.capabilities && state.capabilities.http) || 401)}. Sign in with an administrator account to view this page.`,
      '<button type="button" class="btn" data-settings-refresh>Retry</button>');
  }
  if (cs === 'error') {
    return C.callout('bad', 'Oculi control plane unreachable',
      C.esc((state.capabilities && state.capabilities.error) || 'The request failed.'),
      '<button type="button" class="btn" data-settings-refresh>Retry</button>');
  }
  return '';
}

export function settingsSubnav(active) {
  return `<nav class="settings-subnav" aria-label="Settings sections">${SUBNAV.map(([id, label]) =>
    `<a class="subnav-item${active === id ? ' on' : ''}" href="#/settings/${id}"${active === id ? ' aria-current="page"' : ''}>${C.esc(label)}</a>`).join('')}</nav>`;
}

function pageHead(title, sub, actions = '') {
  return C.pagehead('Settings', title, sub, actions);
}

function refreshAction() {
  return '<button type="button" class="btn" data-settings-refresh>Refresh</button>';
}

function blockedPage(state, meta) {
  return `${pageHead(meta.title, meta.sub, refreshAction())}
    ${settingsSubnav(state.settingsSub)}
    ${controlPlaneBanner(state)}
    ${!state.siemAvailable ? C.emptyState('Settings are unavailable in standalone Web',
      'Supply Chain findings, reports, and uploaded report rendering do not require Oculi. ' +
      'Connect an Oculi server to expose this control surface.',
      '<a class="btn pri" href="#/sc-overview">Open Supply Chain</a>')
      : C.emptyState('This build does not expose the control plane',
        'No settings were loaded and no changes were attempted.',
        '<button type="button" class="btn" data-settings-refresh>Retry</button>')}`;
}

function capabilitySummary(state) {
  const caps = capsOf(state);
  const cs = capsStatus(state);
  if (cs !== 'available') return '';
  return `<div class="caps-strip" aria-label="Capability summary">
    ${C.statusPill(caps.backup.state, `protection ${stateLabel(caps.backup.state)}`)}
    ${C.statusPill(caps.backup.offsite === 'no' ? 'warn' : caps.backup.offsite, `off-site ${caps.backup.offsite === 'yes' ? 'configured' : caps.backup.offsite === 'no' ? 'absent' : 'not reported'}`)}
    ${C.statusPill(caps.identity.state, `identity ${stateLabel(caps.identity.state)}`)}
    ${C.statusPill(caps.offline, 'offline-first')}
    ${caps.apiVersion ? `<span class="caps-version mono">API ${C.esc(caps.apiVersion)}</span>` : ''}
  </div>`;
}

const LANDING_CARDS = [
  ['identity', 'Identity & Access', 'Administrators, roles, MFA, and federated sign-in.', 'identity'],
  ['data', 'Data & Retention', 'Event retention, storage backend, and the backup window.', 'storage'],
  ['sensors', 'Sensors & Integrations', 'Collector liveness, ingest, GeoIP, and identity providers.', 'geoip'],
  ['protection', 'Protection', 'Encrypted backups, off-site copies, verification, and restore points.', 'backup'],
  ['system', 'System', 'Capabilities, version, TLS, retention, updates, and backup state.', 'system'],
  ['danger', 'Danger Zone', 'Destructive operations, gated by explicit confirmation.', 'danger'],
];

function cardState(state, key) {
  const caps = capsOf(state);
  if (capsStatus(state) !== 'available') return 'unknown';
  if (key === 'identity') return caps.identity.state;
  if (key === 'storage') return caps.storage.state;
  if (key === 'geoip') return caps.geoip;
  if (key === 'backup') return caps.backup.state;
  if (key === 'system') return 'yes';
  if (key === 'danger') return 'unknown';
  return 'unknown';
}

function landing(state) {
  const caps = capsOf(state);
  const cs = capsStatus(state);
  const cards = LANDING_CARDS.map(([id, title, desc, key]) =>
    `<a class="settings-card" href="#/settings/${id}">
      <span class="settings-card-kicker">Control plane</span>
      <span class="settings-card-title">${C.esc(title)}</span>
      <span class="settings-card-desc">${C.esc(desc)}</span>
      <span class="settings-card-foot">${cs === 'available' ? C.capabilityBadge(cardState(state, key)) : C.capabilityBadge('unknown', 'not reported')}</span>
    </a>`).join('');
  return `${pageHead('Control plane', 'Identity, retention, sensors, protection, and system state for this Oculi deployment.', refreshAction())}
    ${controlPlaneBanner(state)}
    ${capabilitySummary(state)}
    <div class="settings-grid">${cards}</div>
    ${cs === 'available' ? `<div class="panel settings-note"><h2>Operator note</h2>
      <p class="dim">Every value on these pages comes from the connected Oculi control plane. When an endpoint is missing,
      the page says so and leaves the last known state untouched. No change is reported as saved until the server confirms it.</p>
    </div>` : ''}`;
}

/* ===== Identity ===== */

function normalizeUsers(data) {
  const rows = Array.isArray(data) ? data
    : Array.isArray(data && data.users) ? data.users
      : Array.isArray(data && data.data) ? data.data
        : [];
  return rows.map((u) => ({
    id: u.id ?? u.user_id ?? u.username ?? '',
    username: u.username || u.name || u.login || '',
    display_name: u.display_name || u.displayName || u.name || '',
    email: u.email || '',
    role: u.role || (Array.isArray(u.roles) ? u.roles[0] : '') || 'viewer',
    enabled: u.enabled !== false && u.disabled !== true && u.status !== 'disabled',
    mfa: nodeState(firstDefined(u.mfa, u.mfa_enabled, u.mfaEnabled, u.otp, u.totp)) === 'yes',
    last_login: u.last_login || u.lastLogin || u.last_seen || '',
  }));
}

function normalizeSsoUsers(data) {
  const rows = Array.isArray(data) ? data
    : Array.isArray(data && data.users) ? data.users : [];
  return rows.map((u) => ({
    id: u.id ?? u.user_id ?? u.username ?? '',
    username: u.username || u.name || u.login || '',
    email: u.email || '',
    enabled: u.enabled !== false && u.disabled !== true,
  })).filter((u) => u.id || u.username);
}

function ssoUsers() {
  return (store.state.identity && store.state.identity.sso && store.state.identity.sso.users) || [];
}

function roleBadge(role) {
  const r = String(role || '').toLowerCase();
  const cls = r === 'admin' ? 'role-admin' : r === 'analyst' ? 'role-analyst' : 'role-viewer';
  return `<span class="role-badge ${cls}">${C.esc(role || 'viewer')}</span>`;
}

function identityPage(state) {
  const meta = PAGE_META.identity;
  if (isBlocked(state)) return blockedPage(state, meta);
  const ident = state.identity || {};
  const users = ident.users || [];
  const admins = users.filter((u) => String(u.role).toLowerCase() === 'admin').length;
  const mfa = users.filter((u) => u.mfa).length;
  let body = '';
  if (ident.status === 'loading' || ident.status === 'idle') body = C.loading('Loading identities…');
  else if (ident.status === 'unavailable') {
    body = `${C.emptyState('Identity API not available',
      `The control plane answered HTTP ${C.esc(ident.http || 404)} for <span class="mono">GET /api/v1/admin/identity/users</span>. ` +
      'User administration is not exposed by this Oculi build. No accounts were changed.',
      refreshAction())}
      <div class="panel"><h2>What is available</h2>${C.capabilityRow('Local identity', capsOf(state).identity.local)}${C.capabilityRow('OIDC', capsOf(state).identity.oidc)}${C.capabilityRow('SAML', capsOf(state).identity.saml)}</div>`;
  } else if (ident.status === 'forbidden') {
    body = C.callout('warn', 'Administrator access required', C.esc(ident.error || 'The identity endpoint rejected this session.'), refreshAction());
  } else if (ident.status === 'error') {
    body = C.callout('bad', 'Identity endpoint unavailable', C.esc(ident.error || 'The request failed.'), refreshAction());
  } else {
    const rows = users.map((u, i) => `<tr>
      <td class="ti">${C.esc(u.username || '—')}<div class="row-sub">${C.esc(u.display_name || '')}</div></td>
      <td>${roleBadge(u.role)}</td>
      <td>${u.mfa ? C.statusPill('yes', 'MFA') : C.statusPill('unknown', 'no MFA')}</td>
      <td>${u.enabled ? C.statusPill('yes', 'enabled') : C.statusPill('no', 'disabled')}</td>
      <td class="dim">${C.esc(u.last_login ? timeAgo(u.last_login) : 'never')}</td>
      <td class="row-actions identity-actions"><button type="button" class="btn" data-identity-edit="${i}">Edit</button>${u.mfa
        ? `<button type="button" class="btn" data-identity-mfa-disable="${i}">Disable MFA</button><button type="button" class="btn" data-identity-mfa-recovery="${i}">Reset recovery codes</button>`
        : `<button type="button" class="btn" data-identity-mfa-enable="${i}">Enable MFA</button>`}<button type="button" class="btn" data-identity-disable="${i}"${u.enabled ? '' : ' disabled'}>Disable</button><button type="button" class="btn danger" data-identity-delete="${i}">Delete</button></td>
    </tr>`).join('');
    const sso = ident.sso || {};
    const ssoRows = (sso.users || []).map((u, i) => `<tr>
      <td class="ti">${C.esc(u.username || '—')}<div class="row-sub">${C.esc(u.email || '')}</div></td>
      <td>${u.enabled ? C.statusPill('yes', 'enabled') : C.statusPill('no', 'disabled')}</td>
      <td class="row-actions"><button type="button" class="btn" data-sso-reset="${i}">Reset password</button><button type="button" class="btn" data-sso-toggle="${i}">${u.enabled ? 'Disable' : 'Enable'}</button></td>
    </tr>`).join('');
    const ssoPanel = sso.status === 'ok'
      ? `<div class="panel">
          <div class="huntbar"><h3 style="margin:0">SSO sign-in accounts</h3><span class="spacer"></span><button type="button" class="btn pri" data-sso-new>Add SSO user</button></div>
          ${ssoRows ? `<table><thead><tr><th>User</th><th>Status</th><th></th></tr></thead><tbody>${ssoRows}</tbody></table>` : '<div class="empty">No Keycloak accounts returned.</div>'}
          <div class="mnote">These accounts use the SIGN IN form. Password resets apply immediately; existing sessions may remain until expiry.</div>
        </div>`
      : (sso.status === 'unavailable' ? C.callout('warn', 'SSO account directory unavailable',
        'The Keycloak admin client is not configured or the directory could not be read. Password changes from this page are disabled.') : '');
    body = `${C.callout('info', 'SIGN IN uses Keycloak',
      'Use <b>Change my password</b> for SSO. Local accounts below are breakglass/service only.')}
      ${ssoPanel}
      <div class="kpis">
        ${C.stat('Identities', users.length, { accent: true })}
        ${C.stat('Admins', admins, { cls: admins ? '' : 'crit' })}
        ${C.stat('MFA enrolled', mfa, { sub: users.length ? `${Math.round((mfa / users.length) * 100)}%` : '' })}
      </div>
      <div class="panel">
        <div class="huntbar"><h2 style="margin:0">Local breakglass &amp; service accounts</h2><span class="spacer"></span><button type="button" class="btn pri" data-identity-new>Add local user</button></div>
        ${users.length ? `<table><thead><tr><th>User</th><th>Role</th><th>MFA</th><th>Status</th><th>Last sign-in</th><th></th></tr></thead><tbody>${rows}</tbody></table>` : '<div class="empty">No identities returned by the control plane.</div>'}
        <div class="mnote">Local breakglass/service accounts. These do not control Keycloak SIGN IN while local auth is disabled.</div>
      </div>`;
  }
  return `${pageHead(meta.title, meta.sub, `${refreshAction()}<button type="button" class="btn pri" data-settings-password>Change my password</button>`)}
    ${settingsSubnav('identity')}
    ${controlPlaneBanner(state)}
    ${body}`;
}

/* ===== Data & Retention ===== */

function retentionFacts(state) {
  const st = state.status || {};
  const cfg = st.config || {};
  const caps = capsOf(state);
  const raw = caps.raw || {};
  const capRet = raw.retention;
  let capDays = null;
  if (typeof capRet === 'number') capDays = capRet;
  else if (capRet && typeof capRet === 'object') capDays = firstDefined(capRet.days, capRet.retention_days, null);
  return {
    days: cfg.retention_days ?? capDays ?? null,
    database: cfg.database || '',
    backend: caps.storage.backend || '',
    state: caps.storage.state,
  };
}

function dataPage(state) {
  const meta = PAGE_META.data;
  if (isBlocked(state)) return blockedPage(state, meta);
  const facts = retentionFacts(state);
  const counts = (state.status && state.status.counts) || {};
  const total = Object.values(counts).reduce((a, b) => a + Number(b || 0), 0);
  const days = facts.days;
  return `${pageHead(meta.title, meta.sub, refreshAction())}
    ${settingsSubnav('data')}
    ${controlPlaneBanner(state)}
    <div class="kpis">
      ${C.stat('Retention', days == null ? 'not reported' : `${days} days`, { accent: true })}
      ${C.stat('Stored events', total || '—', { sub: 'current process view' })}
      ${C.stat('Storage backend', facts.backend || 'not reported')}
    </div>
    <div class="grid">
      ${C.panel('Retention policy', `
        <div class="kv"><span>Event retention</span><b>${days == null ? 'not reported' : `${C.esc(days)} days`}</b></div>
        <div class="kv"><span>Storage backend</span><b>${C.capabilityBadge(facts.state, facts.backend || undefined)}</b></div>
        <div class="kv"><span>Database</span><b class="mono dim">${C.esc(facts.database || 'not reported')}</b></div>
        <div class="kv"><span>Policy source</span><b>Oculi server</b></div>
        <div class="mnote">Retention is enforced by the Oculi server. This build does not advertise a retention-edit
          endpoint, so the control below is read-only rather than pretending a change was saved.</div>`)}
      ${C.panel('Protection window', `
        <p class="dim">Protection retention is configured with the backup target in Settings › Protection once that
          capability is advertised by the control plane.</p>
        ${C.capabilityRow('Protection', capsOf(state).backup.state)}
        ${C.capabilityRow('Schedule', capsOf(state).backup.schedule)}
        ${C.capabilityRow('Restore', capsOf(state).backup.restore)}
        <div class="mnote">An off-site copy is a separate control from local retention. Local-only backups do not satisfy an off-site requirement.</div>`)}
    </div>
    ${renderContentRegistry(state)}
    <div class="panel">
      <h3>Edit retention · unavailable</h3>
      <fieldset class="fieldset" disabled aria-describedby="retention-unavailable">
        <div class="form-grid">
          ${C.field({ id: 'retentionDays', label: 'Keep events for (days)', type: 'number', value: days ?? 30, min: 1, max: 3650, help: 'Server-side retention policy.' })}
          ${C.field({ id: 'retentionMode', label: 'Maintenance window', type: 'select', value: 'daily', options: [{ value: 'daily', label: 'Daily' }, { value: 'weekly', label: 'Weekly' }] })}
        </div>
      </fieldset>
      <div class="field-help" id="retention-unavailable">Editing is disabled because the connected control plane does not advertise a retention endpoint. No request was sent.</div>
    </div>`;
}

/* ===== Sensors & Integrations ===== */

function vpnProfileState(profile) {
  if (profile.revoked) return ['no', 'revoked'];
  if (profile.consumed_at) return ['yes', 'downloaded'];
  const expires = profile.expires_at ? new Date(profile.expires_at).getTime() : NaN;
  if (Number.isFinite(expires) && expires <= Date.now()) return ['warn', 'expired'];
  return ['yes', 'active'];
}

function vpnProfileRows(profiles, peers = []) {
  return profiles.map((p, i) => {
    const [state, label] = vpnProfileState(p);
    const active = state === 'yes' && label === 'active';
    const kind = p.kind === 'wireguard' ? 'WireGuard'
      : p.kind === 'ikev2-psk' ? 'IKEv2 (PSK, Apple)'
      : p.kind === 'ikev2-psk-android' ? 'IKEv2 (PSK, Android)'
      : p.kind === 'ikev2-psk-sswan' ? 'IKEv2 (PSK, strongSwan app)'
      : String(p.kind || 'not reported');
    const id = String(p.id || '');
    // Two directions of one event: the superseded row carries rotated_to,
    // the replacement returned by the control response carries rotated_from.
    const rotation = [
      p.rotated_to ? `rotated to ${String(p.rotated_to).slice(0, 12)}…` : '',
      p.rotated_from ? `rotated from ${String(p.rotated_from).slice(0, 12)}…` : '',
    ].filter(Boolean).join(' · ');
    const connected = active && peers.includes(p.name);
    return `<tr>
      <td class="ti">${C.esc(p.name || 'unnamed')}<div class="row-sub mono">${C.esc(id ? `${id.slice(0, 12)}…` : 'no id')}${rotation ? ` · ${C.esc(rotation)}` : ''}</div><div class="row-sub vpn-sub">${C.esc(kind)} · ${C.esc(p.endpoint || 'no endpoint')} · issued ${C.esc(fmtDate(p.created_at, 'not reported'))} → ${C.esc(fmtDate(p.expires_at, 'not reported'))}</div></td>
      <td>${C.esc(kind)}</td>
      <td class="mono dim">${C.esc(p.endpoint || 'not reported')}</td>
      <td>${connected ? '<span class="cst st-ack">connected</span>' : C.statusPill(state, label)}</td>
      <td class="dim">${C.esc(fmtDate(p.created_at, 'not reported'))}</td>
      <td class="dim">${C.esc(fmtDate(p.expires_at, 'not reported'))}</td>
      <td class="row-actions">
        ${active ? `<button type="button" class="btn pri" data-vpn-enroll="${i}" data-requires="admin">Show credentials</button>` : ''}
        ${p.revoked ? '' : `<button type="button" class="btn" data-vpn-rotate="${i}" data-requires="admin">Rotate</button><button type="button" class="btn danger" data-vpn-revoke="${i}" data-requires="admin">Revoke</button>`}
      </td>
    </tr>`;
  }).join('');
}

export function vpnPanel(state) {
  const vpn = state.vpn || {};
  const profiles = vpn.profiles || [];
  if (vpn.status === 'loading' || vpn.status === 'idle') {
    return C.panel('VPN profiles', C.loading('Loading VPN profiles…'));
  }
  if (vpn.status === 'unavailable') {
    return C.panel('VPN profiles', C.callout('warn', 'Local profile API not connected',
      'Wyrmwood profile issuance is not configured on this Oculi server. Profiles are issued locally on the same LAN. No public relay or cloud service is used.'));
  }
  if (vpn.status === 'error') {
    return C.panel('VPN profiles', C.callout('bad', 'VPN profiles unavailable',
      C.esc(vpn.error || 'The profile request failed.'), refreshAction()));
  }
  const health = (state.wyrm || {}).health || {};
  // A freshly verified snapshot beats a possibly stale heartbeat.
  const verified = state.vpnLive || null;
  const live = verified || ((((health.data || {}).health || {}).vpn) || {});
  const peers = Array.isArray(live.connected_peers) ? live.connected_peers : [];
  const liveState = String(live.live_state || live.state || 'unknown');
  const saCount = live.sa_count;
  const liveAt = verified ? new Date(verified.at).toISOString() : health.timestamp;
  const liveLabel = verified ? 'verified'
    : health.timestamp ? 'heartbeat' : '';
  const liveLine = `<div class="vpn-live"><span class="cst ${liveState === 'up' ? 'st-ack' : 'st-open'}">${C.esc(liveState)}</span>
    ${saCount != null ? `<b>${C.esc(String(saCount))}</b> established SA${Number(saCount) === 1 ? '' : 's'}` : ''}
    <span class="dim">${peers.length
      ? '· ' + peers.map(C.esc).join(', ')
      : '· peer identity not reported by this Wyrmwood build'}</span>
    <span class="dim">${liveLabel ? `· ${liveLabel} ${C.esc(timeAgo(liveAt))}` : '· no live state yet'}</span>
  </div>`;
  const matchProfile = (name) => profiles.find((p) => p.name === name
    && !p.revoked && !p.consumed_at)
    || profiles.find((p) => p.name === name) || null;
  const unmatched = peers.filter((name) => {
    const profile = matchProfile(name);
    return !profile || profile.revoked || profile.consumed_at;
  });
  const rows = unmatched.map((name) => `<tr>
      <td class="ti">${C.esc(name)}<div class="row-sub mono">no matching active profile</div></td>
      <td class="dim">not reported</td><td class="mono dim">not reported</td>
      <td><span class="cst st-ack">connected</span></td>
      <td class="dim">—</td><td class="dim">—</td><td class="row-actions"></td></tr>`).join('')
    + vpnProfileRows(profiles, peers);
  return C.panel('VPN profiles', `
    ${liveLine}
    <div class="wyrm-verify"><button type="button" class="btn pri" data-wyrm-vpn-verify data-requires="save_search" title="Reads the live tunnel state; it does not establish or restart a connection">Verify VPN now</button><span id="wyrmVpnVerifyResult" class="table-hint" role="status">Live verification not requested.</span></div>
    <table class="vpn-table profiles"><thead><tr><th scope="col">Device</th><th scope="col">Type</th><th scope="col">Endpoint</th><th scope="col">State</th><th scope="col">Issued</th><th scope="col">Expires</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead><tbody>${rows || '<tr><td colspan="7" class="empty">No VPN profiles issued.</td></tr>'}</tbody></table>
    <div class="mnote">Profiles are issued and rotated on this LAN. Show credentials creates a one-time enrollment code; Oculi never stores or logs it.</div>
    <div class="mnote">Revoking a profile here is an explicit administrator action, not an automatic response.</div>`,
    '',
    '<button type="button" class="btn pri" data-vpn-issue data-requires="admin">Issue profile</button>');
}

function sensorsPage(state) {
  const meta = PAGE_META.sensors;
  if (isBlocked(state)) return blockedPage(state, meta);
  const caps = capsOf(state);
  const st = state.status || {};
  const sources = st.sources || [];
  const ingest = st.ingest || {};
  const srcRows = sources.map((s) => {
    const live = s.last && !s.stale;
    return `<tr><td><span class="okdot${live ? '' : ' dimdot'}"></span>${C.esc(s.source)}</td><td class="dim">${C.esc(s.host)}</td><td>${C.esc(s.count || 0)}</td><td class="dim">${C.esc(s.last ? timeAgo(s.last) : 'never')}${s.stale ? ' · stale' : ''}</td></tr>`;
  }).join('') || '<tr><td colspan="4" class="empty">No collector sources reported.</td></tr>';
  return `${pageHead(meta.title, meta.sub, refreshAction())}
    ${settingsSubnav('sensors')}
    ${controlPlaneBanner(state)}
    <div class="grid">
      ${C.panel('Connections', `
        ${C.capabilityRow('Oculi SIEM tab', state.siemAvailable ? 'yes' : 'no', 'registered by GET /tabs')}
        ${C.capabilityRow('Web consumer', caps.web)}
        ${C.capabilityRow('GeoIP enrichment', caps.geoip)}
        ${C.capabilityRow('Local identity', caps.identity.local)}
        ${C.capabilityRow('OIDC', caps.identity.oidc)}
        ${C.capabilityRow('SAML', caps.identity.saml)}
        ${C.capabilityRow('Offline mode', caps.offline)}`)}
      ${C.panel('Ingest quality', `
        <div class="kv"><span>Accepted</span><b>${C.esc(ingest.accepted || 0)}</b></div>
        <div class="kv"><span>Rejected</span><b class="${ingest.rejected ? 'bad' : ''}">${C.esc(ingest.rejected || 0)}</b></div>
        <div class="kv"><span>Alerts generated</span><b>${C.esc(ingest.alerts_generated || 0)}</b></div>
        <div class="kv"><span>Last rejection</span><b class="dim">${C.esc(ingest.last_reject || 'none')}</b></div>
        <div class="mnote">Counters cover this server process; they reset on restart. Add sensors against the Oculi
          ingest endpoint configured on the server; credentials are not displayed in Web.</div>`)}
    </div>
    <div class="panel"><h3>Collector health</h3>
      <table><thead><tr><th>Source</th><th>Host</th><th>Events</th><th>Last seen</th></tr></thead><tbody>${srcRows}</tbody></table>
      <div class="mnote">A green dot means the source delivered an event in the last five minutes. Stale sources are not counted as healthy.</div>
    </div>
  `;
}

/* ===== System ===== */

function capRows(caps) {
  return [
    ['Backup / protection', caps.backup.state, caps.backup.local === 'yes' ? 'local repository present' : 'local repository not reported'],
    ['Off-site backup', caps.backup.offsite === 'no' ? 'warn' : caps.backup.offsite, caps.backup.offsite === 'no' ? 'not configured' : '', caps.backup.offsite === 'no' ? 'absent' : undefined],
    ['Backup schedule', caps.backup.schedule],
    ['Restore', caps.backup.restore],
    ['Identity', caps.identity.state, [caps.identity.local === 'yes' ? 'local' : '', caps.identity.oidc === 'yes' ? 'OIDC' : '', caps.identity.saml === 'yes' ? 'SAML' : ''].filter(Boolean).join(' · ')],
    ['Storage', caps.storage.state, caps.storage.backend || ''],
    ['Hardware seal', caps.seal.state, caps.seal.tpm2 === 'yes' ? 'TPM 2.0' : caps.seal.tpm2 === 'no' ? 'no TPM' : ''],
    ['High availability', caps.ha],
    ['Web', caps.web],
    ['GeoIP', caps.geoip],
    ['Offline-first', caps.offline],
    ['Update channel', capState(caps, 'update'), 'not reported by this control plane'],
  ].map(([label, state, detail, stateLabel]) => C.capabilityRow(label, state, detail || '', stateLabel)).join('');
}

function systemPage(state) {
  const meta = PAGE_META.system;
  if (isBlocked(state)) return blockedPage(state, meta);
  const caps = capsOf(state);
  const st = state.status || {};
  const cfg = st.config || {};
  const version = st.version || caps.version || caps.apiVersion || 'not reported';
  const tls = cfg.tls === true ? 'yes' : cfg.tls === false ? 'no' : capState(caps, 'tls');
  const retention = retentionFacts(state).days;
  const update = capState(caps, 'update');
  const backupState = caps.backup.state;
  return `${pageHead(meta.title, meta.sub, refreshAction())}
    ${settingsSubnav('system')}
    ${controlPlaneBanner(state)}
    <div class="kpis">
      ${C.stat('Version', version, { accent: true })}
      ${C.stat('TLS', stateLabel(tls, 'enabled', 'off'), { cls: tls === 'no' ? 'crit' : '' })}
      ${C.stat('Retention', retention == null ? 'not reported' : `${retention} days`)}
      ${C.stat('Backup', stateLabel(backupState), { cls: backupState === 'yes' ? '' : 'med' })}
      ${C.stat('Update', stateLabel(update), { cls: update === 'yes' ? '' : 'med' })}
    </div>
    <div class="grid">
      ${C.panel('Capabilities', `<div class="cap-list">${capRows(caps)}</div><div class="mnote">Capability states come from <span class="mono">GET /api/v1/system/capabilities</span>. “Not reported” is not treated as healthy.</div>`)}
      ${C.panel('Runtime facts', `
        <div class="kv"><span>Version</span><b>${C.esc(version)}</b></div>
        <div class="kv"><span>TLS listener</span><b>${C.statusPill(tls, tls === 'yes' ? 'enabled' : tls === 'no' ? 'off' : 'not reported')}</b></div>
        <div class="kv"><span>Auth enforced</span><b>${cfg.auth_enforced === true ? 'yes' : cfg.auth_enforced === false ? 'no' : 'not reported'}</b></div>
        <div class="kv"><span>Retention</span><b>${retention == null ? 'not reported' : `${C.esc(retention)} days`}</b></div>
        <div class="kv"><span>Database</span><b class="mono dim">${C.esc(cfg.database || 'not reported')}</b></div>
        <div class="kv"><span>Uptime</span><b>${(st.uptime_seconds || cfg.uptime_seconds) ? C.esc(fmtDuration(st.uptime_seconds || cfg.uptime_seconds)) : 'not reported'}</b></div>
        <div class="kv"><span>Off-site</span><b>${C.capabilityBadge(caps.backup.offsite === 'no' ? 'warn' : caps.backup.offsite, caps.backup.offsite === 'yes' ? 'configured' : caps.backup.offsite === 'no' ? 'absent' : undefined)}</b></div>
        <div class="mnote">System facts are read-only. Changes are applied by Oculi, not by editing files from the dashboard.</div>`)}
    </div>
    <div class="panel">
      <h3>Update & backup status</h3>
      <div class="status-grid">
        <div class="status-card"><span class="status-label">Update channel</span>${C.capabilityBadge(update)}<span class="status-detail">${update === 'unknown' ? 'The control plane does not report update state.' : 'Reported by the control plane.'}</span></div>
        <div class="status-card"><span class="status-label">Local backup</span>${C.capabilityBadge(caps.backup.local)}<span class="status-detail">${caps.backup.local === 'no' ? 'No local protection repository is present.' : 'Local repository state from the control plane.'}</span></div>
        <div class="status-card"><span class="status-label">Off-site copy</span>${C.capabilityBadge(caps.backup.offsite === 'no' ? 'warn' : caps.backup.offsite, caps.backup.offsite === 'yes' ? 'configured' : caps.backup.offsite === 'no' ? 'absent' : undefined)}<span class="status-detail">${caps.backup.offsite === 'no' ? 'Local-only protection is not an off-site backup.' : 'Off-site state from the control plane.'}</span></div>
      </div>
    </div>
    <details class="settings-details">
      <summary>Operational health, ingest, and audit trail</summary>
      ${renderHealthPanels(state, { runtime: false })}
    </details>`;
}

/* ===== Danger Zone ===== */

function dangerPage(state) {
  const meta = PAGE_META.danger;
  if (isBlocked(state)) return blockedPage(state, meta);
  const caps = capsOf(state);
  const erase = capState(caps, 'danger.erase');
  const sessions = capState(caps, 'identity.sessions');
  return `${pageHead(meta.title, meta.sub, refreshAction())}
    ${settingsSubnav('danger')}
    ${controlPlaneBanner(state)}
    ${C.callout('warn', 'These controls change or remove data',
      'Nothing on this page runs from a shell command. Every available operation requires a typed confirmation and administrator re-authentication. Operations the control plane does not advertise are shown disabled and are never attempted.')}
    <div class="grid">
      ${C.dangerZone({
        id: 'danger-erase', title: 'Erase local event data', level: 2,
        body: '<p>Removes stored events and cases from this Oculi deployment. Protection snapshots are separate and are not deleted by this action.</p>',
        disabled: erase !== 'yes',
        reason: 'Data erasure is not implemented in this build, so the control stays disabled regardless of what the control plane advertises. No request will be sent.',
        actions: `<button type="button" class="btn danger" disabled>Erase all event data</button>`,
      })}
      ${C.dangerZone({
        id: 'danger-sessions', title: 'Revoke all sessions', level: 2,
        body: '<p>Forces every signed-in administrator and analyst to authenticate again. Use this after a credential or device loss.</p>',
        disabled: sessions !== 'yes',
        reason: 'Revoking all sessions is not implemented in this build. Sign out individually from the account menu instead.',
        actions: '<button type="button" class="btn danger" disabled>Revoke sessions</button>',
      })}
    </div>
    <div class="panel"><h2>Why these controls are disabled</h2>
      <p class="dim">These operations are not implemented in this build, so their buttons stay disabled even when the server
        reports the capability. A missing capability is treated as unavailable, not as permission. Destructive operations would
        also require a specific confirmation phrase and a fresh re-authentication; the server remains the authority for both checks.</p>
      <div class="cap-list">
        ${C.capabilityRow('Data erasure', erase)}
        ${C.capabilityRow('Session revocation', sessions)}
        ${C.capabilityRow('Protection restore', caps.backup.restore)}
      </div>
    </div>`;
}

export function renderSettings(state) {
  const sub = state.settingsSub || '';
  if (!sub) return landing(state);
  if (sub === 'identity') return identityPage(state);
  if (sub === 'data') return dataPage(state);
  if (sub === 'sensors') return sensorsPage(state);
  if (sub === 'system') return systemPage(state);
  if (sub === 'danger') return dangerPage(state);
  return landing(state);
}

/* ===== loading ===== */

export async function ensureCapabilities(force = false) {
  const state = store.state;
  if (!state.siemAvailable) {
    store.set({ capabilities: { status: 'standalone', http: 0, data: null, error: 'Oculi server is unreachable. Check that the service is running.', at: Date.now() } });
    return store.state.capabilities;
  }
  const current = state.capabilities || {};
  const fresh = current.status === 'available' && Date.now() - (current.at || 0) < 60000;
  if (!force && fresh) return current;
  if (capsPromise) return capsPromise;
  store.set({ capabilities: { ...current, status: current.status === 'available' ? 'available' : 'loading', error: '' } });
  capsPromise = (async () => {
    const res = await api.capabilities();
    const status = res.ok ? 'available'
      : res.status === 404 || res.status === 501 ? 'unavailable'
        : res.status === 401 || res.status === 403 ? 'forbidden'
          : 'error';
    const payload = {
      status,
      http: res.status,
      data: res.ok ? res.data : null,
      error: res.ok ? '' : res.error,
      at: Date.now(),
    };
    store.set({ capabilities: payload });
    return payload;
  })().finally(() => { capsPromise = null; });
  return capsPromise;
}

export async function loadIdentity(force = false) {
  const state = store.state;
  if (!state.siemAvailable || !hasCaps(state)) return;
  const current = state.identity || {};
  if (!force && current.status === 'ok') return;
  if (identityPromise) return identityPromise;
  store.set({ identity: { ...current, status: 'loading', error: '' } });
  identityPromise = (async () => {
    const [res, ssoRes] = await Promise.all([
      api.identityUsers(),
      api.identitySsoUsers().catch(() => null),
    ]);
    const sso = !ssoRes ? { status: 'unavailable', users: [], error: 'The SSO account directory request failed.' }
      : ssoRes.ok ? { status: 'ok', users: normalizeSsoUsers(ssoRes.data) }
        : { status: ssoRes.status === 404 || ssoRes.status === 501 ? 'unavailable' : 'error',
            users: [], error: ssoRes.error, http: ssoRes.status };
    if (res.ok) {
      store.set({ identity: { status: 'ok', users: normalizeUsers(res.data), sso, error: '', http: res.status } });
    } else {
      const status = res.status === 404 || res.status === 501 ? 'unavailable'
        : res.status === 401 || res.status === 403 ? 'forbidden' : 'error';
      store.set({ identity: { ...(store.state.identity || {}), status, users: [], sso, error: res.error, http: res.status } });
    }
  })().finally(() => { identityPromise = null; });
  return identityPromise;
}

export async function loadStatusData(force = false) {
  const state = store.state;
  if (!state.siemAvailable) return;
  if (statusPromise) return statusPromise;
  if (!force && state.status && state.statusAt && Date.now() - state.statusAt < 30000) return;
  statusPromise = (async () => {
    try {
      const [status, audit, detections] = await Promise.all([
        api.status(), api.audit(50), api.detections(),
      ]);
      // The api helpers return null on failure instead of throwing, so the
      // catch below never sees it: keep last-known data and say it failed.
      if (!status) {
        store.set({ statusError: 'Server status is unavailable. Showing last known data.',
                    statusAt: Date.now() });
        return;
      }
      store.set({ status, audit, detections, statusAt: Date.now(), statusError: null });
    } catch (e) {
      // Keep last-known data instead of presenting a failed fetch as zeros.
      store.set({ statusError: api.errorText(e, 'Server status is unavailable.'), statusAt: Date.now() });
    }
  })().finally(() => { statusPromise = null; });
  return statusPromise;
}

function loadContent(force = false) {
  const current = store.state.content || {};
  if (contentPromise) return contentPromise;
  if (!force && current.status === 'ok'
      && Date.now() - (current.at || 0) < 30000) {
    return Promise.resolve(current);
  }
  store.set({
    content: {
      ...current,
      status: current.status === 'ok' ? 'ok' : 'loading',
      error: '',
    },
  });
  contentPromise = (async () => {
    const res = await api.contentPacks(20);
    if (!res.ok) {
      store.set({
        content: {
          status: res.status === 404 || res.status === 501
            ? 'unavailable' : 'error',
          http: res.status,
          data: null,
          error: res.error,
          at: Date.now(),
        },
      });
      return;
    }
    store.set({
      content: {
        status: 'ok', http: res.status, data: res.data || {},
        error: '', at: Date.now(),
      },
    });
  })().finally(() => { contentPromise = null; });
  return contentPromise;
}

export function loadVpnProfiles(force = false) {
  const current = store.state.vpn || {};
  if (vpnPromise) return vpnPromise;
  if (!force && current.status === 'ok' && Date.now() - (current.at || 0) < 30000) {
    return Promise.resolve(current);
  }
  store.set({
    vpn: { ...current, status: current.status === 'ok' ? 'ok' : 'loading', error: '' },
  });
  vpnPromise = (async () => {
    const res = await api.vpnProfiles();
    if (res.ok && res.data && res.data.configured === false) {
      store.set({
        vpn: {
          status: 'unavailable', http: res.status, profiles: [], at: Date.now(),
          error: res.data.error || 'Wyrmwood profile issuance is not configured.',
        },
      });
    } else if (res.ok) {
      const profiles = (res.data && Array.isArray(res.data.profiles)) ? res.data.profiles : [];
      store.set({ vpn: { status: 'ok', http: res.status, profiles, error: '', at: Date.now() } });
      // A configured edge API is enough to offer the tab; telemetry is not
      // a prerequisite for managing VPN profiles.
      if (store.state.wyrmAvailable !== true) store.set({ wyrmAvailable: true });
    } else {
      const status = res.status === 501 || res.status === 404 ? 'unavailable' : 'error';
      store.set({
        vpn: {
          status, http: res.status, profiles: [], at: Date.now(),
          error: res.error || 'The VPN profile request failed.',
        },
      });
    }
  })().finally(() => { vpnPromise = null; });
  return vpnPromise;
}

export async function loadSettings(force = false) {
  const state = store.state;
  const sub = state.settingsSub || '';
  await ensureCapabilities(force);
  if (!store.state.siemAvailable) return;
  if (hasCaps(store.state) && sub === 'identity') await loadIdentity(force);
  if (hasCaps(store.state) && ['system', 'sensors', 'data', 'danger'].includes(sub)) {
    await loadStatusData(force);
  }
  if (hasCaps(store.state) && sub === 'data') await loadContent(force);
}

/* ===== interaction ===== */

function roledUsers() {
  return (store.state.identity && store.state.identity.users) || [];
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

function formError(id, msg) {
  const el = document.getElementById(id);
  if (el) el.textContent = msg;
}

function readReauth() {
  const password = (document.getElementById('reauthPassword') || {}).value || '';
  const otp = (document.getElementById('reauthOtp') || {}).value || '';
  return { password, otp };
}

function openUserDialog(user) {
  const editing = !!user;
  const u = user || { role: 'analyst', enabled: true };
  const idx = editing ? roledUsers().indexOf(user) : -1;
  const body = `<form id="identityForm" class="dialog-form" novalidate>
    <div class="form-grid">
      ${C.field({ id: 'userUsername', label: 'Username', value: u.username || '', required: !editing, disabled: editing, autocomplete: 'off', help: 'Letters, numbers, dot, dash, underscore.' })}
      ${C.field({ id: 'userDisplay', label: 'Display name', value: u.display_name || '', autocomplete: 'off' })}
      ${C.field({ id: 'userEmail', label: 'Email', type: 'email', value: u.email || '', autocomplete: 'off' })}
      ${C.field({ id: 'userRole', label: 'Role', type: 'select', value: u.role || 'analyst', options: [{ value: 'admin', label: 'Administrator' }, { value: 'analyst', label: 'Analyst' }, { value: 'viewer', label: 'Viewer' }] })}
      ${C.field({ id: 'userPassword', label: editing ? 'Reset password (optional)' : 'Initial password', type: 'password', required: !editing, autocomplete: 'new-password', help: 'At least 12 characters. Never stored in the browser.' })}
      ${C.field({ id: 'userConfirm', label: 'Confirm password', type: 'password', required: !editing, autocomplete: 'new-password' })}
    </div>
    <label class="checkline" for="userEnabled"><input type="checkbox" id="userEnabled"${u.enabled !== false ? ' checked' : ''}><span>Account enabled</span></label>
    <fieldset class="fieldset"><legend>Re-authenticate as administrator</legend>
      <div class="form-grid">
        ${C.field({ id: 'reauthPassword', label: 'Your current password (optional for a fresh SSO session)', type: 'password', optional: true, autocomplete: 'current-password', help: 'Used only for step-up when the session is older than 15 minutes; never persisted.' })}
        ${C.field({ id: 'reauthOtp', label: 'Authenticator code', type: 'text', autocomplete: 'one-time-code', inputmode: 'numeric', optional: true })}
      </div>
    </fieldset>
    <div id="identityFormError" class="form-error" role="alert"></div>
    <input type="hidden" id="identityIndex" value="${idx}">
    <input type="hidden" id="identityEditing" value="${editing ? '1' : '0'}">
  </form>`;
  dialogRoot().innerHTML = C.dialog({
    id: 'identityDialog',
    title: editing ? `Edit ${u.username || 'user'}` : 'Add identity',
    eyebrow: 'Identity & Access',
    body,
    wide: true,
    actions: `<button type="button" class="btn" data-dialog-close>Cancel</button><button type="submit" form="identityForm" class="btn pri" id="identitySave">${editing ? 'Save changes' : 'Create user'}</button>`,
  });
  C.openDialog('identityDialog');
  const form = document.getElementById('identityForm');
  if (!form) return;
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    formError('identityFormError', '');
    const btn = document.getElementById('identitySave');
    const editingNow = document.getElementById('identityEditing').value === '1';
    const username = (document.getElementById('userUsername').value || '').trim();
    const password = document.getElementById('userPassword').value || '';
    const confirm = document.getElementById('userConfirm').value || '';
    const role = document.getElementById('userRole').value;
    const reauth = readReauth();
    if (!/^[A-Za-z0-9._-]{2,64}$/.test(username)) { formError('identityFormError', 'Username must be 2–64 letters, numbers, dot, dash, or underscore.'); return; }
    if (password && password.length < 12) { formError('identityFormError', 'Password must be at least 12 characters.'); return; }
    if (password !== confirm) { formError('identityFormError', 'Passwords do not match.'); return; }
    if (!['admin', 'analyst', 'viewer'].includes(role)) { formError('identityFormError', 'Choose a valid role.'); return; }
    const payload = {
      id: editingNow ? (u.id || username) : undefined,
      username,
      display_name: (document.getElementById('userDisplay').value || '').trim(),
      email: (document.getElementById('userEmail').value || '').trim(),
      role,
      enabled: document.getElementById('userEnabled').checked,
    };
    if (password) payload.password = password;
    if (btn) { btn.disabled = true; btn.textContent = 'Saving…'; }
    const res = await api.identitySaveUser(payload, reauth);
    if (res.ok) {
      C.closeDialog('identityDialog');
      C.toast(editingNow ? 'Identity updated.' : 'Identity created.', 'ok');
      await loadIdentity(true);
    } else {
      formError('identityFormError', res.error || 'The control plane rejected the change.');
      if (btn) { btn.disabled = false; btn.textContent = editingNow ? 'Save changes' : 'Create user'; }
    }
  });
}

function openDisableDialog(user) {
  const phrase = `DISABLE ${user.username}`;
  const body = `<p>Disabling <b>${C.esc(user.username)}</b> immediately ends its ability to sign in. Existing sessions may remain valid until they expire.</p>
    <div class="confirm-box"><span class="confirm-label">Type <code>${C.esc(phrase)}</code> to confirm</span>
      <input class="search" id="disableConfirm" autocomplete="off" spellcheck="false" aria-describedby="disableConfirmHelp" data-autofocus>
      <div class="field-help" id="disableConfirmHelp">Case-sensitive. This phrase is specific to this account.</div>
    </div>
    <fieldset class="fieldset"><legend>Re-authenticate as administrator</legend>
      <div class="form-grid">
        ${C.field({ id: 'reauthPassword', label: 'Your current password (optional for a fresh SSO session)', type: 'password', optional: true, autocomplete: 'current-password' })}
        ${C.field({ id: 'reauthOtp', label: 'Authenticator code', type: 'text', autocomplete: 'one-time-code', inputmode: 'numeric', optional: true })}
      </div>
    </fieldset>
    <div id="disableError" class="form-error" role="alert"></div>`;
  dialogRoot().innerHTML = C.dialog({
    id: 'disableDialog', title: `Disable ${user.username}`, eyebrow: 'Danger zone',
    body, actions: '<button type="button" class="btn" data-dialog-close>Cancel</button><button type="button" class="btn danger" id="disableSubmit">Disable account</button>',
  });
  C.openDialog('disableDialog');
  document.getElementById('disableSubmit').addEventListener('click', async () => {
    const typed = document.getElementById('disableConfirm').value;
    const btn = document.getElementById('disableSubmit');
    if (typed !== phrase) { formError('disableError', `Type exactly: ${phrase}`); return; }
    const reauth = readReauth();
    btn.disabled = true; btn.textContent = 'Disabling…';
    const res = await api.identitySaveUser({ id: user.id || user.username, username: user.username, enabled: false }, reauth);
    if (res.ok) {
      C.closeDialog('disableDialog');
      C.toast(`Disabled ${user.username}.`, 'ok');
      await loadIdentity(true);
    } else {
      formError('disableError', res.error || 'The control plane rejected the change.');
      btn.disabled = false; btn.textContent = 'Disable account';
    }
  });
}

function ssoReauthFields() {
  return `<fieldset class="fieldset"><legend>Re-authenticate as administrator</legend>
    <div class="form-grid">
      ${C.field({ id: 'reauthPassword', label: 'Your current password', type: 'password', optional: true, autocomplete: 'current-password', help: 'Required when the admin session is older than 15 minutes.' })}
      ${C.field({ id: 'reauthOtp', label: 'Authenticator code', type: 'text', autocomplete: 'one-time-code', inputmode: 'numeric', optional: true })}
    </div>
  </fieldset>`;
}

function openSsoCreateDialog() {
  const body = `<form id="ssoCreateForm" class="dialog-form" novalidate>
    <div class="form-grid">
      ${C.field({ id: 'ssoUsername', label: 'Username', required: true, autocomplete: 'off' })}
      ${C.field({ id: 'ssoEmail', label: 'Email', type: 'email', autocomplete: 'off' })}
      ${C.field({ id: 'ssoNewPassword', label: 'Initial password', type: 'password', required: true, autocomplete: 'new-password', help: 'At least 12 characters.' })}
      ${C.field({ id: 'ssoConfirmPassword', label: 'Confirm password', type: 'password', required: true, autocomplete: 'new-password' })}
    </div>
    ${ssoReauthFields()}
    <div id="ssoCreateError" class="form-error" role="alert"></div>
  </form>`;
  dialogRoot().innerHTML = C.dialog({
    id: 'ssoCreateDialog', title: 'Add SSO user', eyebrow: 'Identity & Access',
    body, actions: '<button type="button" class="btn" data-dialog-close>Cancel</button><button type="button" class="btn pri" id="ssoCreateSubmit">Create user</button>',
  });
  C.openDialog('ssoCreateDialog');
  const btn = document.getElementById('ssoCreateSubmit');
  if (btn) btn.addEventListener('click', async () => {
    formError('ssoCreateError', '');
    const username = (document.getElementById('ssoUsername').value || '').trim();
    const email = (document.getElementById('ssoEmail').value || '').trim();
    const password = document.getElementById('ssoNewPassword').value || '';
    const confirm = document.getElementById('ssoConfirmPassword').value || '';
    if (!username) { formError('ssoCreateError', 'Username is required.'); return; }
    if (password.length < 12) { formError('ssoCreateError', 'Password must be at least 12 characters.'); return; }
    if (password !== confirm) { formError('ssoCreateError', 'Passwords do not match.'); return; }
    btn.disabled = true; btn.textContent = 'Creating…';
    const res = await api.identitySsoCreate({ username, email, password, enabled: true }, readReauth());
    if (res.ok) {
      C.closeDialog('ssoCreateDialog');
      C.toast(`Created ${username}.`, 'ok');
      await loadIdentity(true);
    } else {
      formError('ssoCreateError', res.status === 403
        ? 'Re-authentication failed.'
        : res.error || 'Keycloak rejected the account.');
      btn.disabled = false; btn.textContent = 'Create user';
    }
  });
}

function openSsoStateDialog(user) {
  if (!user || !user.id) return;
  const enable = !user.enabled;
  const phrase = `${enable ? 'ENABLE' : 'DISABLE'} ${user.username}`;
  const body = `<p>${enable ? 'Re-enable' : 'Disable'} <b>${C.esc(user.username)}</b>. ${enable ? 'The account can sign in again.' : 'Existing sessions may remain until they expire.'}</p>
    <div class="confirm-box"><span class="confirm-label">Type <code>${C.esc(phrase)}</code> to confirm</span>
      <input class="search" id="ssoStateConfirm" autocomplete="off" spellcheck="false">
    </div>
    ${ssoReauthFields()}
    <div id="ssoStateError" class="form-error" role="alert"></div>`;
  dialogRoot().innerHTML = C.dialog({
    id: 'ssoStateDialog', title: `${enable ? 'Enable' : 'Disable'} ${user.username}`,
    eyebrow: 'Identity & Access', body,
    actions: `<button type="button" class="btn" data-dialog-close>Cancel</button><button type="button" class="${enable ? 'btn pri' : 'btn danger'}" id="ssoStateSubmit">${enable ? 'Enable' : 'Disable'}</button>`,
  });
  C.openDialog('ssoStateDialog');
  const btn = document.getElementById('ssoStateSubmit');
  if (btn) btn.addEventListener('click', async () => {
    formError('ssoStateError', '');
    if ((document.getElementById('ssoStateConfirm').value || '') !== phrase) {
      formError('ssoStateError', `Type exactly: ${phrase}`); return;
    }
    btn.disabled = true; btn.textContent = 'Saving…';
    const res = await api.identitySsoSetEnabled(user.id, enable, readReauth());
    if (res.ok) {
      C.closeDialog('ssoStateDialog');
      C.toast(`${enable ? 'Enabled' : 'Disabled'} ${user.username}.`, 'ok');
      await loadIdentity(true);
    } else {
      formError('ssoStateError', res.status === 403 ? 'Re-authentication failed.' : res.error || 'Keycloak rejected the change.');
      btn.disabled = false; btn.textContent = enable ? 'Enable' : 'Disable';
    }
  });
}

function openSsoResetDialog(user) {
  if (!user || !user.id) return;
  const body = `<p>Set a new Keycloak password for <b>${C.esc(user.username)}</b>. Existing sessions may remain valid until they expire.</p>
    <form id="ssoResetForm" class="dialog-form" novalidate>
      <div class="form-grid">
        ${C.field({ id: 'ssoNew', label: 'New password', type: 'password', required: true, autocomplete: 'new-password', help: 'At least 12 characters.' })}
        ${C.field({ id: 'ssoConfirm', label: 'Confirm password', type: 'password', required: true, autocomplete: 'new-password' })}
      </div>
      <fieldset class="fieldset"><legend>Re-authenticate as administrator</legend>
        <div class="form-grid">
          ${C.field({ id: 'reauthPassword', label: 'Your current password', type: 'password', optional: true, autocomplete: 'current-password', help: 'Required when the admin session is older than 15 minutes.' })}
          ${C.field({ id: 'reauthOtp', label: 'Authenticator code', type: 'text', autocomplete: 'one-time-code', inputmode: 'numeric', optional: true })}
        </div>
      </fieldset>
      <div id="ssoResetError" class="form-error" role="alert"></div>
    </form>`;
  dialogRoot().innerHTML = C.dialog({
    id: 'ssoResetDialog',
    title: `Reset ${user.username || 'SSO'} password`,
    eyebrow: 'Identity & Access',
    body,
    actions: '<button type="button" class="btn" data-dialog-close>Cancel</button><button type="button" class="btn pri" id="ssoResetSubmit">Reset password</button>',
  });
  C.openDialog('ssoResetDialog');
  const btn = document.getElementById('ssoResetSubmit');
  if (btn) btn.addEventListener('click', async () => {
    formError('ssoResetError', '');
    const password = (document.getElementById('ssoNew').value || '');
    const confirm = (document.getElementById('ssoConfirm').value || '');
    if (password.length < 12) { formError('ssoResetError', 'Password must be at least 12 characters.'); return; }
    if (password !== confirm) { formError('ssoResetError', 'Passwords do not match.'); return; }
    btn.disabled = true; btn.textContent = 'Resetting…';
    const res = await api.identitySsoResetPassword(user.id, password, readReauth());
    if (res.ok) {
      C.closeDialog('ssoResetDialog');
      C.toast(`Reset the password for ${user.username}.`, 'ok');
      await loadIdentity(true);
    } else {
      formError('ssoResetError', res.status === 403
        ? 'Re-authentication failed; enter your current administrator password or code.'
        : res.error || 'Keycloak rejected the password reset.');
      btn.disabled = false; btn.textContent = 'Reset password';
    }
  });
}

const IDENTITY_ACTIONS = {
  delete: {
    eyebrow: 'Danger zone',
    title: (u) => `Delete ${u.username}`,
    phrase: (u) => `DELETE ${u.username}`,
    description: (u) => `Remove <b>${C.esc(u.username)}</b> from this deployment. The server should revoke the account's sessions; this action cannot be undone.`,
    warningTitle: 'Irreversible account removal',
    warning: 'Deleting an administrator can leave the deployment without an administrator. Verify another working administrator exists before continuing.',
    ack: 'I understand this permanently removes the account and its sessions.',
    submit: 'Delete user',
    busy: 'Deleting…',
    danger: true,
    endpoint: (u) => `DELETE /api/v1/admin/identity/users/${encodeURIComponent(u.username)}`,
    call: (u, reauth) => api.identityDeleteUser(u.username, reauth),
  },
  mfaEnable: {
    eyebrow: 'Identity & Access',
    title: (u) => `Enable MFA for ${u.username}`,
    phrase: (u) => `ENABLE MFA ${u.username}`,
    description: (u) => `Start TOTP enrolment for <b>${C.esc(u.username)}</b>. The server returns a secret, provisioning URI, and recovery codes <b>once</b>. Store them offline before closing the next dialog.`,
    warningTitle: 'One-time secret',
    warning: 'If you close the one-time dialog without storing the secret, you may need to disable and re-enable MFA.',
    submit: 'Enable MFA',
    busy: 'Enabling…',
    endpoint: (u) => `POST /api/v1/admin/identity/users/${encodeURIComponent(u.username)}/mfa/enable`,
    call: (u, reauth) => api.identityEnableMfa(u.username, reauth),
  },
  mfaDisable: {
    eyebrow: 'Identity & Access',
    title: (u) => `Disable MFA for ${u.username}`,
    phrase: (u) => `DISABLE MFA ${u.username}`,
    description: (u) => `Disable TOTP for <b>${C.esc(u.username)}</b>. Until MFA is enrolled again, the account relies on its password or identity provider.`,
    warningTitle: 'Weaker sign-in',
    warning: 'Disabling MFA removes the second factor from this account immediately. Confirm the account owner requested it.',
    submit: 'Disable MFA',
    busy: 'Disabling…',
    danger: true,
    endpoint: (u) => `POST /api/v1/admin/identity/users/${encodeURIComponent(u.username)}/mfa/disable`,
    call: (u, reauth) => api.identityDisableMfa(u.username, reauth),
  },
  mfaRecovery: {
    eyebrow: 'Identity & Access',
    title: (u) => `Rotate recovery codes for ${u.username}`,
    phrase: (u) => `RESET MFA ${u.username}`,
    description: (u) => `Generate new recovery codes for <b>${C.esc(u.username)}</b>. Existing recovery codes should stop working once the server applies the rotation. The new codes are shown once.`,
    warningTitle: 'Previous codes are invalidated',
    warning: 'Store the new codes offline before closing the one-time dialog. The old codes should be treated as invalid immediately.',
    submit: 'Rotate codes',
    busy: 'Rotating…',
    endpoint: (u) => `POST /api/v1/admin/identity/users/${encodeURIComponent(u.username)}/mfa/recovery`,
    call: (u, reauth) => api.identityResetRecoveryCodes(u.username, reauth),
  },
};

function identityActionErrorText(action, user, res) {
  const endpoint = action.endpoint(user);
  if (res.status === 404 || res.status === 501) {
    return `This control plane does not expose ${endpoint} (HTTP ${res.status}). No change was made.`;
  }
  if (res.status === 401 || res.status === 403) {
    return `Step-up verification failed or administrator access is required (HTTP ${res.status}): ${res.error || 'the server rejected the re-authentication'}. No change was made.`;
  }
  if (res.status === 0) {
    return `The control plane was unreachable, so ${endpoint} was not applied. ${res.error || ''}`.trim();
  }
  return `${res.error || 'The control plane rejected the request.'} No change was confirmed.`;
}

function openIdentityActionDialog(user, key) {
  const action = IDENTITY_ACTIONS[key];
  if (!action) return;
  if (!user || !user.username) {
    C.toast('This identity has no username; the action was not sent.', 'bad');
    return;
  }
  const phrase = action.phrase(user);
  const ack = action.ack
    ? `<label class="checkline" for="identityActionAck"><input type="checkbox" id="identityActionAck"><span>${C.esc(action.ack)}</span></label>`
    : '';
  const body = `<p>${action.description(user)}</p>
    ${action.warning ? C.callout('warn', action.warningTitle || 'Confirm this change', action.warning) : ''}
    <div class="confirm-box"><span class="confirm-label">Type <code>${C.esc(phrase)}</code> to confirm</span>
      <input class="search" id="identityActionConfirm" autocomplete="off" spellcheck="false" aria-describedby="identityActionConfirmHelp">
      <div class="field-help" id="identityActionConfirmHelp">Case-sensitive. This phrase applies to this request only.</div>
    </div>
    ${ack}
    <fieldset class="fieldset"><legend>Re-authenticate as administrator</legend>
      <div class="form-grid">
        ${C.field({ id: 'reauthPassword', label: 'Your current password (optional for a fresh SSO session)', type: 'password', optional: true, autocomplete: 'current-password', help: 'Used only when the admin session is older than 15 minutes; never persisted.' })}
        ${C.field({ id: 'reauthOtp', label: 'Authenticator code', type: 'text', autocomplete: 'one-time-code', inputmode: 'numeric', optional: true })}
      </div>
    </fieldset>
    <div id="identityActionError" class="form-error" role="alert"></div>`;
  dialogRoot().innerHTML = C.dialog({
    id: 'identityActionDialog',
    title: action.title(user),
    eyebrow: action.eyebrow,
    body,
    wide: true,
    actions: `<button type="button" class="btn" data-dialog-close>Cancel</button><button type="button" class="btn ${action.danger ? 'danger' : 'pri'}" id="identityActionSubmit">${C.esc(action.submit)}</button>`,
  });
  const d = C.openDialog('identityActionDialog');
  if (d) {
    d.addEventListener('close', () => {
      // The confirmation phrase and re-authentication fields are secrets too.
      setTimeout(() => { if (d.isConnected) d.remove(); }, 0);
    }, { once: true });
  }
  const btn = document.getElementById('identityActionSubmit');
  if (!btn) return;
  btn.addEventListener('click', async () => {
    const err = document.getElementById('identityActionError');
    const typed = (document.getElementById('identityActionConfirm') || {}).value || '';
    if (!exactConfirm(typed, phrase)) {
      if (err) err.textContent = `Type exactly: ${phrase}`;
      const input = document.getElementById('identityActionConfirm');
      if (input) input.focus();
      return;
    }
    if (action.ack) {
      const ackEl = document.getElementById('identityActionAck');
      if (!ackEl || !ackEl.checked) {
        if (err) err.textContent = 'Confirm that you understand what this action removes.';
        if (ackEl) ackEl.focus();
        return;
      }
    }
    const reauth = readReauth();
    btn.disabled = true;
    btn.textContent = action.busy;
    if (err) err.textContent = '';
    const res = await action.call(user, reauth);
    const rejected = res.ok && res.data && (res.data.ok === false || res.data.success === false);
    if (!res.ok || rejected) {
      const text = rejected
        ? ((res.data && (res.data.error || res.data.message)) || 'The control plane reported that the change was not applied.')
        : identityActionErrorText(action, user, res);
      if (err) err.textContent = text;
      btn.disabled = false;
      btn.textContent = action.submit;
      return;
    }
    C.closeDialog('identityActionDialog');
    identityActionSucceeded(user, key, res);
  });
}

function identityActionSucceeded(user, key, res) {
  if (key === 'delete') {
    C.toast(`Deleted ${user.username}.`, 'ok');
    loadIdentity(true);
    return;
  }
  if (key === 'mfaDisable') {
    C.toast(`Disabled MFA for ${user.username}.`, 'ok');
    loadIdentity(true);
    return;
  }
  const material = normalizeMfaEnrollment(res.data);
  if (!material.hasMaterial) {
    const text = key === 'mfaEnable'
      ? 'The server accepted MFA enrolment but returned no secret, provisioning URI, or recovery codes. Nothing was displayed. If MFA is now enabled, disable it and retry or recover through the server.'
      : 'The server accepted the recovery-code rotation but returned no new codes. Nothing was displayed. Treat the previous codes as invalid and retry.';
    C.toast(text, 'warn', 12000);
    loadIdentity(true);
    return;
  }
  openMfaMaterialDialog(user, material, key === 'mfaEnable' ? 'enable' : 'recovery');
  loadIdentity(true);
}

function openMfaMaterialDialog(user, material, mode) {
  const derived = !material.provisioningUri && !!material.secret;
  const uri = material.provisioningUri || (derived ? buildOtpauthUri(material.secret, user.username) : '');
  const codes = material.recoveryCodes.join('\n');
  const secretBlock = material.secret
    ? `<div class="confirm-box kit-box"><div class="confirm-label">TOTP secret</div><pre class="kit-codes" tabindex="0" aria-label="MFA TOTP secret">${C.esc(material.secret)}</pre></div>`
    : '';
  const uriBlock = uri
    ? `<div class="confirm-box"><div class="confirm-label">Provisioning URI${derived ? ' (derived from the secret because the server did not return one)' : ''}</div><pre class="kit-codes" tabindex="0" aria-label="MFA provisioning URI">${C.esc(uri)}</pre></div>`
    : '<div class="field-help">The control plane did not return a provisioning URI.</div>';
  const codeBlock = codes
    ? `<div class="confirm-box kit-box"><div class="confirm-label">Recovery codes</div><pre class="kit-codes" tabindex="0" aria-label="MFA recovery codes">${C.esc(codes)}</pre></div>`
    : '<div class="field-help">The control plane did not return recovery codes.</div>';
  const title = mode === 'enable'
    ? `MFA enrolled for ${user.username}`
    : `Recovery codes rotated for ${user.username}`;
  const body = `<div class="callout bad" role="alert"><div class="callout-body"><div class="callout-title">Store this offline now — shown once</div>
    <div class="callout-text">These values are removed from this page when the dialog closes. Do not email them, paste them into chat, or keep them on the protected host. Web does not write them to local storage.</div></div></div>
    ${secretBlock}${uriBlock}${codeBlock}
    <div id="mfaMaterialError" class="form-error" role="alert"></div>`;
  dialogRoot().innerHTML = C.dialog({
    id: 'mfaMaterialDialog',
    title,
    eyebrow: 'Shown once',
    body,
    actions: '<button type="button" class="btn" id="mfaMaterialDismiss">Close without storing</button><button type="button" class="btn pri" id="mfaMaterialAck" data-autofocus>I stored these offline</button>',
  });
  const d = C.openDialog('mfaMaterialDialog');
  let acknowledged = false;
  if (d) {
    d.addEventListener('close', () => {
      // Remove the one-time material from the DOM whether the dialog was
      // acknowledged, dismissed with Escape, or closed with the X button.
      setTimeout(() => { if (d.isConnected) d.remove(); }, 0);
      if (!acknowledged) {
        C.toast('MFA material was cleared without acknowledgement. If you did not store it, disable and re-enable MFA or rotate the codes.', 'warn', 12000);
      }
    }, { once: true });
  }
  const ack = document.getElementById('mfaMaterialAck');
  if (ack) {
    ack.addEventListener('click', () => {
      acknowledged = true;
      C.closeDialog('mfaMaterialDialog');
      C.toast('MFA material acknowledged and cleared from this page. Keep the offline copy secure.', 'ok', 9000);
    });
  }
  const dismiss = document.getElementById('mfaMaterialDismiss');
  if (dismiss) dismiss.addEventListener('click', () => C.closeDialog('mfaMaterialDialog'));
}

function vpnProfileList() {
  return (store.state.vpn && store.state.vpn.profiles) || [];
}

async function vpnResponseError(res) {
  try {
    const payload = await res.clone().json();
    if (payload && payload.error) return String(payload.error);
  } catch (_) { /* fall through */ }
  if (res.status === 410) return 'This profile artifact was already downloaded or removed.';
  return `The profile request failed (HTTP ${res.status}).`;
}

async function downloadVpnProfile(profile) {
  if (!profile || !profile.id) return;
  let res;
  try {
    res = await api.fetchVpnProfileArtifact(profile.id);
  } catch (e) {
    C.toast(api.errorText(e, 'The profile download failed.'), 'bad');
    return;
  }
  if (!res.ok) {
    const text = await vpnResponseError(res);
    C.toast(text, 'bad', 9000);
    if (res.status === 410 || res.status === 404) loadVpnProfiles(true);
    return;
  }
  let blob;
  try {
    blob = await res.blob();
  } catch (_) {
    C.toast('The profile artifact could not be read. Try again before rotating.', 'bad');
    return;
  }
  if (!blob.size) {
    C.toast('The profile artifact was empty. No file was saved.', 'bad');
    return;
  }
  const type = String(res.headers.get('content-type') || '');
  const disposition = String(res.headers.get('content-disposition') || '');
  const match = disposition.match(/filename="?([^";]+)"?/i);
  const safe = String(profile.name || 'profile')
    .replace(/[^A-Za-z0-9_.-]+/g, '-').slice(0, 48) || 'profile';
  const suffix = type.includes('apple-aspen-config') ? '.mobileconfig'
    : type.includes('strongswan') ? '.sswan'
    : type.startsWith('text/plain') ? '.conf' : '.txt';
  const upstream = match ? match[1].replace(/[^A-Za-z0-9_.-]/g, '') : '';
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = upstream || `wyrm-${safe}${suffix}`;
  link.rel = 'noopener';
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
  C.toast('Profile downloaded. It will not be offered again.', 'ok', 9000);
  await loadVpnProfiles(true);
}

function openVpnIssueDialog() {
  const body = `<form id="vpnIssueForm" class="dialog-form" novalidate>
    <div class="form-grid">
      ${C.field({ id: 'vpnName', label: 'Profile name', value: 'tablet', required: true, maxlength: 64, autocomplete: 'off', help: 'Identifies the device. Not used as a secret.' })}
      ${C.field({ id: 'vpnKind', label: 'Profile type', type: 'select', value: 'ikev2-psk', options: [{ value: 'ikev2-psk', label: 'IKEv2 (PSK, Apple)' }, { value: 'ikev2-psk-android', label: 'IKEv2 (PSK, Android)' }, { value: 'wireguard', label: 'WireGuard' }], help: 'Android profiles use vpn.android_endpoint or the LAN address; Apple and WireGuard require vpn.endpoint_name.' })}
      ${C.field({ id: 'vpnTtl', label: 'Valid for (hours)', type: 'number', value: '24', min: 1, max: 168, help: 'The one-time download expires after this window. Maximum 7 days.' })}
    </div>
    <div class="mnote">Wyrmwood issues this profile on the local control API. Oculi never receives the credential material in its configuration or logs.</div>
    <div id="vpnIssueError" class="form-error" role="alert"></div>
  </form>`;
  dialogRoot().innerHTML = C.dialog({
    id: 'vpnIssueDialog',
    title: 'Issue VPN profile',
    eyebrow: 'Sensors & Integrations',
    body,
    actions: '<button type="button" class="btn" data-dialog-close>Cancel</button><button type="submit" form="vpnIssueForm" class="btn pri" id="vpnIssueSubmit">Issue profile</button>',
  });
  C.openDialog('vpnIssueDialog');
  const form = document.getElementById('vpnIssueForm');
  if (!form) return;
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    formError('vpnIssueError', '');
    const name = (document.getElementById('vpnName').value || '').trim();
    const kind = document.getElementById('vpnKind').value || '';
    const hours = Math.max(1, Math.min(168, parseInt(document.getElementById('vpnTtl').value, 10) || 24));
    const btn = document.getElementById('vpnIssueSubmit');
    btn.disabled = true;
    btn.textContent = 'Issuing…';
    const res = await api.issueVpnProfile(name, kind, hours * 3600);
    if (!res.ok) {
      // Show Wyrmwood's own reason: only Apple/WireGuard kinds need
      // vpn.endpoint_name, while Android uses vpn.android_endpoint or the
      // current LAN address.
      const text = res.error
        || (res.status === 409
          ? 'Wyrmwood refused the profile; check its VPN endpoint configuration.'
          : 'The profile could not be issued.');
      formError('vpnIssueError', text);
      btn.disabled = false;
      btn.textContent = 'Issue profile';
      return;
    }
    C.closeDialog('vpnIssueDialog');
    C.toast(`Issued ${name}. Use Show credentials to deliver it to the device.`, 'ok', 9000);
    await loadVpnProfiles(true);
  });
}

function openVpnEnrollDialog(profile) {
  const body = `<p>Open this link on <b>${C.esc(profile.name || 'the device')}</b>, or enter the code on the enrollment page. The credentials appear once; Wyrmwood removes the artifact after the first view.</p>
    <div id="vpnEnrollQr" class="vpn-qr" hidden></div>
    <label class="fldrow">Enrollment link<input id="vpnEnrollUrl" class="search mono" readonly value=""></label>
    <label class="fldrow">Enrollment code<input id="vpnEnrollCode" class="search mono" readonly value=""></label>
    <div class="mnote" id="vpnEnrollMeta">Creating a one-time code…</div>
    <div id="vpnEnrollError" class="form-error" role="alert"></div>`;
  dialogRoot().innerHTML = C.dialog({
    id: 'vpnEnrollDialog',
    title: 'Device credentials',
    eyebrow: 'One-time enrollment',
    body,
    actions: '<button type="button" class="btn" data-dialog-close>Close</button><a class="btn" id="vpnEnrollOpen" target="_blank" rel="noopener" hidden>Open here</a><button type="button" class="btn" id="vpnEnrollCreate">New code</button>',
  });
  C.openDialog('vpnEnrollDialog');
  const create = document.getElementById('vpnEnrollCreate');
  const mint = async () => {
    formError('vpnEnrollError', '');
    create.disabled = true;
    const res = await api.mintVpnEnroll(profile.id, {
      name: profile.name || 'device', kind: profile.kind || '',
    });
    create.disabled = false;
    if (!res.ok) {
      formError('vpnEnrollError', res.error || 'The enrollment code could not be created.');
      return;
    }
    const data = res.data || {};
    document.getElementById('vpnEnrollUrl').value = data.url || '';
    document.getElementById('vpnEnrollCode').value = data.code || '';
    const qr = document.getElementById('vpnEnrollQr');
    if (data.svg) {
      const img = new Image();
      img.alt = `QR code for the ${profile.name || 'device'} enrollment link`;
      img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(data.svg);
      qr.replaceChildren(img);
      qr.hidden = false;
    }
    document.getElementById('vpnEnrollMeta').textContent =
      `Expires ${data.expires_at}. The credentials appear only after the device presses Show.`;
    const open = document.getElementById('vpnEnrollOpen');
    open.href = data.url || '';
    open.hidden = !data.url;
  };
  create.addEventListener('click', mint);
  mint();
}

function openVpnRotateDialog(profile) {
  const name = profile.name || 'this profile';
  const body = `<p>Rotate <b>${C.esc(name)}</b>?</p>
    <p>The current profile is revoked and its artifact is removed. The replacement must be downloaded once and installed on the device before it expires.</p>
    <div class="mnote">Rotation reissues the profile. It does not rotate the underlying server credential.</div>
    <div id="vpnRotateError" class="form-error" role="alert"></div>`;
  dialogRoot().innerHTML = C.dialog({
    id: 'vpnRotateDialog',
    title: 'Rotate VPN profile',
    eyebrow: 'Sensors & Integrations',
    body,
    actions: '<button type="button" class="btn" data-dialog-close>Cancel</button><button type="button" class="btn pri" id="vpnRotateSubmit">Rotate profile</button>',
  });
  C.openDialog('vpnRotateDialog');
  const btn = document.getElementById('vpnRotateSubmit');
  if (!btn) return;
  btn.addEventListener('click', async () => {
    formError('vpnRotateError', '');
    btn.disabled = true;
    btn.textContent = 'Rotating…';
    const res = await api.rotateVpnProfile(profile.id);
    if (!res.ok) {
      formError('vpnRotateError', res.error || 'The profile could not be rotated.');
      btn.disabled = false;
      btn.textContent = 'Rotate profile';
      return;
    }
    C.closeDialog('vpnRotateDialog');
    await loadVpnProfiles(true);
    const replacement = res.data && res.data.profile;
    if (replacement && replacement.id) openVpnReplacementDialog(replacement);
    C.toast(`Rotated ${name}. Download the replacement now.`, 'ok', 9000);
  });
}

function openVpnReplacementDialog(profile) {
  const name = profile.name || 'the device';
  const body = `<p>The replacement for <b>${C.esc(name)}</b> is ready.</p>
    <p>Download it now. Wyrmwood removes the artifact after one successful fetch, and Oculi does not store it.</p>
    <div class="mnote">If you close this dialog, you can still download the replacement from the profile list until it expires.</div>`;
  dialogRoot().innerHTML = C.dialog({
    id: 'vpnReplacementDialog',
    title: 'Download replacement profile',
    eyebrow: 'Sensors & Integrations',
    body,
    actions: '<button type="button" class="btn" data-dialog-close>Later</button><button type="button" class="btn pri" id="vpnReplacementDownload">Download replacement</button>',
  });
  C.openDialog('vpnReplacementDialog');
  const btn = document.getElementById('vpnReplacementDownload');
  if (!btn) return;
  btn.addEventListener('click', async () => {
    btn.disabled = true;
    btn.textContent = 'Downloading…';
    await downloadVpnProfile(profile);
    C.closeDialog('vpnReplacementDialog');
    btn.disabled = false;
    btn.textContent = 'Download replacement';
  });
}

function openVpnRevokeDialog(profile) {
  const name = profile.name || 'this profile';
  const body = `<p>Revoke <b>${C.esc(name)}</b>?</p>
    <p>The profile is revoked and its artifact is removed. The device cannot reconnect until a new profile is issued and installed.</p>
    <div id="vpnRevokeError" class="form-error" role="alert"></div>`;
  dialogRoot().innerHTML = C.dialog({
    id: 'vpnRevokeDialog',
    title: 'Revoke VPN profile',
    eyebrow: 'Sensors & Integrations',
    body,
    actions: '<button type="button" class="btn" data-dialog-close>Cancel</button><button type="button" class="btn danger" id="vpnRevokeSubmit">Revoke profile</button>',
  });
  C.openDialog('vpnRevokeDialog');
  const btn = document.getElementById('vpnRevokeSubmit');
  if (!btn) return;
  btn.addEventListener('click', async () => {
    formError('vpnRevokeError', '');
    btn.disabled = true;
    btn.textContent = 'Revoking…';
    const res = await api.revokeVpnProfile(profile.id);
    if (!res.ok) {
      formError('vpnRevokeError', res.error || 'The profile could not be revoked.');
      btn.disabled = false;
      btn.textContent = 'Revoke profile';
      return;
    }
    C.closeDialog('vpnRevokeDialog');
    C.toast(`Revoked ${name}.`, 'ok');
    await loadVpnProfiles(true);
  });
}

export function wireSettings() {
  document.querySelectorAll('[data-settings-password]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', () => window.dispatchEvent(new Event('oculi:change-password')));
  });
  document.querySelectorAll('[data-settings-refresh]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', () => {
      loadSettings(true).then(() => {
        C.toast('Control plane state refreshed.', 'ok');
      });
    });
  });
  document.querySelectorAll('[data-sso-new]').forEach((b) => {
    if (b._wired) return; b._wired = true;
    b.addEventListener('click', openSsoCreateDialog);
  });
  document.querySelectorAll('[data-sso-toggle]').forEach((b) => {
    if (b._wired) return; b._wired = true;
    b.addEventListener('click', () => {
      const u = ssoUsers()[parseInt(b.dataset.ssoToggle, 10)];
      if (u) openSsoStateDialog(u);
    });
  });
  document.querySelectorAll('[data-sso-reset]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', () => {
      const u = ssoUsers()[parseInt(b.dataset.ssoReset, 10)];
      if (u) openSsoResetDialog(u);
    });
  });
  document.querySelectorAll('[data-identity-new]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', () => openUserDialog(null));
  });
  document.querySelectorAll('[data-identity-edit]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', () => {
      const u = roledUsers()[parseInt(b.dataset.identityEdit, 10)];
      if (u) openUserDialog(u);
    });
  });
  document.querySelectorAll('[data-identity-disable]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', () => {
      const u = roledUsers()[parseInt(b.dataset.identityDisable, 10)];
      if (u) openDisableDialog(u);
    });
  });
  [['data-identity-delete', 'identityDelete', 'delete'],
    ['data-identity-mfa-enable', 'identityMfaEnable', 'mfaEnable'],
    ['data-identity-mfa-disable', 'identityMfaDisable', 'mfaDisable'],
    ['data-identity-mfa-recovery', 'identityMfaRecovery', 'mfaRecovery']].forEach(([attr, datasetKey, action]) => {
    document.querySelectorAll(`[${attr}]`).forEach((b) => {
      if (b._wired) return;
      b._wired = true;
      b.addEventListener('click', () => {
        const u = roledUsers()[parseInt(b.dataset[datasetKey], 10)];
        if (u) openIdentityActionDialog(u, action);
      });
    });
  });
  wireVpn();
}

export function wireVpn() {
  document.querySelectorAll('[data-vpn-issue]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', openVpnIssueDialog);
  });
  document.querySelectorAll('[data-vpn-enroll]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', () => {
      const p = vpnProfileList()[parseInt(b.dataset.vpnEnroll, 10)];
      if (p) openVpnEnrollDialog(p);
    });
  });
  document.querySelectorAll('[data-vpn-rotate]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', () => {
      const p = vpnProfileList()[parseInt(b.dataset.vpnRotate, 10)];
      if (p) openVpnRotateDialog(p);
    });
  });
  document.querySelectorAll('[data-vpn-revoke]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', () => {
      const p = vpnProfileList()[parseInt(b.dataset.vpnRevoke, 10)];
      if (p) openVpnRevokeDialog(p);
    });
  });
}
