// lib/format.js — DOM-free formatting and contract-normalisation helpers.
// Kept dependency-free so the same functions can be unit-tested with Node's
// built-in test runner (no npm packages, no build step).

export const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

export function asObject(v) {
  return isObject(v) ? v : {};
}

export function firstDefined(...values) {
  for (const v of values) if (v !== undefined && v !== null) return v;
  return undefined;
}

export function fmtBytes(n) {
  if (n === null || n === undefined || n === '' || !Number.isFinite(Number(n))) return '—';
  const num = Math.max(0, Number(n));
  if (num < 1024) return `${Math.round(num)} B`;
  const units = ['KB', 'MB', 'GB', 'TB', 'PB'];
  let value = num / 1024;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) { value /= 1024; i += 1; }
  return `${value >= 10 ? value.toFixed(0) : value.toFixed(1)} ${units[i]}`;
}

export function fmtDuration(seconds) {
  if (seconds === null || seconds === undefined || !Number.isFinite(Number(seconds))) return '—';
  let s = Math.max(0, Math.round(Number(seconds)));
  const d = Math.floor(s / 86400); s %= 86400;
  const h = Math.floor(s / 3600); s %= 3600;
  const m = Math.floor(s / 60); s %= 60;
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  if (m) return `${m}m ${s}s`;
  return `${s}s`;
}

export function fmtDate(iso, fallback = '—') {
  if (!iso) return fallback;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString(undefined, {
    year: 'numeric', month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit',
  });
}

// Long identifiers (IPv6, hashes, domains) share a prefix, so an
// end-truncated label makes them look identical; keep both ends.
export function clipMiddle(value, max = 22) {
  const text = String(value ?? '');
  const limit = Math.max(4, Number(max) || 22);
  if (text.length <= limit) return text;
  const head = Math.ceil((limit - 1) / 2);
  const tail = Math.floor((limit - 1) / 2);
  return text.slice(0, head) + '\u2026' + text.slice(-tail);
}

export function timeAgo(iso) {
  if (!iso) return 'never';
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return String(iso);
  const s = Math.max(0, Math.round((Date.now() - t) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}

// Well-known ports, so a number reads as a service.
const SERVICES = {
  22: 'ssh', 53: 'dns', 80: 'http', 123: 'ntp', 443: 'https', 445: 'smb',
  853: 'dns-over-tls', 1883: 'mqtt', 3306: 'mysql', 5432: 'postgres',
  6379: 'redis', 8080: 'http-alt', 8443: 'https-alt',
};

export function serviceName(port) {
  const n = Number(port);
  return Number.isFinite(n) ? (SERVICES[n] || '') : '';
}

export function fmtEndpoint(ip, port) {
  if (ip === null || ip === undefined || ip === '') return '';
  const hasPort = port !== null && port !== undefined && port !== '';
  if (!hasPort) return String(ip);
  const name = serviceName(port);
  return `${ip}:${port}${name ? ` (${name})` : ''}`;
}

// Coerce the many shapes a capability can take into yes / no / unknown.
// Unknown is deliberately not rendered as success.
export function nodeState(value) {
  if (value === undefined || value === null) return 'unknown';
  if (value === true) return 'yes';
  if (value === false) return 'no';
  if (typeof value === 'number') return value > 0 ? 'yes' : 'no';
  if (typeof value === 'string') {
    const v = value.trim().toLowerCase();
    if (['true', 'yes', 'available', 'enabled', 'ready', 'configured',
      'complete', 'active', 'installed', 'supported', 'ok'].includes(v)) return 'yes';
    if (['false', 'no', 'unavailable', 'disabled', 'missing', 'absent',
      'not_configured', 'none'].includes(v)) return 'no';
    return 'unknown';
  }
  if (Array.isArray(value)) return value.length ? 'yes' : 'no';
  if (isObject(value)) {
    for (const key of ['available', 'enabled', 'configured', 'ready',
      'installed', 'supported', 'present']) {
      if (key in value) return nodeState(value[key]);
    }
    if (Array.isArray(value.targets)) return value.targets.length ? 'yes' : 'no';
    const booleans = Object.values(value).filter((v) => typeof v === 'boolean');
    if (booleans.length) return booleans.some(Boolean) ? 'yes' : 'no';
    return 'unknown';
  }
  return 'unknown';
}

export function normalizeCapabilities(payload) {
  const body = asObject(payload);
  const nested = asObject(body.capabilities);
  const raw = Object.keys(nested).length ? nested : body;
  const backup = asObject(raw.backup);
  const identity = asObject(raw.identity);
  const storage = asObject(raw.storage);
  const seal = asObject(raw.seal);
  return {
    raw,
    apiVersion: firstDefined(raw.api_version, raw.apiVersion) ?? null,
    version: firstDefined(raw.version) ?? null,
    tls: firstDefined(raw.tls) ?? null,
    retention: firstDefined(raw.retention) ?? null,
    update: firstDefined(raw.update) ?? null,
    backup: {
      state: nodeState(backup),
      local: nodeState(backup.local),
      offsite: nodeState(backup.offsite),
      schedule: nodeState(backup.schedule),
      restore: nodeState(backup.restore),
      targets: Array.isArray(backup.targets) ? backup.targets : [],
    },
    identity: {
      state: nodeState(identity),
      local: nodeState(identity.local),
      oidc: nodeState(identity.oidc),
      saml: nodeState(identity.saml),
    },
    storage: {
      state: nodeState(storage),
      backend: storage.backend || storage.kind || null,
    },
    seal: {
      state: nodeState(seal),
      tpm2: nodeState(seal.tpm2),
      shamir: nodeState(seal.shamir),
      hardwareBacked: nodeState(seal.hardware_backed),
    },
    ha: nodeState(raw.ha),
    web: nodeState(raw.web),
    geoip: nodeState(raw.geoip),
    offline: nodeState(raw.offline),
  };
}

// Only yes means yes. Unknown is rendered as "not reported", never green.
export function capState(caps, path) {
  if (!caps) return 'unknown';
  const raw = caps.raw && typeof caps.raw === 'object' ? caps.raw : caps;
  const parts = String(path || '').split('.').filter(Boolean);
  let node = raw;
  for (const part of parts) {
    if (!isObject(node) || !(part in node)) return 'unknown';
    node = node[part];
  }
  return nodeState(node);
}

export function exactConfirm(input, expected) {
  return String(input ?? '') === String(expected ?? '');
}

/* ===== one-time MFA material ===== */

// Normalise the several shapes a control plane may use for an MFA enrolment
// or a recovery-code rotation. Callers render this once and then clear it from
// the DOM; nothing here writes to storage.
export function normalizeMfaEnrollment(payload) {
  const body = asObject(payload);
  const nested = firstDefined(body.mfa, body.enrollment, body.totp, body.draft, body.data);
  const value = asObject(nested);
  const src = Object.keys(value).length ? { ...body, ...value } : body;
  const secret = String(firstDefined(
    src.secret, src.shared_secret, src.sharedSecret, src.totp_secret,
    src.totpSecret, src.manual_secret, src.manualSecret, '',
  ) || '').trim();
  const uriValue = firstDefined(
    src.provisioning_uri, src.provisioningUri, src.otpauth_url, src.otpauthUri,
    src.otpauth, src.uri, src.qr_uri, src.qrUri, '',
  );
  const provisioningUri = typeof uriValue === 'string' && !/^data:/i.test(uriValue)
    ? uriValue.trim().slice(0, 4096) : '';
  const rawCodes = firstDefined(
    src.recovery_codes, src.recoveryCodes, src.backup_codes, src.backupCodes,
    src.codes, [],
  );
  let recoveryCodes = [];
  if (Array.isArray(rawCodes)) {
    recoveryCodes = rawCodes.map((code) => String(code).trim()).filter(Boolean);
  } else if (typeof rawCodes === 'string') {
    recoveryCodes = rawCodes.split(/\r?\n/).map((code) => code.trim()).filter(Boolean);
  }
  return {
    secret,
    provisioningUri,
    recoveryCodes,
    hasMaterial: !!(secret || provisioningUri || recoveryCodes.length),
  };
}

// A standards-compliant TOTP URI is safe to derive for display when a server
// returns a secret but no provisioning URI. It is never sent anywhere.
export function buildOtpauthUri(secret, account, issuer = 'Oculi') {
  const clean = String(secret || '').replace(/\s+/g, '');
  if (!clean) return '';
  const label = `${issuer}:${account || 'account'}`;
  const params = new URLSearchParams({ secret: clean, issuer });
  return `otpauth://totp/${encodeURIComponent(label)}?${params.toString()}`;
}

/* ===== target security indicators ===== */

export function normalizeTargetSecurity(target) {
  const t = asObject(target);
  return {
    tls: nodeState(firstDefined(t.tls, t.use_tls, t.useTls, t.secure, t.encrypted)),
    version: String(firstDefined(
      t.version, t.smb_version, t.smbVersion, t.protocol_version,
      t.protocolVersion, t.signature_version, t.signatureVersion, t.api_version, '',
    ) || '').trim(),
    objectLock: nodeState(firstDefined(t.object_lock, t.objectLock)),
  };
}

/* ===== setup draft sanitation ===== */

const SECRET_KEY = /(password|passwd|passphrase|secret|token|private_?key|credential|api_?key|access_?key)/i;
const UNSAFE_KEY = /^(__proto__|constructor|prototype)$/;

function looksLikeSecretValue(value) {
  return typeof value === 'string'
    && /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(value);
}

// Recursively remove credential-shaped keys and private-key material. The
// setup draft only ever carries non-secret intent; this guard catches a field
// that is added accidentally later.
export function sanitizeSetupDraft(value, depth = 0) {
  if (depth > 8) return undefined;
  if (Array.isArray(value)) {
    return value
      .map((item) => sanitizeSetupDraft(item, depth + 1))
      .filter((item) => item !== undefined);
  }
  if (!isObject(value)) {
    return looksLikeSecretValue(value) ? undefined : value;
  }
  const out = {};
  for (const key of Object.keys(value)) {
    if (SECRET_KEY.test(key) || UNSAFE_KEY.test(key)) continue;
    const clean = sanitizeSetupDraft(value[key], depth + 1);
    if (clean !== undefined) out[key] = clean;
  }
  return out;
}

function asString(value, max = 512) {
  const raw = firstDefined(value, '');
  return typeof raw === 'string' ? raw.trim().slice(0, max) : '';
}

function asPort(value, fallback = 443) {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 && n <= 65535 ? n : fallback;
}

// Accept both a flat draft and a `{draft: {...}}` envelope. Only the fields
// this wizard owns are rendered; unknown non-secret fields are preserved in
// the sanitized draft and are sent back unchanged on save.
export function normalizeSetupDraft(payload) {
  const body = asObject(payload);
  const raw = asObject(firstDefined(body.draft, body));
  const tls = asObject(firstDefined(raw.tls, raw.network));
  const data = asObject(raw.data);
  const protection = asObject(raw.protection);
  const tlsMode = asString(tls.mode, 32).toLowerCase();
  const offsiteKind = asString(protection.offsite_kind || protection.offsiteKind, 16).toLowerCase();
  return {
    tls: {
      enabled: tls.enabled === true,
      mode: ['self-signed', 'existing', 'disabled'].includes(tlsMode) ? tlsMode : 'self-signed',
      hostname: asString(tls.hostname, 253),
      listen_host: asString(firstDefined(tls.listen_host, tls.listenHost, tls.bind), 64) || '127.0.0.1',
      port: asPort(tls.port, 443),
      cert_path: asString(firstDefined(tls.cert_path, tls.certificate_path), 512),
    },
    data: {
      retention_days: (() => {
        const n = Number(data.retention_days ?? data.retentionDays);
        return Number.isInteger(n) && n > 0 && n <= 3650 ? n : 30;
      })(),
      storage_backend: asString(firstDefined(data.storage_backend, data.storageBackend), 64),
    },
    protection: {
      enabled: protection.enabled === true,
      offsite_kind: ['none', 'smb', 's3', 'usb'].includes(offsiteKind) ? offsiteKind : 'none',
      offsite_endpoint: asString(firstDefined(protection.offsite_endpoint, protection.offsiteEndpoint), 512),
      offsite_bucket: asString(firstDefined(protection.offsite_bucket, protection.offsiteBucket), 255),
      offsite_region: asString(firstDefined(protection.offsite_region, protection.offsiteRegion), 64),
      offsite_path: asString(firstDefined(protection.offsite_path, protection.offsitePath), 512),
    },
  };
}

// Password strength is a client-side hint only. The server remains the
// authority; this never blocks a submit by itself.
export function passwordStrength(password) {
  const pw = String(password ?? '');
  const issues = [];
  if (pw.length < 12) issues.push('Use at least 12 characters');
  if (!/[a-z]/.test(pw)) issues.push('Add a lowercase letter');
  if (!/[A-Z]/.test(pw)) issues.push('Add an uppercase letter');
  if (!/[0-9]/.test(pw)) issues.push('Add a number');
  if (!/[^A-Za-z0-9]/.test(pw)) issues.push('Add a symbol');
  const score = Math.max(0, 5 - issues.length);
  const label = !pw ? 'empty' : score >= 5 ? 'strong' : score >= 4 ? 'good'
    : score >= 3 ? 'fair' : 'weak';
  return { score, label, issues };
}

/* ===== protection contract normalisation ===== */

export function normalizeRecoveryKit(value) {
  if (!value) return null;
  if (typeof value === 'string') {
    return { id: 'kit', codes: [], text: value, created: null };
  }
  if (Array.isArray(value)) {
    const codes = value.map((v) => String(v));
    return { id: 'kit', codes, text: codes.join('\n'), created: null };
  }
  if (!isObject(value)) return null;
  if (isObject(value.kit)) return normalizeRecoveryKit(value.kit);
  if (isObject(value.recovery_kit)) return normalizeRecoveryKit(value.recovery_kit);
  const codes = (Array.isArray(value.codes) ? value.codes
    : Array.isArray(value.keys) ? value.keys
      : Array.isArray(value.words) ? value.words
        : Array.isArray(value.recovery_codes) ? value.recovery_codes
          : []).map((v) => String(v));
  const text = firstDefined(value.text, value.recovery_kit, value.kit_text,
    codes.length ? codes.join('\n') : undefined) || '';
  return {
    id: value.id || value.kit_id || value.recovery_kit_id || 'kit',
    codes,
    text: String(text),
    created: value.created || value.created_at || null,
    downloadUrl: value.download_url || value.downloadUrl || null,
    sha256: value.sha256 || null,
    expires: value.expires || null,
  };
}

export function recoveryKitText(kit) {
  if (!kit) return '';
  if (kit.codes && kit.codes.length) return kit.codes.join('\n');
  return kit.text || '';
}

export function normalizeProtection(payload) {
  const body = asObject(payload);
  const nested = asObject(body.config);
  const config = Object.keys(nested).length ? nested : body;
  const target = typeof config.target === 'string'
    ? { kind: config.target }
    : asObject(firstDefined(config.target, body.target));
  const schedule = asObject(firstDefined(config.schedule, body.schedule));
  const retention = asObject(firstDefined(config.retention, body.retention));
  const rawOffsite = firstDefined(config.offsite, body.offsite);
  const offsite = typeof rawOffsite === 'boolean' ? { configured: rawOffsite } : asObject(rawOffsite);
  const status = asObject(body.status);
  const rawSnapshots = Array.isArray(body.snapshots) ? body.snapshots
    : Array.isArray(body.restore_points) ? body.restore_points
      : Array.isArray(status.snapshots) ? status.snapshots : [];
  const snapshots = rawSnapshots.map((s) => {
    const row = asObject(s);
    const summary = asObject(row.summary);
    return {
      id: row.id || row.short_id || row.snapshot || '',
      time: row.time || row.timestamp || row.created || null,
      size: firstDefined(row.size, row.bytes, summary.total_bytes_processed, null),
      hostname: row.hostname || row.host || '',
      paths: Array.isArray(row.paths) ? row.paths : [],
      tags: Array.isArray(row.tags) ? row.tags : [],
    };
  });
  const lastSuccess = firstDefined(status.last_success, status.lastSuccess,
    status.last_backup, body.last_success, body.last_backup, null);
  const lastFailure = firstDefined(status.last_failure, status.lastFailure,
    body.last_failure, null);
  const duration = firstDefined(status.duration_seconds, status.duration,
    stemNumber(status.duration_ms) ? Number(status.duration_ms) / 1000 : null);
  const offsiteConfigured = typeof rawOffsite === 'boolean' ? rawOffsite
    : offsite.configured === true || status.offsite === true;
  return {
    raw: body,
    config: { target, schedule, retention, offsite },
    target,
    schedule,
    retention,
    offsite,
    offsiteConfigured,
    status: {
      passwordSet: firstDefined(status.password_set, status.passwordSet, null),
      repoPresent: firstDefined(status.repo_present, status.repoPresent, null),
      lastSuccess,
      lastFailure,
      lastSnapshot: firstDefined(status.last_snapshot, status.lastSnapshot, null),
      size: firstDefined(status.size, status.last_size, status.bytes, body.size, null),
      durationSeconds: duration,
      offsite: offsiteConfigured,
      snapshots: firstDefined(status.snapshots, snapshots.length),
      message: status.message || '',
      recoveryKitAcknowledged: status.recovery_kit_acknowledged === true
        || status.recovery_kit_stored === true,
    },
    snapshots,
    warning: firstDefined(body.warning, status.warning, '') || '',
    recoveryKit: normalizeRecoveryKit(firstDefined(body.recovery_kit, body.recoveryKit,
      status.recovery_kit, null)),
  };
}

function stemNumber(v) {
  return v !== null && v !== undefined && v !== '' && Number.isFinite(Number(v));
}

export function jobIdFrom(payload) {
  const body = asObject(payload);
  return body.job_id || body.jobId || body.id || null;
}

export function jobTerminal(state) {
  return ['succeeded', 'success', 'complete', 'completed', 'done',
    'failed', 'error', 'canceled', 'cancelled'].includes(String(state || '').toLowerCase());
}

export function jobSucceeded(state) {
  return ['succeeded', 'success', 'complete', 'completed', 'done']
    .includes(String(state || '').toLowerCase());
}

export function protectionKind(kind) {
  const k = String(kind || 'local').toLowerCase();
  return k === 'usb' ? 'USB' : k === 'smb' ? 'SMB' : k === 's3' ? 'S3' : 'Local';
}

export function scheduleSummary(schedule) {
  const s = asObject(schedule);
  if (s.enabled === false) return 'manual';
  const mode = String(s.mode || s.frequency || s.kind || '').toLowerCase();
  if (mode === 'hourly') return `hourly${s.at ? ` at :${String(s.at).split(':')[1] || '00'}` : ''}`;
  if (mode === 'weekly') return `weekly${s.day ? ` on ${s.day}` : ''}${s.at ? ` at ${s.at}` : ''}`;
  if (mode === 'monthly') return `monthly${s.at ? ` at ${s.at}` : ''}`;
  if (s.at) return `daily at ${s.at}`;
  if (s.interval_hours) return `every ${s.interval_hours}h`;
  return 'daily';
}

export function rpoInfo(protection, now = Date.now()) {
  const p = protection && protection.status ? protection : normalizeProtection(protection);
  const schedule = asObject(p.schedule);
  const status = asObject(p.status);
  let target = firstDefined(status.rpo_seconds, schedule.rpo_seconds,
    schedule.interval_seconds, null);
  if (target === null || target === undefined) {
    target = null;
    if (stemNumber(schedule.interval_hours)) {
      target = Number(schedule.interval_hours) * 3600;
    }
  }
  if (target === null) {
    const mode = String(schedule.mode || schedule.frequency || '').toLowerCase();
    if (mode === 'hourly') target = 3600;
    else if (mode === 'weekly') target = 604800;
    else if (mode === 'monthly') target = 2592000;
    else if (schedule.at && schedule.enabled !== false) target = 86400;
  }
  if (target === null || target === undefined) {
    return { state: 'unknown', targetSeconds: null, ageSeconds: null, label: 'RPO not reported',
      detail: 'The control plane does not expose an RPO target for this schedule.' };
  }
  const last = p.status && p.status.lastSuccess;
  if (!last) {
    return { state: 'warn', targetSeconds: Number(target), ageSeconds: null,
      label: 'No successful backup', detail: `Target ${fmtDuration(target)}; no successful snapshot is recorded.` };
  }
  const t = new Date(last).getTime();
  if (Number.isNaN(t)) {
    return { state: 'unknown', targetSeconds: Number(target), ageSeconds: null,
      label: 'RPO unknown', detail: 'The last-backup timestamp could not be parsed.' };
  }
  const age = Math.max(0, Math.round((now - t) / 1000));
  const breach = age > Number(target);
  return {
    state: breach ? 'warn' : 'yes',
    targetSeconds: Number(target),
    ageSeconds: age,
    label: breach ? 'RPO at risk' : 'Within RPO',
    detail: `Target ${fmtDuration(target)}; last success ${fmtDuration(age)} ago (${fmtDate(last)}).`,
  };
}

/* ===== event presentation =====
   One summary implementation for every SIEM table. The server schema is
   nested and inconsistent by collector, so views must not each guess at
   `d.message` independently. */

const SYS_CALLS = {
  0: 'read', 1: 'write', 2: 'open', 3: 'close', 42: 'connect',
  43: 'accept', 49: 'bind', 56: 'clone', 57: 'fork', 58: 'vfork',
  59: 'execve', 62: 'kill', 82: 'rename', 87: 'unlink', 90: 'chmod',
  92: 'chown', 101: 'ptrace', 105: 'setuid', 106: 'setgid',
  257: 'openat', 258: 'mkdirat', 263: 'unlinkat', 264: 'renameat',
  268: 'fchmodat', 269: 'faccessat', 288: 'accept4', 322: 'execveat',
};

function str(value) {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value.trim();
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  return '';
}

function clip(value, max = 190) {
  const text = String(value ?? '').replace(/\s+/g, ' ').trim();
  return text.length > max ? text.slice(0, max - 1) + '…' : text;
}

function joinParts(parts, fallback = '') {
  return parts.map(str).filter(Boolean).join(' · ') || fallback;
}

function summary(value, max = 96) {
  return clip(value, max);
}

function endpoint(ip, port) {
  const host = str(ip);
  if (!host) return '';
  return port === undefined || port === null || port === '' ? host : `${host}:${port}`;
}

function netPath(d) {
  const src = endpoint(d.src_ip, d.src_port);
  const dst = endpoint(d.dest_ip, d.dest_port);
  return src && dst ? `${src} → ${dst}` : (src || dst);
}

function protoName(d) {
  return str(d.app_proto).toUpperCase() || str(d.proto).toUpperCase();
}

export function summarizeEvent(ev, opts = {}) {
  const mask = !!opts.mask && MASK_MODE !== 'off';
  const d = asObject(ev && ev.data);
  const type = String((ev && ev.event_type) || 'event');
  switch (type) {
    case 'alert':
      return summary(str(asObject(d.alert).signature) || 'Alert');
    case 'dns': {
      const dns = asObject(d.dns);
      const query = str(dns.query) || str(asObject(Array.isArray(dns.queries) ? dns.queries[0] : null).rrname);
      const result = str(dns.rcode);
      const shown = mask ? maskDomain(query) : query;
      return summary(shown ? (result ? `${shown} → ${result}` : `${shown} lookup`) : 'DNS lookup');
    }
    case 'http': {
      const h = asObject(d.http);
      const method = str(h.method || h.http_method).toUpperCase();
      const host = str(h.hostname);
      const path = str(h.url).split('?')[0];
      let target = path || host;
      if (host && path && !/^https?:\/\//i.test(path)) target = host + (path.startsWith('/') ? path : '/' + path);
      if (target.length > 68) {
        const parts = target.split('/');
        target = parts[0] + '/…/' + parts[parts.length - 1];
      }
      const status = str(h.status);
      if (mask && target) target = host || maskUrl(target);
      return summary((method ? method + ' ' : '') + (target || 'HTTP request') + (status ? ` → ${status}` : ''));
    }
    case 'tls': {
      const tls = asObject(d.tls);
      const sni = str(tls.sni);
      const version = str(tls.version);
      const shown = mask ? maskDomain(sni) : sni;
      return summary(shown ? `TLS ${shown}${version ? ' · ' + version : ''}` : 'TLS session');
    }
    case 'ssh': {
      const ssh = asObject(d.ssh);
      const client = str(asObject(ssh.client).software_version);
      const server = str(asObject(ssh.server).software_version);
      return summary(client || server ? `SSH ${client || 'client'} → ${server || 'server'}` : 'SSH session');
    }
    case 'flow': {
      const f = asObject(d.flow);
      const bytes = Number(f.bytes_toserver || 0) + Number(f.bytes_toclient || 0);
      return summary(`${protoName(d) || 'Network'} flow${bytes ? ' · ' + fmtBytes(bytes) : ''}`);
    }
    case 'syslog': {
      const message = str(d.message);
      const stripped = message.replace(/^\d{4}-\d{2}-\d{2}T\S+\s+\S+\s+/, '');
      return summary(stripped || 'Syslog message');
    }
    case 'journald': {
      const message = str(d.MESSAGE) || str(d.message);
      return summary(message || 'Journal entry');
    }
    case 'auditd': {
      const comm = str(d.comm) || str(d.program) || (str(d.exe).split('/').pop() || '');
      const call = SYS_CALLS[Number(d.syscall)] || (d.syscall ? `syscall ${d.syscall}` : '');
      return summary(joinParts([comm, call], str(d.type) || 'Audit event'));
    }
    case 'fim': {
      const change = str(d.change);
      const path = str(d.path) || str(asObject(d.file).path);
      return summary(path ? `File ${change || 'changed'}: ${path}` : 'File integrity event');
    }
    case 'sca':
      return summary(joinParts([str(d.issue), str(d.path)], 'Configuration check'));
    case 'inventory':
      return summary(joinParts([d.system, d.release], 'Host inventory'));
    case 'health': {
      const health = asObject(d.health);
      const capture = asObject(health.capture);
      const streams = Array.isArray(health.streams) ? health.streams.length : 0;
      if (capture.state) return summary(`Capture ${capture.state}${capture.interface ? ' · ' + capture.interface : ''}`);
      if (streams) return summary(`Collector ${str(d.status) === 'ok' ? 'healthy' : str(d.status)} · ${streams} streams`);
      return summary(str(d.status) === 'ok' ? 'Healthy' : 'Sensor ' + str(d.status));
    }
    case 'anomaly':
      return summary(str(asObject(d.anomaly).event) || 'Protocol anomaly');
    case 'fileinfo': {
      const f = asObject(d.fileinfo);
      const filename = str(f.filename) || str(asObject(d.file).filename);
      const size = Number(f.size || asObject(d.file).size || 0);
      return summary(joinParts([filename ? 'File ' + filename : '', size ? fmtBytes(size) : ''], 'File transfer'));
    }
    case 'ike': {
      const ike = asObject(d.ike);
      const alg = [str(ike.alg_enc), str(ike.alg_auth)].filter((x) => x && x !== 'NONE').join('/');
      return summary(alg ? `IKE ${alg}` : 'IKE negotiation');
    }
    case 'dhcp': {
      const dhcp = asObject(d.dhcp);
      return summary(joinParts([`DHCP ${str(dhcp.dhcp_type) || 'lease'}`, str(dhcp.assigned_ip)], 'DHCP lease'));
    }
    case 'smb': {
      const smb = asObject(d.smb);
      const command = str(smb.command).replace(/^SMB\d?_COMMAND_/, '').replace(/_/g, ' ').toLowerCase();
      return summary(command ? `SMB ${command}` : 'SMB session');
    }
    case 'malware':
      return summary(joinParts([str(d.path), str(d.message)], 'Malware detection'));
    default:
      return summary(joinParts([str(d.message), str(d.summary), str(d.action)], type));
  }
}

export function eventContext(ev) {
  const d = asObject(ev && ev.data);
  const type = String((ev && ev.event_type) || 'event');
  switch (type) {
    case 'alert': {
      const a = asObject(d.alert);
      return summary(joinParts([a.category, netPath(d), protoName(d)]), 120);
    }
    case 'dns': {
      const dns = asObject(d.dns);
      const rr = str(asObject(Array.isArray(dns.queries) ? dns.queries[0] : null).rrtype);
      return summary(joinParts([netPath(d), rr], 'DNS'), 120);
    }
    case 'http':
    case 'tls':
    case 'ssh':
    case 'flow':
      return summary(joinParts([netPath(d), protoName(d)]), 120);
    case 'syslog':
      return summary(str(d.program), 80);
    case 'journald':
      return summary(joinParts([str(d.program) || str(d.SYSLOG_IDENTIFIER), d.pid ? 'pid ' + str(d.pid) : ''], 80), 80);
    case 'auditd': {
      const success = str(d.success);
      return summary(joinParts([
        str(d.key),
        success ? (success === 'yes' ? 'success' : 'failure') : '',
        d.uid !== undefined && d.uid !== '' ? 'uid ' + str(d.uid) : '',
      ]), 120);
    }
    case 'health': {
      const h = asObject(d.health);
      const capture = asObject(h.capture);
      if (capture.state) {
        return summary(joinParts([
          str(capture.interface),
          capture.received_total ? fmtBytes(capture.received_total) + ' received' : '',
          capture.drops_kernel_total ? str(capture.drops_kernel_total) + ' kernel drops' : '',
        ]), 120);
      }
      if (Array.isArray(h.streams)) {
        return summary(joinParts([
          h.queue_depth ? 'queue ' + str(h.queue_depth) : 'queue empty',
          h.spool_bytes ? fmtBytes(h.spool_bytes) + ' spool' : 'spool empty',
          h.version ? 'v' + str(h.version) : '',
        ]), 110);
      }
      return '';
    }
    case 'anomaly': {
      const a = asObject(d.anomaly);
      return summary(joinParts([a.layer, a.app_proto]), 100);
    }
    case 'fileinfo': {
      const f = asObject(d.fileinfo);
      return summary(joinParts([str(asObject(d.http).hostname), str(f.state)]), 110);
    }
    case 'ike': {
      const ike = asObject(d.ike);
      const v2 = asObject(ike.ikev2);
      return summary(joinParts([Array.isArray(v2.notify) ? v2.notify.join(', ') : v2.notify, ike.role]), 110);
    }
    case 'dhcp': {
      const dhcp = asObject(d.dhcp);
      return summary(joinParts([dhcp.hostname, dhcp.client_mac]), 110);
    }
    case 'smb': {
      const smb = asObject(d.smb);
      return summary(joinParts([smb.dialect, netPath(d)]), 110);
    }
    case 'inventory':
      return summary(joinParts([d.machine, d.python ? 'python ' + str(d.python) : '']), 100);
    default:
      return '';
  }
}
const HIDDEN_FIELDS = /^(__|_BOOT_ID|_MACHINE_ID|_SOURCE_|_TRANSPORT|_RUNTIME|payload|raw|tenant$)/;

export function flattenEventData(ev, limit = 90) {
  const out = [];
  const walk = (node, prefix, depth) => {
    if (out.length >= limit || node === null || node === undefined) return;
    if (Array.isArray(node)) {
      const scalar = node.filter((v) => typeof v !== 'object').slice(0, 6);
      if (scalar.length) out.push([prefix, scalar.join(', ')]);
      else if (node.length) out.push([prefix, `${node.length} item(s)`]);
      return;
    }
    if (typeof node === 'object') {
      if (depth >= 3) {
        try { out.push([prefix, clip(JSON.stringify(node), 260)]); } catch (_) { /* ignore */ }
        return;
      }
      Object.keys(node).sort().forEach((key) => {
        if (HIDDEN_FIELDS.test(key)) return;
        if (out.length >= limit) return;
        walk(node[key], prefix ? `${prefix}.${key}` : key, depth + 1);
      });
      return;
    }
    if (node === '') return;
    out.push([prefix, clip(node, 320)]);
  };
  walk(asObject(ev && ev.data), '', 0);
  return out;
}


// ---- presentation masking -------------------------------------------------
// Raw metadata stays in storage; these helpers only reduce what list views
// and exports show. The event detail keeps the full value for authorized use.
let MASK_MODE = 'standard';

export function setMaskPolicy(policy) {
  const mode = String((policy || {}).metadata_masking || 'standard').toLowerCase();
  MASK_MODE = mode === 'off' ? 'off' : 'standard';
}

export function maskMode() { return MASK_MODE; }

const _MULTI_LABEL = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au',
  'co.jp', 'co.nz', 'co.in', 'co.za', 'com.br', 'com.cn', 'com.mx',
]);

export function maskDomain(raw) {
  if (MASK_MODE === 'off') return raw;
  const host = String(raw || '').trim().replace(/\.$/, '');
  if (!host) return host;
  const parts = host.split('.');
  if (parts.length <= 2) return host;
  const two = parts.slice(-2).join('.');
  const keep = _MULTI_LABEL.has(two) ? 3 : 2;
  return parts.slice(-keep).join('.');
}

export function maskUrl(raw) {
  if (MASK_MODE === 'off') return raw;
  const value = String(raw || '');
  try {
    return new URL(value).origin;
  } catch (_) {
    return value.split(/[?#]/)[0];
  }
}

export function maskUser(raw) {
  if (MASK_MODE === 'off') return raw;
  const value = String(raw || '');
  return value ? value.slice(0, 1) + '…' : value;
}

export function maskMac(raw) {
  if (MASK_MODE === 'off') return raw;
  const value = String(raw || '');
  const parts = value.split(':');
  if (parts.length !== 6) return value;
  return parts.slice(0, 3).join(':') + ':xx:xx:xx';
}

export function maskPath(raw) {
  if (MASK_MODE === 'off') return raw;
  const value = String(raw || '');
  const base = value.split('/').filter(Boolean).pop();
  return base ? '…/' + base : value;
}

export function maskEventData(value, depth = 0, parentKey = '') {
  if (MASK_MODE === 'off') return value;
  if (depth > 32) return value;
  if (Array.isArray(value)) return value.map((item) => maskEventData(item, depth + 1, parentKey));
  if (!value || typeof value !== 'object') return value;
  const out = {};
  for (const [key, item] of Object.entries(value)) {
    const k = key.toLowerCase();
    if (item && typeof item === 'object') {
      out[key] = maskEventData(item, depth + 1, k);
    } else if (typeof item === 'string') {
      if (k === 'url' || k === 'http_url') out[key] = maskUrl(item);
      else if (k === 'sni' || k === 'dns_query' || (k === 'query' && parentKey === 'dns')) out[key] = maskDomain(item);
      else if (k === 'user' || k === 'username') out[key] = maskUser(item);
      else if (k === 'mac' || k.endsWith('_mac') || k === 'bssid') out[key] = maskMac(item);
      else if (k === 'path' || k === 'file_path') out[key] = maskPath(item);
      else out[key] = item;
    } else {
      out[key] = item;
    }
  }
  return out;
}
