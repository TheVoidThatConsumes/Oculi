// views/status.js — runtime health panels, reused by Settings › System.
// This is the operational-health half of the old settings view; configuration
// now lives in views/settings.js and never points at shell commands.
import * as C from '../components.js';

const ago = (iso) => {
  if (!iso) return 'never';
  const t = new Date(iso).getTime();
  if (isNaN(t)) return iso;
  const s = Math.max(0, Math.round((Date.now() - t) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
};
const secs = (n) => {
  n = Math.max(0, n | 0);
  const d = Math.floor(n / 86400), h = Math.floor((n % 86400) / 3600), m = Math.floor((n % 3600) / 60);
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
};
const yes = (v) => v ? '<span class="okdot"></span>enabled' : '<span class="baddot"></span>off';

export function renderHealthPanels(state, opts = {}) {
  const st = state.status || {};
  const cfg = st.config || {};
  const ingest = st.ingest || {};
  const audit = state.audit || [];
  const counts = st.counts || {};
  const sources = st.sources || [];
  const hosts = new Set(sources.map((x) => x.host));
  const total = Object.values(counts).reduce((a, b) => a + b, 0);

  const srcRows = sources.map((s) => {
    const live = s.last && !s.stale;
    return `<tr><td><span class="okdot${live ? '' : ' dimdot'}"></span>${C.esc(s.source)}</td><td class="dim">${C.esc(s.host)}</td><td>${s.count}</td><td class="dim">${C.esc(ago(s.last))}${s.stale ? ' · stale' : ''}</td></tr>`;
  }).join('') || '<tr><td colspan="4" class="empty">no events yet</td></tr>';

  const typeRows = Object.entries(counts).sort((a, b) => b[1] - a[1])
    .map(([k, v]) => `<div class="bar"><span class="nm">${C.esc(k)}</span><span class="tk"><span class="fl" style="width:${Math.round((v / Math.max(1, total)) * 100)}%"></span></span><span class="vl">${v}</span></div>`).join('') || '<div class="empty">no data</div>';
  const detections = (state.detections && state.detections.detections) || [];
  const detRows = detections.slice(0, 200).map((d) => `<tr><td class="mono">${C.esc(d.id || '')}</td><td>${C.esc(d.title || '')}</td><td class="dim">${C.esc(d.type || '')}</td><td>${C.esc(d.level || '')}</td><td class="dim">${C.esc((d.tags || []).join(', '))}</td><td class="dim">${d.timeframe ? 'windowed' : 'per-event'}</td></tr>`).join('') || '<tr><td colspan="6" class="empty">no detection rules loaded</td></tr>';

  const collectors = `<div class="grid">
    ${C.panel('Collector health', `<table><thead><tr><th>Source</th><th>Host</th><th>Events</th><th>Last seen</th></tr></thead><tbody>${srcRows}</tbody></table><div class="mnote">A dot is green when the source delivered an event in the last 5 minutes.</div>`)}
    ${C.panel('Ingest health', `
      <div class="kv"><span>Accepted</span><b>${ingest.accepted || 0}</b></div>
      <div class="kv"><span>Rejected</span><b class="${ingest.rejected ? 'bad' : ''}">${ingest.rejected || 0}</b></div>
      <div class="kv"><span>Alerts generated</span><b>${ingest.alerts_generated || 0}</b></div>
      <div class="kv"><span>Last rejection</span><b class="dim">${C.esc(ingest.last_reject || 'none')}</b></div>
      <div class="kv"><span>Since</span><b class="dim">${C.esc(ago(ingest.last_reject_at) || '')}</b></div>
      <div class="mnote">Counters cover this server process; they reset on restart.</div>`)}
  </div>`;

  const runtime = `<div class="grid">
    ${C.panel('Runtime', `
      <div class="kv"><span>Version</span><b>${C.esc(st.version || '')}</b></div>
      <div class="kv"><span>Uptime</span><b>${C.esc(secs(st.uptime_seconds || 0))}</b></div>
      <div class="kv"><span>Listen</span><b class="mono">${C.esc(cfg.listen || '')}</b></div>
      <div class="kv"><span>TLS</span><b>${yes(cfg.tls)}</b></div>
      <div class="kv"><span>Auth</span><b>${yes(cfg.auth_enforced)}</b></div>
      <div class="kv"><span>GeoIP</span><b>${yes(cfg.geoip)}</b></div>
      <div class="kv"><span>Sigma rules</span><b>${cfg.sigma_rules || 0}</b></div>
      <div class="kv"><span>Correlation rules</span><b>${cfg.correlation_rules || 0}</b></div>
      <div class="kv"><span>Retention</span><b>${cfg.retention_days || 0} days</b></div>
      <div class="kv"><span>Database</span><b class="mono dim">${C.esc(cfg.database || '')}</b></div>`)}
    ${opts.eventMix === false ? '' : C.panel('Event mix', typeRows)}
  </div>`;

  const detCov = (state.detections && state.detections.coverage) || {};
  const risk = (st.risk && st.risk.entities) || [];
  const riskRows = risk.map((r) => `<tr><td><span class="mono">${C.esc(r.kind || '')}</span></td><td>${C.esc(r.entity || '')}</td><td><b>${C.esc(String(r.score ?? 0))}</b></td><td>${C.esc(String(r.alerts || 0))}</td><td class="dim">${C.esc((r.techniques || []).join(', ') || '—')}</td><td class="dim">${C.esc(ago(r.last_seen))}</td></tr>`).join('');
  const riskPanel = `<div class="panel"><h3>Entity risk · decayed over 12h</h3>
    ${risk.length ? `<table><thead><tr><th>Kind</th><th>Entity</th><th>Score</th><th>Alerts</th><th>ATT&CK</th><th>Last seen</th></tr></thead><tbody>${riskRows}</tbody></table>` : '<div class="empty">No alert entities scored since this server started.</div>'}
    <div class="mnote">Score = severity weight × rule confidence × time decay. State is process-local for v1; restarting the server resets the ranking.</div>
  </div>`;

  const detectionPanel = `<div class="panel"><h3>Detection coverage · ${C.esc(String((state.detections && state.detections.sigma) || 0))} Sigma · ${C.esc(String((state.detections && state.detections.correlation) || 0))} correlation</h3>
    ${detCov.total_rules ? `<div class="det-summary">ATT&amp;CK: <b>${C.esc(String(detCov.tagged_rules || 0))}</b> tagged / ${C.esc(String(detCov.total_rules || 0))} rules · <b>${C.esc(String((detCov.techniques || []).length))}</b> techniques across <b>${C.esc(String((detCov.tactics || []).filter((t) => t.rules > 0).length))}</b> tactics</div>` : ''}
    <table class="table-scroll"><thead><tr><th>Rule ID</th><th>Title</th><th>Type</th><th>Level</th><th>Tags</th><th>Mode</th></tr></thead><tbody>${detRows}</tbody></table>
    <div class="mnote">Loaded from the bundled pack plus configured rule directories. Windowed rules keep their state in the server process.</div>
  </div>`;

  const rejectPanel = `<div class="panel"><h3>Recent ingest rejects</h3>
    ${(ingest.recent_rejects || []).length ? `<table class="table-scroll"><thead><tr><th>Time</th><th>Type</th><th>Source</th><th>Error</th></tr></thead><tbody>${(ingest.recent_rejects || []).slice().reverse().map((r) => `<tr><td class="dim">${C.esc(ago(r.time))}</td><td>${C.esc(r.event_type || '')}</td><td class="dim">${C.esc(r.source || '')}</td><td class="dim">${C.esc(r.error || '')}</td></tr>`).join('')}</tbody></table>` : '<div class="empty">No rejected events since this server started.</div>'}
    <div class="mnote">Validation failures are persisted (last 500) and the newest 100 are shown.</div>
  </div>`;

  const auditPanel = `<div class="panel"><h3>Audit trail</h3>
    ${audit.length ? `<table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead><tbody>${audit.map((a) => `<tr><td class="dim">${C.esc(a.ts || '')}</td><td>${C.esc(a.actor || '')}</td><td>${C.esc(a.action || '')}</td><td class="dim">${C.esc(a.target || '')}</td><td class="dim mono" style="max-width:420px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${C.esc(a.detail || '')}</td></tr>`).join('')}</tbody></table>` : '<div class="empty">No audit entries visible (admin role required).</div>'}
  </div>`;

  const statusBanner = state.statusError
    ? C.callout('bad', 'Server status is unavailable',
      `${C.esc(state.statusError)} Values below may be missing or last known.`)
    : '';
  return `${statusBanner}${collectors}
    ${opts.runtime === false ? '' : runtime}
    ${opts.risk === false ? '' : riskPanel}
    ${opts.detections === false ? '' : detectionPanel}
    ${opts.rejects === false ? '' : rejectPanel}
    ${opts.audit === false ? '' : auditPanel}`;
}

export function renderStatus(state) {
  return `${C.pagehead('Operations', 'System health', 'Collector liveness, ingest quality, detection coverage, and the audited operational trail.')}
    ${renderHealthPanels(state)}`;
}
