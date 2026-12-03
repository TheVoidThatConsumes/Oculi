// views/status.js — runtime settings, collector health, ingest health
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

export function renderStatus(state) {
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

  return `
    ${C.pagehead('Operations', 'System health', 'Collector liveness, ingest quality, detection coverage, and the audited operational trail.')}
    <div class="kpis">
      ${C.stat('Events', total, { accent: true })}
      ${C.stat('Alerts', counts.alert || 0, { cls: 'crit' })}
      ${C.stat('Sources', sources.length, { sub: 'collector streams' })}
      ${C.stat('Hosts', hosts.size, { sub: 'reporting' })}
      ${C.stat('Rejected', ingest.rejected || 0, { cls: ingest.rejected ? 'crit' : '' })}
    </div>
    <div class="grid">
      ${C.panel('Collector health', `<table><thead><tr><th>Source</th><th>Host</th><th>Events</th><th>Last seen</th></tr></thead><tbody>${srcRows}</tbody></table><div class="mnote">A dot is green when the source delivered an event in the last 5 minutes.</div>`)}
      ${C.panel('Ingest health', `
        <div class="kv"><span>Accepted</span><b>${ingest.accepted || 0}</b></div>
        <div class="kv"><span>Rejected</span><b class="${ingest.rejected ? 'bad' : ''}">${ingest.rejected || 0}</b></div>
        <div class="kv"><span>Alerts generated</span><b>${ingest.alerts_generated || 0}</b></div>
        <div class="kv"><span>Last rejection</span><b class="dim">${C.esc(ingest.last_reject || 'none')}</b></div>
        <div class="kv"><span>Since</span><b class="dim">${C.esc(ago(ingest.last_reject_at) || '')}</b></div>
        <div class="mnote">Counters cover this server process; they reset on restart.</div>`)}
    </div>
    <div class="grid">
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
      ${C.panel('Event mix', typeRows)}
    </div>
    <div class="panel"><h3>Detection coverage · ${C.esc(String((state.detections && state.detections.sigma) || 0))} Sigma · ${C.esc(String((state.detections && state.detections.correlation) || 0))} correlation</h3>
      <table><thead><tr><th>Rule ID</th><th>Title</th><th>Type</th><th>Level</th><th>Tags</th><th>Mode</th></tr></thead><tbody>${detRows}</tbody></table>
      <div class="mnote">Loaded from the bundled pack plus configured rule directories. Windowed rules keep their state in the server process.</div>
    </div>
    <div class="panel"><h3>Recent ingest rejects</h3>
      ${(ingest.recent_rejects || []).length ? `<table><thead><tr><th>Time</th><th>Type</th><th>Source</th><th>Error</th></tr></thead><tbody>${(ingest.recent_rejects || []).slice().reverse().map((r) => `<tr><td class="dim">${C.esc(ago(r.time))}</td><td>${C.esc(r.event_type || '')}</td><td class="dim">${C.esc(r.source || '')}</td><td class="dim">${C.esc(r.error || '')}</td></tr>`).join('')}</tbody></table>` : '<div class="empty">No rejected events since this server started.</div>'}
      <div class="mnote">Validation failures are persisted (last 500) and the newest 100 are shown.</div>
    </div>
    <div class="panel"><h3>Audit trail</h3>
      ${audit.length ? `<table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead><tbody>${audit.map((a) => `<tr><td class="dim">${C.esc(a.ts || '')}</td><td>${C.esc(a.actor || '')}</td><td>${C.esc(a.action || '')}</td><td class="dim">${C.esc(a.target || '')}</td><td class="dim mono" style="max-width:420px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${C.esc(a.detail || '')}</td></tr>`).join('')}</tbody></table>` : '<div class="empty">No audit entries visible (admin role required).</div>'}
    </div>
    <div class="panel">
      <div class="huntbar"><span class="dim">Settings are file-managed (users, TLS, retention, GeoIP).</span><span class="spacer"></span><button class="btn" data-act="status-refresh">Refresh</button></div>
      <pre class="cmds">ocelli user add|passwd|token|list
ocelli geoip fetch
systemctl --user restart ocelli-server ocelli-agent</pre>
    </div>`;
}
