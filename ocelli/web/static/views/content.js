// views/content.js — read-only content pack registry.
import * as C from '../components.js';

const short = (value, n = 12) => {
  const text = String(value || '');
  return text.length > n ? text.slice(0, n) + '…' : text;
};

function stateBadge(active) {
  return active
    ? '<span class="cst st-closed">active</span>'
    : '<span class="cst st-open">inactive</span>';
}

export function renderContentRegistry(state) {
  const content = (state && state.content) || {};
  if (content.status === 'loading' || content.status === 'idle') {
    return C.panel('Content registry', C.loading('Loading content registry…'));
  }
  if (content.status === 'unavailable') {
    return C.panel('Content registry', C.callout(
      'warn', 'Content registry not available',
      'This server does not expose the content pack API.'));
  }
  if (content.status === 'error') {
    return C.panel('Content registry', C.callout(
      'bad', 'Content registry could not be loaded',
      C.esc(content.error || 'The content pack request failed.')));
  }
  const data = content.data || {};
  const active = data.active || null;
  const packs = Array.isArray(data.packs) ? data.packs : [];
  const installs = Array.isArray(data.installs) ? data.installs : [];
  const rules = Array.isArray(active && active.rules) ? active.rules : [];
  const correlations = Array.isArray(active && active.correlations)
    ? active.correlations : [];
  const packRows = packs.map((pack) => `<tr>
      <td>${C.esc(pack.name || '—')}</td>
      <td class="mono">${C.esc(pack.version || '—')}</td>
      <td>${stateBadge(pack.active)}</td>
      <td class="dim">${C.esc(pack.installed_by || '—')}</td>
      <td class="dim">${C.esc(pack.installed_at || '—')}</td>
      <td class="mono dim">${C.esc(short(pack.pack_sha256))}</td>
    </tr>`).join('') || '<tr><td colspan="6" class="empty">No pack versions installed.</td></tr>';
  const ruleRows = rules.slice(0, 20).map((rule) => `<tr>
      <td class="ti">${C.esc(rule.title || rule.name || '—')}</td>
      <td class="mono">${C.esc(rule.rule_id || '—')}</td>
      <td>${C.esc(rule.source || '—')}</td>
      <td>${C.statusPill(rule.status || 'unknown', rule.status || 'unknown')}</td>
      <td class="mono dim">${C.esc(short(rule.revision))}</td>
    </tr>`).join('') || '<tr><td colspan="5" class="empty">No rules in the active pack.</td></tr>';
  const installRows = installs.slice(0, 10).map((item) => `<tr>
      <td>${C.esc(item.action || '—')}</td>
      <td class="mono">${C.esc(item.version || '—')}</td>
      <td class="dim">${C.esc(item.installed_by || '—')}</td>
      <td class="dim">${C.esc(item.installed_at || '—')}</td>
    </tr>`).join('') || '<tr><td colspan="4" class="empty">No install history.</td></tr>';
  const summary = active
    ? `${active.name || 'unnamed'} ${active.version || ''} · ${rules.length} rules · ${correlations.length} correlations`
    : 'No active content pack';
  return C.panel('Content registry', `
    <div class="kv">
      <div><span>Active pack</span><b>${C.esc(summary)}</b></div>
      <div><span>Pack ID</span><b class="mono">${C.esc(active && active.pack_id || '—')}</b></div>
      <div><span>Pack SHA-256</span><b class="mono">${C.esc(short(active && active.pack_sha256, 24))}</b></div>
      <div><span>Installed</span><b>${C.esc(active && active.installed_at || '—')}</b></div>
    </div>
    <div class="grid">
      ${C.panel('Installed versions', `<table><thead><tr><th>Pack</th><th>Version</th><th>State</th><th>Installed by</th><th>Installed</th><th>SHA-256</th></tr></thead><tbody>${packRows}</tbody></table>`)}
      ${C.panel('Install history', `<table><thead><tr><th>Action</th><th>Version</th><th>Actor</th><th>When</th></tr></thead><tbody>${installRows}</tbody></table>`)}
    </div>
    ${C.panel('Active rules', `<table><thead><tr><th>Rule</th><th>ID</th><th>Source</th><th>Status</th><th>Revision</th></tr></thead><tbody>${ruleRows}</tbody></table><div class="mnote">Install, upgrade, and rollback remain explicit CLI actions: <span class="mono">ocelli content install</span> / <span class="mono">rollback</span>. This panel is read-only.</div>`)}`,
  '', '<span class="table-hint">read-only</span>');
}
