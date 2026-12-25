// views/dependencies.js — dependency risk from the loaded supply-chain report
import * as C from '../components.js';

const RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
const worst = (list) => list.map((f) => f.severity).sort((a, b) => (RANK[a] ?? 9) - (RANK[b] ?? 9))[0] || 'INFO';
const isDep = (f) => /depend|package|supply|vulnerab|sbom/i.test(`${f.category || ''} ${f.title || ''} ${f.id || ''} ${f.location || ''}`) || f.package;
const keyOf = (f) => f.package || f.dependency || f.location || f.title || 'unknown';

export function renderDependencies(state) {
  const rep = state.report;
  const pageHead = C.pagehead(
    'Gossamer · Supply chain',
    'Dependencies',
    '',
    rep
      ? '<a class="btn" href="#/reports">Report library</a>'
      : '<a class="btn" href="#/reports">Report library</a><button type="button" class="btn pri" data-act="load-report">Upload report</button>',
  );
  if (!rep) {
    return `${pageHead}
      <div class="empty-state sc-empty">
        <div class="empty-mark" aria-hidden="true"></div>
        <h3>No report is open</h3>
        <p>Dependencies are built from a supply-chain report (VSAC findings or an imported CycloneDX/SPDX SBOM). Open a stored report or import one first.</p>
        <div class="empty-action">
          <a class="btn pri" href="#/reports">Open report library</a>
          <button type="button" class="btn" data-act="load-report">Upload report</button>
        </div>
      </div>`;
  }

  const all = rep.findings || [];
  const deps = all.filter(isDep);
  const pkgsMap = Object.create(null);

  // SBOM packages (CycloneDX/SPDX normalized by the server).
  (rep.dependencies || []).forEach((d) => {
    const name = d.name || d.package;
    if (!name) return;
    const sev = d.severity ? String(d.severity).toUpperCase() : null;
    pkgsMap[name] = {
      name, version: d.version, purl: d.purl, license: d.license,
      declared: sev, list: [],
    };
  });

  // Findings (VSAC scan or any tool) grouped by package.
  deps.forEach((f) => {
    const k = keyOf(f);
    const p = pkgsMap[k] || (pkgsMap[k] = { name: k, version: f.version, purl: f.purl, license: null, declared: null, list: [] });
    p.list.push(f);
  });

  const pkgs = Object.values(pkgsMap).map((p) => {
    const sevs = p.list.map((f) => f.severity);
    if (p.declared) sevs.push(p.declared);
    return {
      ...p, count: p.list.length,
      worst: sevs.length ? sevs.sort((a, b) => (RANK[a] ?? 9) - (RANK[b] ?? 9))[0] : null,
      critical: p.list.filter((f) => f.severity === 'CRITICAL').length,
      high: p.list.filter((f) => f.severity === 'HIGH').length,
    };
  }).sort((a, b) => ((RANK[a.worst] ?? 9) - (RANK[b.worst] ?? 9)) || (b.count - a.count) || a.name.localeCompare(b.name));

  const crit = pkgs.filter((p) => p.worst === 'CRITICAL').length;
  const high = pkgs.filter((p) => p.worst === 'HIGH').length;
  const max = Math.max(1, ...pkgs.map((p) => p.count));
  const graphPkgs = pkgs.slice(0, 18);

  const W = 760, H = 340, cx = W / 2, cy = H / 2, R = 125;
  const nodes = graphPkgs.map((p, i) => {
    const a = (i / Math.max(1, graphPkgs.length)) * Math.PI * 2 - Math.PI / 2;
    return { ...p, x: cx + Math.cos(a) * R, y: cy + Math.sin(a) * R, r: 7 + (p.count / max) * 11 };
  });
  const edges = nodes.map((n) => `<line x1="${cx}" y1="${cy}" x2="${n.x.toFixed(1)}" y2="${n.y.toFixed(1)}" stroke="var(--border)" stroke-width="1"/>`).join('');
  const balls = nodes.map((n) => {
    const col = n.worst ? (C.SEVC[n.worst] || 'var(--info)') : 'var(--faint)';
    return `<g><circle cx="${n.x.toFixed(1)}" cy="${n.y.toFixed(1)}" r="${n.r.toFixed(1)}" fill="${col}" fill-opacity=".85" stroke="${col}"><title>${C.esc(n.name)} — ${n.count} finding(s), ${C.esc(n.worst || "no finding")}</title></circle><text x="${n.x.toFixed(1)}" y="${(n.y + n.r + 10).toFixed(1)}" text-anchor="middle" fill="var(--muted)" font-size="9">${C.esc(n.name.length > 22 ? n.name.slice(0, 21) + '…' : n.name)}</text></g>`;
  }).join('');
  const graph = pkgs.length
    ? `<svg viewBox="0 0 ${W} ${H}" style="width:100%;height:auto"><circle cx="${cx}" cy="${cy}" r="34" fill="var(--panel-2)" stroke="var(--sc-accent)"/><text x="${cx}" y="${cy + 4}" text-anchor="middle" fill="var(--text)" font-size="10" font-weight="700">${C.esc((rep.repo || 'repo').slice(0, 12))}</text>${edges}${balls}</svg>`
    : '<div class="empty">No dependency findings in this report.</div>';

  const rows = pkgs.map((p) => `<tr>
    <td class="ti"><span class="cell-truncate mono" title="${C.esc(p.purl || p.name)}">${C.esc(p.name)}</span></td>
    <td class="dim">${C.esc(p.version || '—')}</td>
    <td class="dim">${C.esc(p.license || '—')}</td>
    <td>${p.worst ? C.severityBadge(p.worst) : '<span class="dim">—</span>'}</td>
    <td class="num">${p.count}</td><td class="num">${p.critical}</td><td class="num">${p.high}</td>
    <td class="dim"><span class="cell-truncate" title="${C.esc(p.list.slice(0, 3).map((f) => f.title).join(' · '))}">${C.esc(p.list.slice(0, 3).map((f) => f.title).join(' · ')) || '—'}</span></td>
  </tr>`).join('') || '<tr><td colspan="8" class="empty">no dependencies or dependency findings</td></tr>';

  const others = (state.reports || []).filter((r) => r.id !== state.reportId);
  const compare = state.reportId && others.length
    ? `<select id="diffTarget" class="sel" aria-label="Report to compare">${others.map((r) => `<option value="${C.esc(r.id)}">${C.esc(r.name || r.repo || ('#' + r.id))}</option>`).join('')}</select><button class="btn" data-diff-run="1">Compare</button>`
    : `<span class="dim">${state.reportId ? 'No other stored reports to compare.' : 'Save this report to compare.'}</span>`;

  const diffHtml = state.diff ? (() => {
    const d = state.diff;
    const addRows = (d.added || []).map((x) => `<tr><td class="ti">${C.esc(x.name)}</td><td class="dim">${C.esc(x.version || '—')}</td><td>${x.severity ? C.severityBadge(x.severity) : '—'}</td></tr>`).join('');
    const remRows = (d.removed || []).map((x) => `<tr><td class="ti">${C.esc(x.name)}</td><td class="dim">${C.esc(x.version || '—')}</td><td>${x.severity ? C.severityBadge(x.severity) : '—'}</td></tr>`).join('');
    const chgRows = (d.changed || []).map((x) => `<tr><td class="ti">${C.esc(x.name)}</td><td class="dim">${C.esc(x.from_version || '—')} → ${C.esc(x.to_version || '—')}</td><td>${C.esc(x.direction)}</td><td>${x.from_severity ? C.severityBadge(x.from_severity) : '—'} → ${x.to_severity ? C.severityBadge(x.to_severity) : '—'}</td></tr>`).join('');
    return `<div class="panel"><h3>SBOM diff · ${C.esc(d.base.name || '')} → ${C.esc(d.target.name || '')}</h3>
      <div class="huntbar"><span class="cst st-ack">+${C.esc(Number(d.counts.added) || 0)} added</span><span class="cst st-open">−${C.esc(Number(d.counts.removed) || 0)} removed</span><span class="cst st-closed">${C.esc(Number(d.counts.changed) || 0)} changed</span></div>
      <div class="grid2">
        ${C.panel('Added', `<table><thead><tr><th>Package</th><th>Version</th><th>Severity</th></tr></thead><tbody>${addRows || '<tr><td colspan="3" class="empty">none</td></tr>'}</tbody></table>`)}
        ${C.panel('Removed', `<table><thead><tr><th>Package</th><th>Version</th><th>Severity</th></tr></thead><tbody>${remRows || '<tr><td colspan="3" class="empty">none</td></tr>'}</tbody></table>`)}
      </div>
      ${C.panel('Changed', `<table><thead><tr><th>Package</th><th>Version</th><th>Direction</th><th>Severity</th></tr></thead><tbody>${chgRows || '<tr><td colspan="4" class="empty">none</td></tr>'}</tbody></table>`)}
    </div>`;
  })() : '';

  return `${pageHead}
    <div class="reportbar">
      <div class="reportbar-copy">
        <span class="reportbar-kicker">Loaded report</span>
        <b>${C.esc(rep.repo || rep.name || 'report')}</b>
        <span>${rep.timestamp ? C.esc(new Date(rep.timestamp).toLocaleString()) : 'no report timestamp'}${rep.name ? ' · ' + C.esc(rep.name) : ''}</span>
      </div>
      <div class="reportbar-actions"><a class="btn" href="#/findings">All findings</a><button type="button" class="btn" data-report-close>Close</button></div>
    </div>
    <div class="kpis">
      ${C.stat('Packages', pkgs.length, { accent: true, sub: 'in this report' })}
      ${C.stat('Critical', crit, { cls: 'crit', sub: 'packages at worst' })}
      ${C.stat('High', high, { cls: 'high', sub: 'packages at worst' })}
      ${C.stat(rep.dependencies && rep.dependencies.length ? 'SBOM packages' : 'Dependency findings', rep.dependencies && rep.dependencies.length ? rep.dependencies.length : deps.length, { sub: `of ${all.length} findings` })}
    </div>
    ${diffHtml}
    <div class="grid">
      ${C.panel('Dependency graph', `${graph}${pkgs.length > graphPkgs.length ? `<div class="mnote">Showing the top ${graphPkgs.length} of ${pkgs.length} packages by risk. The table below is complete.</div>` : ''}`, '', '<span class="table-hint">Node size = findings</span>')}
      ${C.panel('Risk mix', C.bars(C.SEV.map((s) => ({ key: s, count: deps.filter((f) => f.severity === s).length })).filter((x) => x.count), (i) => C.SEVC[i.key]), '', '<a href="#/findings">Open findings</a>')}
    </div>
    <div class="panel panel-flush">
      <div class="panel-head"><h3>Packages and dependencies</h3><div class="panel-action comparebar">${compare}</div></div>
      <table><thead><tr><th>Package</th><th>Version</th><th>License</th><th>Worst</th><th>Findings</th><th>Critical</th><th>High</th><th>Top findings</th></tr></thead><tbody>${rows}</tbody></table>
    </div>`;
}
