// views/supply.js — Gossamer Supply Chain: findings from a stored or uploaded report
import * as C from '../components.js';

const META = {
  TW: ['tokenwatch', 'committed secrets'],
  PW: ['pipewatch', 'CI/CD integrity'],
  VS: ['vsac', 'dependency risk'],
  ML: ['molt', 'config drift'],
  OC: ['oculi', 'network/SIEM'],
};

function storedList(state) {
  const reports = state.reports || [];
  if (!reports.length) return C.empty('No reports stored on this server yet.');
  const rows = reports.map((r) => `<tr>
    <td class="ti"><span class="cell-truncate" title="${C.esc(r.name || r.repo || 'report')}">${C.esc(r.name || r.repo || 'report')}</span></td>
    <td class="dim"><span class="cell-truncate" title="${C.esc(r.repo || '')}">${C.esc(r.repo || '—')}</span></td>
    <td class="num">${C.esc(Number(r.findings) || 0)}</td>
    <td class="num">${C.esc(Number(r.dependencies) || 0)}</td>
    <td>${((r.critical || 0) + (r.high || 0)) ? '<span class="badge s-CRITICAL">fail</span>' : '<span class="badge s-LOW">pass</span>'}</td>
    <td class="row-actions"><button type="button" class="btn" data-report-load="${C.esc(r.id)}">Open</button></td>
  </tr>`).join('');
  return `<div class="panel panel-flush">
    <div class="panel-head"><h3>Stored reports</h3><div class="panel-action"><a href="#/reports">Report library</a></div></div>
    <table><thead><tr><th>Report</th><th>Repository</th><th>Findings</th><th>Packages</th><th>Gate</th><th></th></tr></thead><tbody>${rows}</tbody></table>
  </div>`;
}

export function renderSupply(state) {
  const rep = state.report;
  const pageHead = C.pagehead(
    'Gossamer · Supply chain',
    'Findings',
    '',
    rep
      ? '<a class="btn" href="#/reports">Report library</a>'
      : '<a class="btn" href="#/reports">Report library</a><button type="button" class="btn pri" data-act="load-report" data-requires="save_search">Upload report</button>',
  );

  if (!rep && !Array.isArray(state.reports)) {
    return pageHead + (state.reportsError ? C.callout('bad', 'Reports could not be loaded', C.esc(state.reportsError)) : C.loading('Loading reports…'));
  }
  if (!rep) {
    return `${pageHead}
      <div class="kpis">
        ${C.stat('Loaded report', 'none', { sub: 'choose one below' })}
        ${C.stat('Stored reports', (state.reports || []).length, { accent: true, href: '#/reports' })}
      </div>
      <div class="empty-state sc-empty">
        <div class="sc-empty-art" aria-hidden="true"></div>
        <h3>No report is open</h3>
        <p>Choose a stored report or import a fresh JSON report. Findings are rendered only from real report data; an empty library never invents findings.</p>
        <div class="empty-action">
          <button type="button" class="btn pri" data-act="load-report" data-requires="save_search">Upload report</button>
          <a class="btn" href="#/reports">Open report library</a>
        </div>
      </div>
      ${storedList(state)}`;
  }

  const list = rep.findings || [];
  let crit = 0, high = 0, ns = 0;
  list.forEach((f) => {
    if (f.severity === 'CRITICAL') crit++;
    if (f.severity === 'HIGH') high++;
    if (f.non_scored === true) ns++;
  });
  const pass = crit === 0 && high === 0 && ns === 0;
  const groups = Object.create(null);
  list.forEach((f) => {
    const p = (f.id || '??').split('-')[0] || '??';
    (groups[p] = groups[p] || []).push(f);
  });
  const tools = Object.keys(groups).sort();

  const secs = tools.map((p) => {
    const l = groups[p], m = META[p] || [p, ''];
    const sev = C.SEV.map((s) => ({ key: s, count: l.filter((f) => f.severity === s).length })).filter((x) => x.count);
    const cats = Object.create(null);
    l.forEach((f) => { const k = f.category || '—'; cats[k] = (cats[k] || 0) + 1; });
    const catB = Object.entries(cats).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([k, c]) => ({ key: k, count: c }));
    const worst = C.SEV.find((s) => l.some((f) => f.severity === s)) || 'INFO';
    const rows = l.map((f) => `<tr data-finding-id="${C.esc(f.id || '')}" tabindex="0" title="Open finding detail">
      <td>${C.severityBadge(f.severity || 'INFO')}</td>
      <td class="dim">${C.esc(f.id || '—')}</td>
      <td class="ti"><span class="cell-truncate" title="${C.esc(f.title || '')}">${C.esc(f.title || '—')}</span></td>
      <td class="dim"><span class="cell-truncate" title="${C.esc(f.category || '')}">${C.esc(f.category || '—')}</span></td>
      <td class="loc"><span class="cell-truncate mono" title="${C.esc(f.location || '')}">${C.esc(f.location || '—')}</span></td>
    </tr>`).join('');
    return `<details class="tool" open>
      <summary class="tool-h">
        <span class="ch" aria-hidden="true">›</span>
        <span class="nm">${C.esc(m[0])}</span>
        <span class="ds">${C.esc(m[1])}</span>
        ${C.severityBadge(worst)}
        <span class="ct">${l.length} finding${l.length !== 1 ? 's' : ''}</span>
      </summary>
      <div class="tool-b">
        <div class="grid2">
          ${C.panel('By severity', C.bars(sev, (i) => C.SEVC[i.key]))}
          ${C.panel('By category', C.bars(catB, () => 'var(--sc-accent)'))}
        </div>
        <table><thead><tr><th>Severity</th><th>ID</th><th>Finding</th><th>Category</th><th>Location</th></tr></thead><tbody>${rows}</tbody></table>
      </div>
    </details>`;
  }).join('');

  const saved = state.reportId
    ? '<span class="cst st-closed">saved to server</span>'
    : '<button type="button" class="btn pri" data-report-save="1" data-requires="save_search">Save to server</button>';
  const bar = `<div class="reportbar">
    <div class="reportbar-copy">
      <span class="reportbar-kicker">Loaded report</span>
      <b>${C.esc(rep.repo || rep.name || 'report')}</b>
      <span>${rep.timestamp ? C.esc(new Date(rep.timestamp).toLocaleString()) : 'no report timestamp'}${rep.name ? ' · ' + C.esc(rep.name) : ''}</span>
    </div>
    <div class="reportbar-actions">${saved}<a class="btn" href="#/dependencies">Dependencies</a><button type="button" class="btn" data-report-close>Close</button></div>
  </div>`;

  return `${pageHead}
    ${bar}
    <div class="sc-gate ${pass ? 'pass' : 'fail'}">
      <div class="sc-gate-mark">${pass ? 'PASS' : 'FAIL'}</div>
      <div class="sc-gate-copy">
        <span class="sc-gate-kicker">Release gate</span>
        <b>${pass ? 'No blocking findings' : 'Blocking findings present'}</b>
        <span>${pass ? `no critical/high, none non-scored (${list.length} findings)` : `${crit} critical · ${high} high${ns ? ` · ${ns} non-scored` : ''}`}</span>
      </div>
      <div class="sc-gate-metrics">
        <span><b>${list.length}</b> findings</span>
        <span><b>${tools.length}</b> tools</span>
        <span><b>${(rep.dependencies || []).length}</b> packages</span>
      </div>
      <a class="btn" href="#/dependencies">Inspect dependencies</a>
    </div>

    <div class="kpis">
      ${C.stat('Findings', list.length, { accent: true, sub: `${tools.length} producing tools` })}
      ${C.stat('Critical', crit, { cls: 'crit', sub: 'blocking' })}
      ${C.stat('High', high, { cls: 'high', sub: 'blocking' })}
      ${C.stat('Non-scored', ns, { sub: 'coverage gaps' })}
    </div>

    ${(!list.length && (rep.dependencies || []).length) ? `<div class="panel"><div class="panel-head"><h3>SBOM imported</h3><div class="panel-action"><a href="#/dependencies">Open dependencies</a></div></div><p class="dim">This report contains ${(rep.dependencies || []).length} packages but no findings. The dependency view still shows the package inventory and comparison tools.</p></div>` : ''}
    ${secs || C.emptyState('This report has no findings', 'The report imported successfully, but it contains no finding records. Dependencies may still be present.', '<a class="btn" href="#/dependencies">Open dependencies</a>')}`;
}
