// views/supply.js — Gossamer-suite findings (per-tool sections) from a stored or uploaded report
import * as C from '../components.js';

const META = {
  TW: ['tokenwatch', 'committed secrets'],
  PW: ['pipewatch', 'CI/CD integrity'],
  VS: ['vsac', 'dependency risk'],
  ML: ['molt', 'config drift'],
  OC: ['ocelli', 'network/SIEM'],
};

function storedList(state) {
  const reports = state.reports || [];
  const rows = reports.map((r) => `<tr>
    <td class="ti">${C.esc(r.name || r.repo || 'report')}</td>
    <td class="dim">${C.esc(r.repo || '')}</td>
    <td class="dim">${C.esc(r.created || '')}</td>
    <td>${r.findings || 0}</td>
    <td>${r.dependencies || 0}</td>
    <td class="dim"><span class="s-CRITICAL">${r.critical || 0}</span> / <span class="s-HIGH">${r.high || 0}</span></td>
    <td><button class="btn" data-report-load="${r.id}">Open</button> <button class="btn" data-report-del="${r.id}" title="Delete">✕</button></td>
  </tr>`).join('');
  return `<div class="panel"><h3>Stored reports</h3>
    ${reports.length ? `<table><thead><tr><th>Name</th><th>Repo</th><th>Saved</th><th>Findings</th><th>Deps</th><th>Crit / High</th><th></th></tr></thead><tbody>${rows}</tbody></table>` : '<div class="empty">No reports stored on this server yet.</div>'}
    <div class="huntbar" style="margin-top:10px"><button class="btn pri" data-act="load-report">Upload report…</button><span class="dim">Reports are stored in the Ocelli SQLite database and survive restarts.</span></div>
  </div>`;
}

export function renderSupply(state) {
  const rep = state.report;
  if (!rep) {
    return `<div class="kpis">
        ${C.stat('Loaded report', 'none')}
        ${C.stat('Stored reports', (state.reports || []).length, { accent: true })}
      </div>
      <div class="panel"><h3>No report loaded</h3>
        <p class="dim">Findings are rendered from a stored Gossamer report. Open Reports to choose one, or upload a new report/SBOM.</p>
        <p><a class="btn pri" href="#/reports">Open Reports</a></p>
      </div>`;
  }

  const list = rep.findings || [];
  let crit = 0, high = 0, ns = 0;
  list.forEach((f) => { if (f.severity === 'CRITICAL') crit++; if (f.severity === 'HIGH') high++; if (f.non_scored === true) ns++; });
  const pass = crit === 0 && high === 0 && ns === 0;
  const groups = Object.create(null); list.forEach((f) => { const p = (f.id || '??').split('-')[0] || '??'; (groups[p] = groups[p] || []).push(f); });
  const tools = Object.keys(groups).sort();

  const secs = tools.map((p) => {
    const l = groups[p], m = META[p] || [p, ''];
    const sev = C.SEV.map((s) => ({ key: s, count: l.filter((f) => f.severity === s).length })).filter((x) => x.count);
    const cats = Object.create(null); l.forEach((f) => { const k = f.category || '—'; cats[k] = (cats[k] || 0) + 1; });
    const catB = Object.entries(cats).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([k, c]) => ({ key: k, count: c }));
    const rows = l.map((f) => `<tr><td>${C.severityBadge(f.severity)}</td><td class="dim">${C.esc(f.id)}</td><td class="ti">${C.esc(f.title)}</td><td class="dim">${C.esc(f.category || '')}</td><td class="loc">${C.esc(f.location || '')}</td></tr>`).join('');
    return `<section class="tool"><div class="tool-h"><span class="nm">${C.esc(m[0])}</span><span class="ds">${C.esc(m[1])}</span><span class="ct">${l.length} finding${l.length !== 1 ? 's' : ''}</span></div>
      <div class="tool-b"><div class="grid2">${C.panel('By severity', C.bars(sev, (i) => C.SEVC[i.key]))}${C.panel('By category', C.bars(catB, () => 'var(--sc-accent)'))}</div>
      <table><thead><tr><th>Severity</th><th>ID</th><th>Title</th><th>Category</th><th>Location</th></tr></thead><tbody>${rows}</tbody></table></div></section>`;
  }).join('');

  const saved = state.reportId
    ? '<span class="cst st-closed">saved</span>'
    : '<button class="btn pri" data-report-save="1">Save to server</button>';
  const bar = `<div class="huntbar"><span class="dim">${C.esc(rep.repo || '')}${rep.timestamp ? ' · ' + C.esc(new Date(rep.timestamp).toLocaleString()) : ''}</span><span class="spacer"></span>${saved}<button class="btn" data-report-close="1">Close</button></div>`;

  return bar + `<div class="gate ${pass ? 'pass' : 'fail'}"><span class="st">${pass ? 'PASS' : 'FAIL'}</span><span class="why">${pass ? `no critical/high, none non-scored (${list.length})` : `${crit} critical, ${high} high${ns ? `, ${ns} non-scored` : ''} — blocking`}</span><span class="meta">${C.esc(rep.repo || '')}${rep.timestamp ? ' · ' + C.esc(new Date(rep.timestamp).toLocaleString()) : ''}</span></div>
    <div class="kpis">
      ${C.stat('Findings', list.length, { accent: true })}
      ${C.stat('Critical', crit, { cls: 'crit' })}
      ${C.stat('High', high, { cls: 'high' })}
      ${C.stat('Non-scored', ns, { sub: 'coverage gap' })}
    </div>
    ${(!list.length && (rep.dependencies || []).length) ? `<div class="panel"><h3>SBOM imported</h3><p class="dim">This report contains ${rep.dependencies.length} packages but no findings. Open <a href="#/dependencies">Dependencies</a> to inspect them.</p></div>` : ''}
    ${secs || '<div class="empty">no findings</div>'}`;
}
