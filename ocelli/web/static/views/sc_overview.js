// views/sc_overview.js — Supply Chain: cross-report overview
import * as C from '../components.js';

export function renderScOverview(state) {
  const reports = state.reports || [];
  const findings = reports.reduce((a, r) => a + (r.findings || 0), 0);
  const deps = reports.reduce((a, r) => a + (r.dependencies || 0), 0);
  const crit = reports.reduce((a, r) => a + (r.critical || 0), 0);
  const high = reports.reduce((a, r) => a + (r.high || 0), 0);
  const medium = reports.reduce((a, r) => a + (r.medium || 0), 0);
  const latest = reports[0];
  const gate = latest ? ((latest.critical || 0) + (latest.high || 0) ? 'FAIL' : 'PASS') : '—';

  const sevBars = [
    { key: 'CRITICAL', count: crit },
    { key: 'HIGH', count: high },
    { key: 'MEDIUM', count: medium },
    { key: 'LOW', count: reports.reduce((a, r) => a + (r.low || 0), 0) },
    { key: 'INFO', count: reports.reduce((a, r) => a + (r.info || 0), 0) },
  ].filter((x) => x.count);

  const recent = reports.slice(0, 8).map((r) => `<tr>
    <td class="ti">${C.esc(r.name || r.repo || 'report')}</td>
    <td class="dim">${C.esc(r.repo || '')}</td>
    <td>${r.findings || 0}</td><td>${r.dependencies || 0}</td>
    <td class="dim"><span class="s-CRITICAL">${r.critical || 0}</span> / <span class="s-HIGH">${r.high || 0}</span></td>
    <td><button class="btn" data-report-load="${r.id}">Open</button></td>
  </tr>`).join('');

  return `
    <div class="kpis">
      ${C.stat('Reports', reports.length, { accent: true })}
      ${C.stat('Findings', findings)}
      ${C.stat('Dependencies', deps)}
      ${C.stat('Latest gate', gate, { cls: gate === 'FAIL' ? 'crit' : gate === 'PASS' ? 'ok' : '' })}
    </div>
    <div class="grid">
      ${C.panel('Across stored reports', C.bars(sevBars, (i) => C.SEVC[i.key]) || '<div class="empty">no findings</div>')}
      ${C.panel('Recent reports', recent ? `<table><thead><tr><th>Name</th><th>Repo</th><th>Findings</th><th>Deps</th><th>Crit/High</th><th></th></tr></thead><tbody>${recent}</tbody></table>` : '<div class="empty">No reports yet — open Reports to upload one.</div>')}
    </div>
    <div class="panel"><h3>Supply Chain</h3>
      <p class="dim">This tab is its own consumer, separate from the SIEM. Reports from the Gossamer suite are stored on the server; Findings shows the loaded report, Dependencies renders its SBOM/dependency graph, and Reports manages the library.</p>
      <div class="huntbar"><a class="btn pri" href="#/reports">Reports</a><a class="btn" href="#/findings">Findings</a><a class="btn" href="#/dependencies">Dependencies</a></div>
    </div>`;
}
