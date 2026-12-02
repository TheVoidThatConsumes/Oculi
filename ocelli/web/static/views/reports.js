// views/reports.js — Supply Chain: stored reports + upload
import * as C from '../components.js';

export function renderReports(state) {
  const reports = state.reports || [];
  const findings = reports.reduce((a, r) => a + (r.findings || 0), 0);
  const deps = reports.reduce((a, r) => a + (r.dependencies || 0), 0);
  const crit = reports.reduce((a, r) => a + (r.critical || 0), 0);
  const high = reports.reduce((a, r) => a + (r.high || 0), 0);

  const rows = reports.map((r) => `<tr>
    <td class="ti">${C.esc(r.name || r.repo || 'report')}</td>
    <td class="dim">${C.esc(r.repo || '')}</td>
    <td class="dim">${C.esc(r.created || '')}</td>
    <td>${r.findings || 0}</td>
    <td>${r.dependencies || 0}</td>
    <td class="dim"><span class="s-CRITICAL">${r.critical || 0}</span> / <span class="s-HIGH">${r.high || 0}</span></td>
    <td><button class="btn" data-report-load="${r.id}">Open</button> <button class="btn" data-report-del="${r.id}" title="Delete">✕</button></td>
  </tr>`).join('');

  return `
    <div class="kpis">
      ${C.stat('Stored reports', reports.length, { accent: true })}
      ${C.stat('Findings', findings)}
      ${C.stat('Dependencies', deps)}
      ${C.stat('Critical / High', `${crit} / ${high}`, { cls: crit ? 'crit' : high ? 'high' : '' })}
    </div>
    <div class="panel"><h3>Reports</h3>
      ${reports.length ? `<table><thead><tr><th>Name</th><th>Repo</th><th>Saved</th><th>Findings</th><th>Deps</th><th>Crit / High</th><th></th></tr></thead><tbody>${rows}</tbody></table>` : '<div class="empty">No reports stored on this server yet.</div>'}
      <div class="huntbar" style="margin-top:10px"><button class="btn pri" data-act="load-report">Upload report…</button><span class="dim">JSON from tokenwatch, pipewatch, VSAC, gossamer audit, or a CycloneDX/SPDX SBOM.</span></div>
    </div>
    <div class="panel"><h3>Generate reports</h3>
      <pre class="cmds">gossamer audit --json &gt; audit.json
tokenwatch scan --history --json &gt; tw.json
pipewatch audit --json &gt; pw.json
vsac scan --json &gt; vs.json
vsac sbom --format cyclonedx &gt; sbom.json

ocelli report import --file audit.json --config server.json</pre>
      <p class="dim" style="margin-top:8px">Reports live in Ocelli's SQLite store and are shared by both Web tabs.</p>
    </div>`;
}
