// views/reports.js — Gossamer Supply Chain: stored report library
import * as C from '../components.js';

const gateOf = (r) => ((r.critical || 0) + (r.high || 0) ? 'FAIL' : 'PASS');
const gateBadge = (r) => `<span class="badge ${gateOf(r) === 'FAIL' ? 's-CRITICAL' : 's-LOW'}">${gateOf(r)}</span>`;

export function renderReports(state) {
  const pageHead = C.pagehead(
    'Gossamer · Supply chain',
    'Reports',
    'The report library behind Findings and Dependencies. Import report JSON or an SBOM; nothing leaves this node.',
    '<button type="button" class="btn pri" data-act="load-report">Upload report</button><a class="btn" href="#/findings">Open findings</a>',
  );
  if (!Array.isArray(state.reports)) {
    return pageHead + (state.reportsError ? C.callout('bad', 'Reports could not be loaded', C.esc(state.reportsError)) : C.loading('Loading the report library…'));
  }
  const reports = state.reports || [];
  const findings = reports.reduce((a, r) => a + (r.findings || 0), 0);
  const deps = reports.reduce((a, r) => a + (r.dependencies || 0), 0);
  const crit = reports.reduce((a, r) => a + (r.critical || 0), 0);
  const high = reports.reduce((a, r) => a + (r.high || 0), 0);

  const rows = reports.map((r) => `<tr>
    <td class="ti"><span class="cell-truncate" title="${C.esc(r.name || r.repo || 'report')}">${C.esc(r.name || r.repo || 'report')}</span></td>
    <td class="dim"><span class="cell-truncate" title="${C.esc(r.repo || '')}">${C.esc(r.repo || '—')}</span></td>
    <td class="dim">${C.esc(r.created ? new Date(r.created).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—')}</td>
    <td class="num">${r.findings || 0}</td>
    <td class="num">${r.dependencies || 0}</td>
    <td>${gateBadge(r)}</td>
    <td class="row-actions"><button type="button" class="btn" data-report-load="${r.id}">Open</button><button type="button" class="btn danger" data-report-del="${r.id}" title="Delete report">Delete</button></td>
  </tr>`).join('') || '<tr><td colspan="7" class="empty">No reports stored yet. Import one above.</td></tr>';

  return `${pageHead}
    <div class="kpis">
      ${C.stat('Stored reports', reports.length, { accent: true, sub: 'on this node' })}
      ${C.stat('Findings', findings, { href: '#/findings', sub: `${crit} critical · ${high} high` })}
      ${C.stat('Dependencies', deps, { href: '#/dependencies', sub: 'packages tracked' })}
      ${C.stat('Critical / High', `${crit} / ${high}`, { cls: crit ? 'crit' : high ? 'high' : '', sub: 'across reports' })}
    </div>

    <div class="upload-card">
      <div class="upload-mark" aria-hidden="true">＋</div>
      <div class="upload-copy">
        <b>Import a report</b>
        <span>tokenwatch · pipewatch · VSAC · Molt · Gossamer audit · CycloneDX/SPDX SBOM</span>
      </div>
      <button type="button" class="btn pri" data-act="load-report">Choose JSON file</button>
    </div>

    <div class="panel" style="padding:0">
      <div class="panel-head"><h3>Report library</h3><div class="panel-action"><span class="table-hint">Newest first · reports stay on this node</span></div></div>
      <table><thead><tr><th>Report</th><th>Repository</th><th>Imported</th><th>Findings</th><th>Packages</th><th>Gate</th><th></th></tr></thead><tbody>${rows}</tbody></table>
    </div>

    <div class="grid">
      <div class="panel">
        <div class="panel-head"><h3>Report sources</h3><div class="panel-action"><span class="table-hint">Gossamer suite</span></div></div>
        <div class="suite-grid suite-grid-2">
          <div class="suite-card"><span class="suite-kicker">Secrets</span><b>tokenwatch</b><span>Committed credentials and history exposure.</span></div>
          <div class="suite-card"><span class="suite-kicker">CI/CD</span><b>pipewatch</b><span>Pipeline and workflow integrity.</span></div>
          <div class="suite-card"><span class="suite-kicker">Dependencies</span><b>VSAC</b><span>Package findings and CycloneDX/SPDX SBOM.</span></div>
          <div class="suite-card"><span class="suite-kicker">Config</span><b>Molt</b><span>Configuration drift and policy gaps.</span></div>
        </div>
      </div>
      <details class="panel settings-details command-panel">
        <summary>Generate report JSON from the suite</summary>
        <pre class="cmds">gossamer audit --json &gt; audit.json
tokenwatch scan --history --json &gt; tw.json
pipewatch audit --json &gt; pw.json
vsac scan --json &gt; vs.json
vsac sbom --format cyclonedx &gt; sbom.json

ocelli report import --file audit.json --config server.json</pre>
        <p class="mnote">Reports are stored by Ocelli and shared by both Web tabs. The Web UI never runs the scanners itself.</p>
      </details>
    </div>`;
}
