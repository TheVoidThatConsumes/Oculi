// views/sc_overview.js — Gossamer Supply Chain: cross-report overview
import * as C from '../components.js';

const gateOf = (r) => ((r.critical || 0) + (r.high || 0) ? 'FAIL' : 'PASS');
const gateBadge = (r) => `<span class="badge ${gateOf(r) === 'FAIL' ? 's-CRITICAL' : 's-LOW'}">${gateOf(r)}</span>`;

export function renderScOverview(state) {
  const pageHead = C.pagehead(
    'Gossamer · Supply chain',
    'Supply chain overview',
    'Stored reports, findings, dependency risk, and release gates across the suite.',
    '<a class="btn" href="#/reports">Report library</a><button type="button" class="btn pri" data-act="load-report">Upload report</button>',
  );
  if (!Array.isArray(state.reports)) {
    return pageHead + (state.reportsError ? C.callout('bad', 'Reports could not be loaded', C.esc(state.reportsError)) : C.loading('Loading stored reports…'));
  }
  const reports = state.reports || [];
  const findings = reports.reduce((a, r) => a + (r.findings || 0), 0);
  const deps = reports.reduce((a, r) => a + (r.dependencies || 0), 0);
  const crit = reports.reduce((a, r) => a + (r.critical || 0), 0);
  const high = reports.reduce((a, r) => a + (r.high || 0), 0);
  const medium = reports.reduce((a, r) => a + (r.medium || 0), 0);
  const latest = reports[0];
  const latestGate = latest ? gateOf(latest) : '—';

  if (!reports.length) {
    return `${pageHead}
      <div class="empty-state sc-empty">
        <div class="sc-empty-art" aria-hidden="true"></div>
        <h3>No supply-chain reports yet</h3>
        <p>Import JSON from tokenwatch, pipewatch, VSAC, a Gossamer audit, or a CycloneDX/SPDX SBOM. Reports stay on this Ocelli node.</p>
        <div class="empty-action">
          <button type="button" class="btn pri" data-act="load-report">Upload report</button>
          <a class="btn" href="#/reports">See supported formats</a>
        </div>
      </div>
      <div class="suite-grid">
        <div class="suite-card"><span class="suite-kicker">Secrets</span><b>tokenwatch</b><span>Historical and working-tree credential findings.</span></div>
        <div class="suite-card"><span class="suite-kicker">CI/CD</span><b>pipewatch</b><span>Pipeline and workflow integrity findings.</span></div>
        <div class="suite-card"><span class="suite-kicker">Dependencies</span><b>VSAC</b><span>Package risk and CycloneDX/SPDX SBOM export.</span></div>
        <div class="suite-card"><span class="suite-kicker">Config</span><b>Molt</b><span>Configuration drift and policy findings.</span></div>
      </div>`;
  }

  const sevBars = [
    { key: 'CRITICAL', count: crit },
    { key: 'HIGH', count: high },
    { key: 'MEDIUM', count: medium },
    { key: 'LOW', count: reports.reduce((a, r) => a + (r.low || 0), 0) },
    { key: 'INFO', count: reports.reduce((a, r) => a + (r.info || 0), 0) },
  ].filter((x) => x.count);

  const recent = reports.slice(0, 8).map((r) => `<tr>
    <td class="ti"><span class="cell-truncate" title="${C.esc(r.name || r.repo || 'report')}">${C.esc(r.name || r.repo || 'report')}</span></td>
    <td class="dim"><span class="cell-truncate" title="${C.esc(r.repo || '')}">${C.esc(r.repo || '—')}</span></td>
    <td class="num">${r.findings || 0}</td>
    <td class="num">${r.dependencies || 0}</td>
    <td>${gateBadge(r)}</td>
    <td class="dim">${C.esc(r.created ? new Date(r.created).toLocaleDateString() : '—')}</td>
    <td class="row-actions"><button type="button" class="btn" data-report-load="${r.id}">Open</button></td>
  </tr>`).join('');

  return `${pageHead}
    <div class="kpis">
      ${C.stat('Stored reports', reports.length, { href: '#/reports', sub: 'on this node' })}
      ${C.stat('Findings', findings, { href: '#/findings', accent: true, sub: `${crit} critical · ${high} high` })}
      ${C.stat('Dependencies', deps, { href: '#/dependencies', sub: 'packages tracked' })}
      ${C.stat('Latest gate', latestGate, { cls: latestGate === 'FAIL' ? 'crit' : latestGate === 'PASS' ? 'low' : '', sub: latest ? (latest.name || latest.repo) : 'no report' })}
    </div>

    <div class="sc-gate ${latestGate === 'FAIL' ? 'fail' : 'pass'}">
      <div class="sc-gate-mark">${latestGate}</div>
      <div class="sc-gate-copy">
        <span class="sc-gate-kicker">Latest report</span>
        <b>${C.esc(latest.name || latest.repo || 'report')}</b>
        <span>${C.esc(latest.repo || '')}${latest.created ? ' · ' + C.esc(new Date(latest.created).toLocaleString()) : ''}</span>
      </div>
      <div class="sc-gate-metrics">
        <span><b>${latest.critical || 0}</b> critical</span>
        <span><b>${latest.high || 0}</b> high</span>
        <span><b>${latest.findings || 0}</b> findings</span>
      </div>
      <button type="button" class="btn" data-report-load="${latest.id}">Open report</button>
    </div>

    <div class="grid">
      ${C.panel('Risk across stored reports', sevBars.length ? C.bars(sevBars, (i) => C.SEVC[i.key]) : C.empty('No findings in stored reports'), '', '<a href="#/findings">Open findings</a>')}
      ${C.panel('Recent reports', recent ? `<table><thead><tr><th>Report</th><th>Repository</th><th>Findings</th><th>Packages</th><th>Gate</th><th>Imported</th><th></th></tr></thead><tbody>${recent}</tbody></table>` : C.empty('No reports yet'), '', '<a href="#/reports">All reports</a>')}
    </div>

    <div class="panel">
      <div class="panel-head"><h3>What belongs here</h3><div class="panel-action"><a href="#/reports">Report library</a></div></div>
      <div class="suite-grid">
        <div class="suite-card"><span class="suite-kicker">Secrets</span><b>tokenwatch</b><span>Committed credentials and history exposure.</span></div>
        <div class="suite-card"><span class="suite-kicker">CI/CD</span><b>pipewatch</b><span>Pipeline integrity and workflow risk.</span></div>
        <div class="suite-card"><span class="suite-kicker">Dependencies</span><b>VSAC</b><span>Package findings and SBOM comparison.</span></div>
        <div class="suite-card"><span class="suite-kicker">Config</span><b>Molt</b><span>Configuration drift and policy gaps.</span></div>
      </div>
      <p class="mnote">Supply Chain reads reports only. Ocelli remains the SIEM and never fabricates findings when a report is absent.</p>
    </div>`;
}
