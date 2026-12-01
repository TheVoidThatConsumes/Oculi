// views/supply.js — Gossamer-suite findings (per-tool sections), from a loaded report
import * as C from '../components.js';

const META = {
  TW: ['tokenwatch', 'committed secrets'],
  PW: ['pipewatch', 'CI/CD integrity'],
  VS: ['vsac', 'dependency risk'],
  ML: ['molt', 'config drift'],
  OC: ['ocelli', 'network/SIEM'],
};

export function renderSupply(state) {
  const rep = state.report;
  if (!rep) {
    return `<div class="big"><h2>No report loaded</h2><p>Supply Chain renders findings from the Gossamer suite. Load a report, or a tool can call <span class="mono">GossamerWeb.load(obj)</span>.</p><pre>gossamer audit --json &gt; audit.json
tokenwatch scan --history --json &gt; tw.json
pipewatch audit --json &gt; pw.json
vsac scan --json &gt; vs.json</pre><p style="margin-top:12px">Nothing here is sent anywhere.</p></div>`;
  }
  const list = rep.findings || [];
  let crit = 0, high = 0, ns = 0;
  list.forEach((f) => { if (f.severity === 'CRITICAL') crit++; if (f.severity === 'HIGH') high++; if (f.non_scored === true) ns++; });
  const pass = crit === 0 && high === 0 && ns === 0;
  const groups = {}; list.forEach((f) => { const p = (f.id || '??').split('-')[0] || '??'; (groups[p] = groups[p] || []).push(f); });
  const tools = Object.keys(groups).sort();

  const secs = tools.map((p) => {
    const l = groups[p], m = META[p] || [p, ''];
    const sev = C.SEV.map((s) => ({ key: s, count: l.filter((f) => f.severity === s).length })).filter((x) => x.count);
    const cats = {}; l.forEach((f) => { const k = f.category || '—'; cats[k] = (cats[k] || 0) + 1; });
    const catB = Object.entries(cats).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([k, c]) => ({ key: k, count: c }));
    const rows = l.map((f) => `<tr><td>${C.severityBadge(f.severity)}</td><td class="dim">${C.esc(f.id)}</td><td class="ti">${C.esc(f.title)}</td><td class="dim">${C.esc(f.category || '')}</td><td class="loc">${C.esc(f.location || '')}</td></tr>`).join('');
    return `<section class="tool"><div class="tool-h"><span class="nm">${C.esc(m[0])}</span><span class="ds">${C.esc(m[1])}</span><span class="ct">${l.length} finding${l.length !== 1 ? 's' : ''}</span></div>
      <div class="tool-b"><div class="grid2">${C.panel('By severity', C.bars(sev, (i) => C.SEVC[i.key]))}${C.panel('By category', C.bars(catB, () => 'var(--sc-accent)'))}</div>
      <table><thead><tr><th>Severity</th><th>ID</th><th>Title</th><th>Category</th><th>Location</th></tr></thead><tbody>${rows}</tbody></table></div></section>`;
  }).join('');

  return `<div class="gate ${pass ? 'pass' : 'fail'}"><span class="st">${pass ? 'PASS' : 'FAIL'}</span><span class="why">${pass ? `no critical/high, none non-scored (${list.length})` : `${crit} critical, ${high} high${ns ? `, ${ns} non-scored` : ''} — blocking`}</span><span class="meta">${C.esc(rep.repo || '')}${rep.timestamp ? ' · ' + C.esc(new Date(rep.timestamp).toLocaleString()) : ''}</span></div>
    <div class="kpis">
      ${C.stat('Findings', list.length, { accent: true })}
      ${C.stat('Critical', crit, { cls: 'crit' })}
      ${C.stat('High', high, { cls: 'high' })}
      ${C.stat('Non-scored', ns, { sub: 'coverage gap' })}
    </div>
    ${secs || '<div class="empty">no findings</div>'}`;
}
