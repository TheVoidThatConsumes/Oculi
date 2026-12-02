// views/cases.js — grouped alerts as cases with a timeline (click -> flyout)
import * as C from '../components.js';

export function renderCases(state) {
  const cases = state.cases || [];
  const st = (g) => `<span class="cst st-${C.esc(g.status || 'open')}">${C.esc(g.status || 'open')}</span>`;
  const rows = cases.map((g, i) => `<tr data-cidx="${i}"><td>${C.severityBadge(g.severity)}</td><td class="ti">${C.esc(g.title)}</td><td class="dim">${C.esc(g.host)}</td><td class="dim">${g.count}</td><td>${st(g)}</td><td class="dim">${C.esc(g.assignee || '—')}</td><td class="dim">${g.last ? new Date(g.last).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'short' }) : ''}</td></tr>`).join('') || '<tr><td colspan="7" class="empty">no alerts to group</td></tr>';
  const body = `<table><thead><tr><th>Severity</th><th>Case</th><th>Host</th><th>Alerts</th><th>Status</th><th>Assignee</th><th>Last seen</th></tr></thead><tbody>${rows}</tbody></table>
    <div class="count">${cases.length} case(s) — grouped by signature + host + time window. Click a case for its timeline.</div>`;
  return `<div class="kpis">
      ${C.stat('Cases', cases.length, { accent: true })}
      ${C.stat('Critical', cases.filter((c) => c.severity === 'CRITICAL').length, { cls: 'crit' })}
      ${C.stat('High', cases.filter((c) => c.severity === 'HIGH').length, { cls: 'high' })}
      ${C.stat('Alerts grouped', cases.reduce((a, c) => a + c.count, 0))}
    </div>` + C.panel('Cases — grouped alerts', body);
}
