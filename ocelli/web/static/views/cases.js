// views/cases.js — grouped alerts as cases with a timeline (click -> flyout)
import * as C from '../components.js';

export function renderCases(state) {
  const cases = state.cases || [];
  const rows = cases.map((g, i) => `<tr data-cidx="${i}"><td>${C.severityBadge(g.severity)}</td><td class="ti">${C.esc(g.title)}</td><td class="dim">${C.esc(g.host)}</td><td class="dim">${g.count}</td><td class="dim">${g.first ? new Date(g.first).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'short' }) : ''}</td><td class="dim">${g.last ? new Date(g.last).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'short' }) : ''}</td></tr>`).join('') || '<tr><td colspan="6" class="empty">no alerts to group</td></tr>';
  const body = `<table><thead><tr><th>Severity</th><th>Case</th><th>Host</th><th>Alerts</th><th>First seen</th><th>Last seen</th></tr></thead><tbody>${rows}</tbody></table>
    <div class="count">${cases.length} case(s) — grouped by signature + host. Click a case for its timeline.</div>`;
  return `<div class="kpis">
      ${C.stat('Cases', cases.length, { accent: true })}
      ${C.stat('Critical', cases.filter((c) => c.severity === 'CRITICAL').length, { cls: 'crit' })}
      ${C.stat('High', cases.filter((c) => c.severity === 'HIGH').length, { cls: 'high' })}
      ${C.stat('Alerts grouped', cases.reduce((a, c) => a + c.count, 0))}
    </div>` + C.panel('Cases — grouped alerts', body);
}
