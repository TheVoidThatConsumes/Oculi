// views/cases.js — grouped alerts as cases with a timeline (click -> flyout)
import * as C from '../components.js';

export function renderCases(state) {
  const pageHead = () => C.pagehead(
    'Investigations',
    'Cases',
    'Grouped alerts with ownership, due dates, evidence, and a host/entity timeline. Click a case to open the investigation in place.',
    '<a class="btn" href="#/alerts">Open alert queue</a>',
  );
  if (!Array.isArray(state.cases)) {
    return pageHead() + (state.casesError ? C.callout('bad', 'Cases could not be loaded', C.esc(state.casesError)) : C.loading('Grouping alerts into cases…'));
  }
  const cases = state.cases || [];
  const pageSize = 25;
  const pages = Math.max(1, Math.ceil(cases.length / pageSize));
  const page = Math.min(Math.max(0, Number(state.casePage) || 0), pages - 1);
  const visible = cases.slice(page * pageSize, (page + 1) * pageSize);
  const windowSeconds = Number(state.caseWindow ?? 86400);
  const wopt = (v, label) => `<option value="${v}"${windowSeconds === v ? ' selected' : ''}>${label}</option>`;
  const st = (g) => `<span class="cst st-${C.esc(g.status || 'open')}">${C.esc(g.status || 'open')}</span>`;
  const rows = visible.map((g, i) => `<tr data-cidx="${page * pageSize + i}" tabindex="0" title="Open case"><td>${C.severityBadge(g.severity)}</td><td class="ti">${C.esc(g.title)}</td><td class="dim">${C.esc(g.host)}</td><td class="dim">${g.count}</td><td>${st(g)}</td><td class="dim">${C.esc(g.assignee || '—')}</td><td class="dim">${C.esc(g.due || '—')}</td><td class="dim">${g.last ? new Date(g.last).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'short' }) : ''}</td></tr>`).join('') || '<tr><td colspan="8" class="empty">no alerts to group</td></tr>';
  const sevBar = C.severityBar(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map((s) => ({
    key: s, count: cases.filter((c) => c.severity === s).length,
  })));
  const body = `<div class="count"><label for="caseWindow">Group alerts within</label> <select id="caseWindow" class="sel" title="A wider grouping can merge alerts into fewer cases; totals are not comparable across windows.">${wopt(86400, '24 hours')}${wopt(604800, '7 days')}${wopt(2592000, '30 days')}${wopt(0, 'All retained')}</select></div>
    ${sevBar}
    <table><thead><tr><th>Severity</th><th>Case</th><th>Host</th><th>Alerts</th><th>Status</th><th>Assignee</th><th>Due</th><th>Last seen</th></tr></thead><tbody>${rows}</tbody></table>
    <div class="count">${cases.length} case(s) — grouped by signature + host inside the selected window.
      <span class="pager"><button class="pg" data-case-pg="-1" aria-label="Previous cases page" ${page <= 0 ? 'disabled' : ''}>‹</button> ${cases.length ? `${page * pageSize + 1}–${Math.min(cases.length, (page + 1) * pageSize)}` : '0'} of ${cases.length} <button class="pg" data-case-pg="1" aria-label="Next cases page" ${page >= pages - 1 ? 'disabled' : ''}>›</button></span></div>`;
  return pageHead() + `<div class="kpis">
      ${C.stat('Cases', cases.length, { accent: true })}
      ${C.stat('Critical', cases.filter((c) => c.severity === 'CRITICAL').length, { cls: 'crit' })}
      ${C.stat('High', cases.filter((c) => c.severity === 'HIGH').length, { cls: 'high' })}
      ${C.stat('Alerts grouped', cases.reduce((a, c) => a + c.count, 0), { href: '#/alerts' })}
    </div>` + C.panel('Cases — grouped alerts', body, '', '<span class="table-hint">Click a row to open the investigation</span>');
}
