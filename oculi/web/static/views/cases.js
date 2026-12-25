// views/cases.js — first-class cases plus the grouped-alert triage queue.
import * as C from '../components.js';

const OPEN_STATUSES = new Set(['open', 'acknowledged', 'investigating']);
const STATUSES = ['open', 'acknowledged', 'investigating', 'resolved', 'closed'];
const SEVS = ['', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const PAGE_SIZE = 25;

function statusLabel(status) {
  return String(status || 'open').replace(/_/g, ' ');
}

function statusClass(status) {
  if (status === 'resolved' || status === 'closed') return 'closed';
  if (status === 'acknowledged' || status === 'investigating') return 'ack';
  return 'open';
}

function parseTs(value) {
  const raw = String(value || '');
  // SQLite row defaults are UTC without a timezone marker. Treat them as UTC
  // instead of silently shifting them by the browser's local offset.
  const normalized = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(raw)
    ? raw.replace(' ', 'T') + 'Z' : raw;
  return new Date(normalized);
}

function fmtTs(value, opts) {
  if (!value) return '—';
  const date = parseTs(value);
  if (!Number.isFinite(date.getTime())) return String(value);
  return date.toLocaleString(undefined, opts || { dateStyle: 'short', timeStyle: 'short' });
}

function isOverdue(c) {
  if (!OPEN_STATUSES.has(c.status || 'open') || !c.sla_due_at) return false;
  const due = parseTs(c.sla_due_at).getTime();
  return Number.isFinite(due) && due < Date.now();
}

function dueCell(c) {
  if (!c.sla_due_at) return '<span class="dim">—</span>';
  const overdue = isOverdue(c);
  return `<span class="${overdue ? 'loginerr' : 'dim'}">${C.esc(fmtTs(c.sla_due_at, { dateStyle: 'short', timeStyle: 'short' }))}${overdue ? ' · overdue' : ''}</span>`;
}

function firstClassRows(items) {
  return items.map((c) => {
    const status = c.status || 'open';
    return `<tr data-v1cid="${C.esc(c.id)}" tabindex="0" title="Open case">
      <td data-label="Severity">${c.severity ? C.severityBadge(c.severity) : ''}</td>
      <td class="ti" data-label="Case"><b>${C.esc(c.title || 'Untitled case')}</b>${c.summary ? `<div class="row-sub">${C.esc(String(c.summary).slice(0, 140))}</div>` : ''}</td>
      <td data-label="Status"><span class="cst st-${statusClass(status)}">${C.esc(statusLabel(status))}</span></td>
      <td class="dim" data-label="Assignee">${C.esc(c.assignee || '')}</td>
      <td class="num" data-label="Alerts">${C.esc(String(c.alert_count ?? 0))}</td>
      <td class="num" data-label="Observables">${C.esc(String(c.observable_count ?? 0))}</td>
      <td data-label="Due">${dueCell(c)}</td>
      <td class="dim" data-label="Updated">${C.esc(fmtTs(c.updated_at || c.created_at, { dateStyle: 'short', timeStyle: 'short' }))}</td>
    </tr>`;
  }).join('') || '<tr><td colspan="8" class="empty">No first-class cases yet. Create one from an alert group or with New case.</td></tr>';
}

function firstClassBody(state) {
  if (!Array.isArray(state.caseObjects)) {
    return state.caseObjectsError
      ? C.callout('bad', 'Cases could not be loaded', C.esc(state.caseObjectsError))
      : C.loading('Loading cases…');
  }
  const all = state.caseObjects;
  const q = String(state.caseObjectQ || '').trim().toLowerCase();
  const status = String(state.caseObjectStatus || '');
  const filtered = all.filter((c) => {
    if (status && (c.status || 'open') !== status) return false;
    if (!q) return true;
    return [c.title, c.summary, c.assignee, c.category, c.severity]
      .some((value) => String(value || '').toLowerCase().includes(q));
  });
  const pages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const page = Math.min(Math.max(0, Number(state.caseObjectPage) || 0), pages - 1);
  const visible = filtered.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);
  return `<div class="count count-wrap">
      <label for="caseObjectSearch">Search cases</label>
      <input id="caseObjectSearch" class="search" value="${C.esc(state.caseObjectQ || '')}" placeholder="title, assignee, category… (press Enter)">
      <label for="caseObjectStatus">Status</label>
      <select id="caseObjectStatus" class="sel">${['', ...STATUSES].map((v) => `<option value="${v}"${status === v ? ' selected' : ''}>${v || 'All statuses'}</option>`).join('')}</select>
    </div>
    <table><thead><tr><th>Severity</th><th>Case</th><th>Status</th><th>Assignee</th><th>Alerts</th><th>Observables</th><th>SLA due</th><th>Updated</th></tr></thead><tbody>${firstClassRows(visible)}</tbody></table>
    <div class="count">${filtered.length} case(s)
      <span class="pager"><button class="pg" data-case-object-pg="-1" aria-label="Previous cases page" ${page <= 0 ? 'disabled' : ''}>${C.icon('chevron-left')}</button> ${filtered.length ? `${page * PAGE_SIZE + 1}–${Math.min(filtered.length, (page + 1) * PAGE_SIZE)}` : '0'} of ${filtered.length} <button class="pg" data-case-object-pg="1" aria-label="Next cases page" ${page >= pages - 1 ? 'disabled' : ''}>${C.icon('chevron-right')}</button></span></div>`;
}

function groupedBody(state) {
  if (!Array.isArray(state.cases)) {
    return state.casesError
      ? C.callout('bad', 'Triage queue could not be loaded', C.esc(state.casesError))
      : C.loading('Grouping alerts into cases…');
  }
  const cases = state.cases;
  const q = String(state.caseQ || '').trim().toLowerCase();
  const status = String(state.caseStatus || '');
  const filtered = cases.filter((c) => {
    if (status && (c.status || 'open') !== status) return false;
    if (!q) return true;
    return [c.title, c.host, c.assignee, c.status]
      .some((value) => String(value || '').toLowerCase().includes(q));
  });
  const pages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const page = Math.min(Math.max(0, Number(state.casePage) || 0), pages - 1);
  const visible = filtered.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);
  const rows = visible.map((g) => `<tr data-cidx="${(state.cases || []).indexOf(g)}" tabindex="0" title="Open grouped alert case">
      <td data-label="Severity">${C.severityBadge(g.severity || 'INFO')}</td>
      <td class="ti" data-label="Group">${C.esc(g.title)}</td>
      <td class="dim" data-label="Host">${C.esc(g.host || '')}</td>
      <td class="num" data-label="Events">${C.esc(String(g.count ?? 0))}</td>
      <td data-label="Status"><span class="cst st-${statusClass(g.status || 'open')}">${C.esc(g.status || 'open')}</span></td>
      <td class="dim" data-label="Assignee">${C.esc(g.assignee || '')}</td>
      <td class="dim" data-label="Due">${C.esc(g.due || '')}</td>
      <td class="dim" data-label="Last seen">${g.last ? C.esc(fmtTs(g.last)) : ''}</td>
    </tr>`).join('') || '<tr><td colspan="8" class="empty">No grouped alerts in this window.</td></tr>';
  return `<div class="count count-wrap">
      <label for="caseSearch">Search queue</label>
      <input id="caseSearch" class="search" value="${C.esc(state.caseQ || '')}" placeholder="signature, host, assignee… (press Enter)">
      <label for="caseStatus">Status</label>
      <select id="caseStatus" class="sel">${['', 'open', 'ack', 'closed'].map((v) => `<option value="${v}"${status === v ? ' selected' : ''}>${v || 'All statuses'}</option>`).join('')}</select>
      <label for="caseWindow">Group alerts within</label>
      <select id="caseWindow" class="sel" title="A wider grouping can merge alerts into fewer groups; totals are not comparable across windows.">${[[86400, '24 hours'], [604800, '7 days'], [2592000, '30 days'], [0, 'All retained']].map(([v, label]) => `<option value="${v}"${Number(state.caseWindow ?? 86400) === v ? ' selected' : ''}>${label}</option>`).join('')}</select>
    </div>
    <table><thead><tr><th>Severity</th><th>Group</th><th>Host</th><th>Alerts</th><th>Status</th><th>Assignee</th><th>Due</th><th>Last seen</th></tr></thead><tbody>${rows}</tbody></table>
    <div class="count">${filtered.length} grouped case(s) — grouped by signature + host. These remain the alert triage queue; first-class cases above carry the investigation identity.
      <span class="pager"><button class="pg" data-case-pg="-1" aria-label="Previous grouped cases page" ${page <= 0 ? 'disabled' : ''}>${C.icon('chevron-left')}</button> ${filtered.length ? `${page * PAGE_SIZE + 1}–${Math.min(filtered.length, (page + 1) * PAGE_SIZE)}` : '0'} of ${filtered.length} <button class="pg" data-case-pg="1" aria-label="Next grouped cases page" ${page >= pages - 1 ? 'disabled' : ''}>${C.icon('chevron-right')}</button></span></div>`;
}

function newCaseDialog() {
  return C.dialog({
    id: 'caseNewDialog',
    wide: true,
    eyebrow: 'Investigations',
    title: 'Create case',
    body: `<form id="caseNewForm" class="caseform">
      <label>Title<input id="caseNewTitle" class="search" data-autofocus placeholder="Credential theft"></label>
      <div class="cfrow">
        <label>Severity<select id="caseNewSeverity" class="sel">${SEVS.map((v) => `<option value="${v}">${v || 'Unset'}</option>`).join('')}</select></label>
        <label>Assignee<input id="caseNewAssignee" class="search" placeholder="analyst"></label>
      </div>
      <div class="cfrow">
        <label>Category<input id="caseNewCategory" class="search" placeholder="credential-access"></label>
        <label>SLA due<input id="caseNewSla" class="search" type="datetime-local"></label>
      </div>
      <label class="cfnote">Summary<textarea id="caseNewSummary" class="search" rows="3" placeholder="What happened and what is at risk?"></textarea></label>
      <label class="cfnote">Alert IDs<textarea id="caseNewAlerts" class="search" rows="2" placeholder="One alert event id per line, or comma separated"></textarea></label>
      <label class="cfnote">Observables<textarea id="caseNewObservables" class="search" rows="2" placeholder="type:value per line, e.g. ip:192.0.2.10"></textarea></label>
    </form>`,
    actions: '<button type="button" class="btn" data-dialog-close>Cancel</button><button type="submit" form="caseNewForm" class="btn pri" id="caseNewSubmit">Create case</button>',
  });
}

export function renderCases(state) {
  const objects = Array.isArray(state.caseObjects) ? state.caseObjects : [];
  const open = objects.filter((c) => (c.status || 'open') === 'open').length;
  const ack = objects.filter((c) => c.status === 'acknowledged').length;
  const investigating = objects.filter((c) => c.status === 'investigating').length;
  const overdue = objects.filter(isOverdue).length;
  return C.pagehead(
    'Investigations',
    'Cases',
    'First-class investigations with linked alerts, observables, and SLA tracking.',
    '<button class="btn pri" type="button" data-case-new data-requires="case_edit">New case</button><a class="btn" href="#/alerts">Open alert queue</a>',
  ) + `<div class="kpis">
      ${C.stat('Open', open, { accent: true })}
      ${C.stat('Acknowledged', ack, { cls: 'high' })}
      ${C.stat('Investigating', investigating, { cls: 'med' })}
      ${C.stat('Overdue SLA', overdue, { cls: 'crit' })}
    </div>`
    + C.panel('Cases', firstClassBody(state), '', '<span class="table-hint">Click a row to investigate</span>')
    + C.panel('Grouped alert triage queue', groupedBody(state), '', '<span class="table-hint">Click a row for the legacy grouped editor</span>')
    + newCaseDialog();
}
