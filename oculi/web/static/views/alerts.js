// views/alerts.js — severity triage over Suricata/Sigma alerts
import * as C from '../components.js';
import { timeAgo } from '../lib/format.js';

const SEVS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const SEV_NUM = { CRITICAL: 1, HIGH: 2, MEDIUM: 3, LOW: 4, INFO: 5 };
const SEV_COL = { CRITICAL: 'crit', HIGH: 'high', MEDIUM: 'med', LOW: 'low', INFO: 'info' };
const STATUSES = [['open', 'Open'], ['ack', 'Acknowledged'], ['closed', 'Closed']];
// Canonical close reasons: stored with the alert state, not in free text.
export const CLOSE_REASONS = [
  ['false_positive', 'False positive'], ['duplicate', 'Duplicate'],
  ['resolved', 'Resolved'], ['expected', 'Expected activity'], ['other', 'Other'],
];
export const reasonLabel = (value) =>
  (CLOSE_REASONS.find(([v]) => v === value) || [])[1] || (value ? String(value) : '');

export function renderAlerts(state) {
  const a = state.alerts || {};
  const pageHead = () => C.pagehead(
    'Triage',
    'Alerts',
    '',
    '<a class="btn" href="#/cases">Open cases</a>',
  );
  const summary = a.summary || {};
  const sev = summary.severity || {};
  const data = a.data || {};
  if (!data || !a.summary) {
    return pageHead() + (a.error ? C.callout('bad', 'Alerts could not be loaded', C.esc(a.error)) : C.loading('Loading alert queue…'));
  }
  const hits = data.hits || [];
  const total = data.total || 0;
  const pageSize = a.pageSize || 25;
  const page = a.page || 0;
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const start = page * pageSize + 1;
  const end = Math.min(total, (page + 1) * pageSize);

  const ackCounts = summary.ack || {};
  const openCount = ackCounts.open || 0;
  const statusCount = { open: openCount, ack: ackCounts.ack || 0, closed: ackCounts.closed || 0 };

  const kpis = SEVS.map((s) => C.stat(s, sev[s] || 0, { cls: SEV_COL[s], href: `#/alerts?sev=${s}` })).join('');
  const sevBar = C.severityBar(SEVS.map((s) => ({ key: s, count: sev[s] || 0 })));
  const pills = SEVS.map((s) => `<span class="pill${a.severity === s ? ' on' : ''}" role="button" tabindex="0" aria-pressed="${a.severity === s}" data-alert-sev="${s}">${s} ${sev[s] || 0}</span>`).join('');
  const sortPills = [['ts', 'Newest'], ['severity', 'Severity']]
    .map(([k, label]) => `<span class="pill${(a.sort || 'ts') === k ? ' on' : ''}" role="button" tabindex="0" aria-pressed="${(a.sort || 'ts') === k}" data-alert-sort="${k}">${label}</span>`).join('');
  const viewPills = [['mine', 'Mine'], ['unassigned', 'Unassigned'], ['', 'All']]
    .map(([k, label]) => `<span class="pill${(a.view || '') === k ? ' on' : ''}" role="button" tabindex="0" aria-pressed="${(a.view || '') === k}" data-alert-view="${k}">${label}</span>`).join('');
  const statusPills = STATUSES.map(([k, label]) => `<span class="pill${a.ackStatus === k ? ' on' : ''}" role="button" tabindex="0" aria-pressed="${a.ackStatus === k}" data-alert-status="${k}">${label} ${statusCount[k]}</span>`).join('');

  const review = (a.reviewCandidates || []).slice(0, 3);
  // Suggestions only: a repeated false positive asks for a review, it never
  // suppresses anything by itself.
  const reviewStrip = review.length ? `<div class="review-strip" role="note">
      <b>Repeated false positives</b>
      ${review.map((c) => `<span class="review-item"><span class="cell-truncate">${C.esc(c.signature)}</span> ×${C.esc(C.fmtCount(c.count))} <a href="#/hunting?hf=${encodeURIComponent(JSON.stringify([{ field: 'data.alert.signature', op: 'eq', value: c.signature }]))}">Review</a></span>`).join('')}
      <span class="table-hint">Nothing is suppressed automatically.</span>
    </div>` : '';
  const selected = new Set((a.selected || []).map(String));
  const selCount = hits.filter((ev) => ev._eid != null && selected.has(String(ev._eid))).length;
  const allSelected = hits.length > 0 && selCount === hits.length;
  const bulkbar = `<div class="bulkbar" data-bulkbar${selCount ? '' : ' hidden'}>
      <span><b data-bulk-count>${selCount}</b> selected</span>
      <label class="bulkfield">Assignee<input class="search" data-bulk-assignee placeholder="analyst"></label>
      <label class="bulkfield">Note<input class="search" data-bulk-note placeholder="triage note"></label>
      <label class="bulkfield">Close reason<select class="sel" data-bulk-reason><option value="">not set</option>${CLOSE_REASONS.map(([v, l]) => `<option value="${v}">${l}</option>`).join('')}</select></label>
      <button class="btn" type="button" data-alert-bulk="ack" data-requires="alert_ack">Acknowledge</button>
      <button class="btn" type="button" data-alert-bulk="closed" data-requires="alert_ack">Close</button>
      <button class="btn" type="button" data-alert-bulk-clear="1">Clear selection</button>
    </div>`;

  const top = (summary.signatures || []).slice(0, 12).map((s) => `<div class="bar apivot" role="button" tabindex="0" data-alert-sig="${C.esc(s.signature)}" title="Hunt this signature">
    <span class="nm">${C.esc(s.signature)}</span><span class="tk"><span class="fl" style="width:${Math.round((s.count / Math.max(1, summary.signatures[0].count)) * 100)}%"></span></span><span class="vl">${s.count}</span></div>`).join('') || C.empty('no signatures');

  const rows = hits.map((ev, i) => {
    const d = ev.data || {};
    const al = d.alert || {};
    const s = (al.metadata && al.metadata.signature_severity && al.metadata.signature_severity[0] || '').toString().toUpperCase();
    const label = al.severity_label || (s === 'INFORMATIONAL' ? 'INFO' : s === 'MAJOR' ? 'HIGH' : s === 'MINOR' ? 'MEDIUM' : (SEVS.includes(s) ? s : (al.severity === 1 ? 'CRITICAL' : al.severity === 2 ? 'HIGH' : al.severity === 3 ? 'MEDIUM' : al.severity === 4 ? 'LOW' : 'INFO')));
    const ts = ev.timestamp ? new Date(ev.timestamp).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'medium' }) : '';
    const ago = ev.timestamp ? timeAgo(ev.timestamp) : '';
    const path = [d.src_ip, d.dest_ip].filter(Boolean).join(' → ');
    const status = ev.ack_status || 'open';
    const cls = [(i === 0 && a.fresh && page === 0) ? 'alert-new' : '', selected.has(String(ev._eid)) ? 'sel' : ''].filter(Boolean).join(' ');
    const checked = ev._eid != null && selected.has(String(ev._eid));
    return `<tr${cls ? ` class="${cls}"` : ''} data-aidx="${i}" tabindex="0" title="Open alert triage"><td class="pick"><input type="checkbox" data-alert-select="${C.esc(String(ev._eid))}" aria-label="Select ${C.esc(al.signature || 'alert')} at ${C.esc(ts)}"${checked ? ' checked' : ''}></td><td data-label="Severity">${C.severityBadge(label)}${ev.entity_risk ? `<span class="risk-chip" title="Entity risk ${C.esc(String(ev.entity_risk.score))} for ${C.esc(ev.entity_risk.entity)}">risk ${C.esc(String(ev.entity_risk.score))}</span>` : ''}</td><td class="ti alert-cell" data-label="Alert"><div class="alert-sig" title="${C.esc(al.signature || 'alert')}">${C.esc(al.signature || 'alert')}</div><div class="alert-sub dim">${[path, ev.host].filter(Boolean).map(C.esc).join(' · ') || 'no host or path'}</div></td><td class="dim alert-when" data-label="When" title="${C.esc(ts)}">${C.esc(ago || ts)}</td><td data-label="Status"><span class="cst st-${C.esc(status)}">${C.esc(status)}</span>${ev.ack_reason ? `<div class="row-sub">${C.esc(reasonLabel(ev.ack_reason))}</div>` : ''}</td></tr>`;
  }).join('') || '<tr><td colspan="5" class="empty">no alerts</td></tr>';

  return `
    ${pageHead()}
    ${reviewStrip}
    ${a.searching ? '<div class="searching" role="status"><span class="spin"></span>Searching…</div>' : ''}
    ${a.error ? C.callout('bad', 'Search failed', C.esc(a.error)) : ''}
    <div class="panel panel-flush">
      <div class="panel-head"><h2>Alert queue</h2><div class="panel-action"><span class="table-hint" aria-hidden="true">j / k · Enter · Esc</span></div></div>
      <div class="pills queuefilters">${viewPills}<span class="pill-sep" aria-hidden="true"></span>${statusPills}<span class="pill-sep" aria-hidden="true"></span>${sortPills}${a.undo ? `<button class="btn" type="button" data-alert-undo="1">Undo last ${a.undo.count} change${a.undo.count === 1 ? '' : 's'}</button>` : ''}</div>
      ${bulkbar}
      <table><thead><tr><th class="pick"><input type="checkbox" data-alert-selectall="1" aria-label="Select all alerts on this page"${allSelected ? ' checked' : ''}></th><th>Severity</th><th>Alert</th><th>When</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table>
      <div class="count"><span class="pager"><button class="pg" data-alert-pg="-1" aria-label="Previous alerts page" ${page <= 0 ? 'disabled' : ''}>${C.icon('chevron-left')}</button> ${total ? `${start}–${end} of ${total}` : '0'} <button class="pg" data-alert-pg="1" aria-label="Next alerts page" ${page >= pages - 1 ? 'disabled' : ''}>${C.icon('chevron-right')}</button></span></div>
    </div>
    <div class="kpis">${C.stat('Alerts', summary.total || 0, { accent: true, href: '#/alerts' })}${kpis}</div>
    <div class="grid">
      ${C.panel('Severity distribution', sevBar)}
      ${C.panel('Top signatures', top, '', '<a href="#/hunting?type=alert">Hunt signatures</a>')}
      ${C.panel('Filter', `<div class="pills">${pills}</div>
        <div class="activefilters"><button class="btn" type="button" data-alert-clear="1">Clear filters</button></div>
        ${summary.sampled && summary.sampled < summary.total ? `<div class="mnote">Severity/signature counts sample the latest <b>${summary.sampled}</b> of <b>${summary.total}</b> alerts.</div>` : ''}
        <div class="mnote">Open: <b>${openCount}</b> · Acknowledged: <b>${ackCounts.ack || 0}</b> · Closed: <b>${ackCounts.closed || 0}</b></div>`)}
    </div>`;
}

export { SEV_NUM };
