// views/alerts.js — severity triage over Suricata/Sigma alerts
import * as C from '../components.js';

const SEVS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const SEV_NUM = { CRITICAL: 1, HIGH: 2, MEDIUM: 3, LOW: 4, INFO: 5 };
const SEV_COL = { CRITICAL: 'crit', HIGH: 'high', MEDIUM: 'med', LOW: 'low', INFO: 'info' };

export function renderAlerts(state) {
  const a = state.alerts || {};
  const pageHead = () => C.pagehead(
    'Triage',
    'Alerts',
    'Detector and Sigma alerts ordered by severity. Open a row to triage it in place.',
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
  const pageSize = a.pageSize || 10;
  const page = a.page || 0;
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const start = page * pageSize + 1;
  const end = Math.min(total, (page + 1) * pageSize);

  const kpis = SEVS.map((s) => C.stat(s, sev[s] || 0, { cls: SEV_COL[s], href: `#/alerts?sev=${s}` })).join('');
  const sevBar = C.severityBar(SEVS.map((s) => ({ key: s, count: sev[s] || 0 })));
  const pills = SEVS.map((s) => `<span class="pill${a.severity === s ? ' on' : ''}" data-alert-sev="${s}">${s} ${sev[s] || 0}</span>`).join('');

  const top = (summary.signatures || []).slice(0, 12).map((s) => `<div class="bar apivot" data-alert-sig="${C.esc(s.signature)}" title="Hunt this signature">
    <span class="nm">${C.esc(s.signature)}</span><span class="tk"><span class="fl" style="width:${Math.round((s.count / Math.max(1, summary.signatures[0].count)) * 100)}%"></span></span><span class="vl">${s.count}</span></div>`).join('') || C.empty('no signatures');

  const rows = hits.map((ev, i) => {
    const d = ev.data || {};
    const al = d.alert || {};
    const s = (al.metadata && al.metadata.signature_severity && al.metadata.signature_severity[0] || '').toString().toUpperCase();
    const label = al.severity_label || (s === 'INFORMATIONAL' ? 'INFO' : s === 'MAJOR' ? 'HIGH' : s === 'MINOR' ? 'MEDIUM' : (SEVS.includes(s) ? s : (al.severity === 1 ? 'CRITICAL' : al.severity === 2 ? 'HIGH' : al.severity === 3 ? 'MEDIUM' : al.severity === 4 ? 'LOW' : 'INFO')));
    const ts = ev.timestamp ? new Date(ev.timestamp).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'medium' }) : '';
    const ack = ev.ack_status || 'open';
    const cls = (i === 0 && a.fresh && page === 0) ? ' class="alert-new"' : '';
    return `<tr${cls} data-aidx="${i}" tabindex="0" title="Open alert triage"><td class="dim">${C.esc(ts)}</td><td>${C.severityBadge(label)}</td><td class="ti">${C.esc(al.signature || 'alert')}</td><td class="dim">${C.esc(d.src_ip || '')}${d.dest_ip ? ' → ' + C.esc(d.dest_ip) : ''}</td><td class="dim">${C.esc(ev.host || '')}</td><td><span class="cst st-${C.esc(ack)}">${C.esc(ack)}</span></td></tr>`;
  }).join('') || '<tr><td colspan="6" class="empty">no alerts</td></tr>';

  return `
    ${pageHead()}
    ${a.searching ? '<div class="searching" role="status"><span class="spin"></span>Searching…</div>' : ''}
    ${a.error ? C.callout('bad', 'Search failed', C.esc(a.error)) : ''}
    <div class="kpis">${C.stat('Alerts', summary.total || 0, { accent: true, href: '#/alerts' })}${kpis}</div>
    <div class="grid">
      ${C.panel('Severity distribution', sevBar)}
      ${C.panel('Top signatures', top, '', '<a href="#/hunting?type=alert">Hunt signatures</a>')}
      ${C.panel('Filter', `<div class="pills">${pills}</div>
        <div class="activefilters"><button class="btn" type="button" data-alert-clear="1">Clear severity filter</button></div>
        <div class="mnote">Severity comes from the detector (Suricata metadata or Sigma level). A row opens triage; a signature link starts an explicit hunt. Use the search box above for free text.</div>
        ${summary.sampled && summary.sampled < summary.total ? `<div class="mnote">Severity/signature counts sample the latest <b>${summary.sampled}</b> of <b>${summary.total}</b> alerts.</div>` : ''}
        <div class="mnote">Acknowledged: <b>${(summary.ack && summary.ack.ack) || 0}</b> · Closed: <b>${(summary.ack && summary.ack.closed) || 0}</b></div>`)}
    </div>
    <div class="panel" style="padding:0">
      <div class="panel-head"><h3>Alert queue</h3><div class="panel-action"><span class="table-hint">Click a row to acknowledge, assign, or close</span></div></div>
      <table><thead><tr><th>Time</th><th>Severity</th><th>Signature</th><th>Path</th><th>Host</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table>
      <div class="count"><span class="pager"><button class="pg" data-alert-pg="-1" aria-label="Previous alerts page" ${page <= 0 ? 'disabled' : ''}>‹</button> ${total ? `${start}–${end} of ${total}` : '0'} <button class="pg" data-alert-pg="1" aria-label="Next alerts page" ${page >= pages - 1 ? 'disabled' : ''}>›</button></span></div>
    </div>`;
}

export { SEV_NUM };
