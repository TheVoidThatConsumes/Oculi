// main.js — app bootstrap: router + store + api(aggregations) + views
import * as api from './api.js';
import * as store from './store.js';
import * as router from './router.js';
import { renderSiem, renderWyrmwood, wyrmGroupAlerts } from './views/siem.js';
import { renderSupply } from './views/supply.js';
import { renderCases } from './views/cases.js';
import { renderHunting } from './views/hunting.js';
import { renderMitre } from './views/mitre.js';
import { renderSettings, loadSettings, wireSettings, loadVpnProfiles, wireVpn } from './views/settings.js';
import { renderProtection, loadProtection, wireProtection, stopProtectionPolling } from './views/protection.js';
import { renderSetup, loadSetup, wireSetup } from './views/setup.js';
import { renderHeadless, loadHeadless, wireHeadless } from './views/headless.js';
import { renderAlerts, CLOSE_REASONS } from './views/alerts.js';
import { renderEvents } from './views/events.js';
import { renderReports } from './views/reports.js';
import { renderScOverview } from './views/sc_overview.js';
import { renderNetwork } from './views/network.js';
import { renderDependencies } from './views/dependencies.js';
import * as C from './components.js';
import { summarizeEvent, flattenEventData, maskEventData, setMaskPolicy, fmtEndpoint } from './lib/format.js';
import { chooseKpiColumns } from './lib/grid.js';

const $ = (s) => document.querySelector(s);
const esc = (x) => String(x ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
let mapView = { s: 1, cx: 380, cy: 180 }, reloadTimer = null, alertTimer = null, currentUser = null;
// Mirrors auth.ROLE_ACTIONS on the server: the console never offers what the
// API will refuse.
const ROLE_ACTIONS = {
  admin: ['*'],
  analyst: ['read', 'alert_ack', 'case_edit', 'save_search'],
  viewer: ['read'],
  agent: ['ingest'],
};
function can(action) {
  if (!currentUser || !currentUser.enforced) return true;
  const actions = ROLE_ACTIONS[String(currentUser.role || 'viewer')] || [];
  return actions.includes('*') || actions.includes(action);
}
function applyRoleGates(root = document) {
  root.querySelectorAll('[data-requires]').forEach((el) => {
    const allowed = can(el.dataset.requires);
    // Navigation stays discoverable and marked; controls stay disabled.
    if (el.classList.contains('nav')) {
      el.classList.toggle('locked', !allowed);
      el.setAttribute('aria-disabled', allowed ? 'false' : 'true');
    }
    if (allowed) return;
    if ('disabled' in el) el.disabled = true;
    el.setAttribute('aria-disabled', 'true');
    if (!el.dataset.gateTitle) el.dataset.gateTitle = el.title || '';
    el.title = `Requires ${el.dataset.requires} permission; your role is ${currentUser ? currentUser.role : 'unknown'}`;
  });
  // A whole form that mutates: disable its fields, not just its submit.
  root.querySelectorAll('[data-requires-scope]').forEach((scope) => {
    const allowed = can(scope.dataset.requiresScope);
    scope.classList.toggle('role-locked', !allowed);
    if (allowed) return;
    scope.querySelectorAll('input, select, textarea, button:not([data-allow-any-role])')
      .forEach((el) => {
        el.disabled = true;
        el.setAttribute('aria-disabled', 'true');
        if (!el.title) el.title = `Requires ${scope.dataset.requiresScope} permission`;
      });
  });
}
let wyrmPromise = null, wyrmCache = null, wyrmAt = 0;
let flowObserver = null;
const collapsedPanels = new Set();
const expandedPanels = new Set();
const detailState = new Map();

const s = () => store.state;

function applyMode(mode) {
  const next = mode === 'dark' ? 'dark' : 'light';
  document.documentElement.dataset.mode = next;
  try { localStorage.setItem('oculi-mode', next); } catch (_) { /* private mode */ }
  const themeColor = document.querySelector('meta[name="theme-color"]');
  if (themeColor) {
    themeColor.content = next === 'dark' ? '#0a0f16' : '#f5f7fa';
  }
  const btn = document.getElementById('themeToggle');
  if (btn) {
    btn.setAttribute('aria-label', next === 'dark' ? 'Switch to light mode' : 'Switch to dark mode');
    btn.setAttribute('title', next === 'dark' ? 'Switch to light mode' : 'Switch to dark mode');
    btn.dataset.mode = next;
  }
}
// Light is the default; only an explicit choice changes it.
let storedMode = null;
try { storedMode = localStorage.getItem('oculi-mode'); } catch (_) { /* private mode */ }
applyMode(storedMode || document.documentElement.dataset.mode || 'light');
function wireChartTips() {
  const tip = document.createElement('div');
  tip.className = 'chart-tip';
  document.body.appendChild(tip);
  const place = (e) => {
    const pad = 12, w = tip.offsetWidth, h = tip.offsetHeight;
    const cx = e.clientX || 0, cy = e.clientY || 0;
    let x = cx + pad, y = cy + pad;
    if (x + w > innerWidth - 8) x = Math.max(8, cx - w - pad);
    if (y + h > innerHeight - 8) y = Math.max(8, cy - h - pad);
    tip.style.left = `${x}px`;
    tip.style.top = `${y}px`;
  };
  document.addEventListener('pointerover', (e) => {
    const el = e.target.closest && e.target.closest('[data-tip]');
    if (!el) return;
    tip.textContent = el.dataset.tip;
    tip.classList.add('on');
    place(e);
  });
  document.addEventListener('pointermove', (e) => {
    if (tip.classList.contains('on') && e.target.closest && e.target.closest('[data-tip]')) place(e);
  });
  document.addEventListener('pointerout', (e) => {
    if (e.target.closest && e.target.closest('[data-tip]')) tip.classList.remove('on');
  });
}
wireChartTips();

function wireKpiGrids(root) {
  root.querySelectorAll('.kpis').forEach((grid) => {
    const width = grid.clientWidth || (grid.parentElement || {}).clientWidth || 0;
    const columns = chooseKpiColumns(grid.children.length, width);
    grid.style.gridTemplateColumns = `repeat(${columns}, minmax(0, 1fr))`;
  });
}

let kpiRaf = 0;
window.addEventListener('resize', () => {
  if (kpiRaf) return;
  kpiRaf = requestAnimationFrame(() => {
    kpiRaf = 0;
    const app = document.getElementById('app');
    if (app) wireKpiGrids(app);
  });
});


function currentSearch() {
  const st = s();
  if (st.view === 'events') return (st.events && st.events.q) || '';
  if (st.view === 'alerts') return (st.alerts && st.alerts.q) || '';
  if (st.view === 'hunting') return (st.hunt && st.hunt.q) || '';
  return st.q || '';
}

function currentType() {
  const st = s();
  if (st.view === 'events') return (st.events && st.events.eventType) || '';
  if (st.view === 'alerts') return 'alert';
  if (st.view === 'hunting') return (st.hunt && st.hunt.eventType) || '';
  return st.eventType || '';
}

const secFilter = (sec) => sec === 'alerts' ? ['alert'] : (sec === 'network' ? ['flow', 'dns', 'http', 'tls', 'ssh'] : null);
const sinceISO = (range) => {
  if (range === 'today') {
    const d = new Date();
    d.setHours(0, 0, 0, 0);
    return d.toISOString();
  }
  const m = { '1h': 3600, '24h': 86400, '7d': 604800, '30d': 2592000 }[range];
  return m ? new Date(Date.now() - m * 1000).toISOString() : null;
};
const intervalFor = (range) => ({ '1h': 60, today: 3600, '24h': 900, '7d': 10800, '30d': 43200 }[range] || 3600);
const mapSort = (k) => ({ timestamp: 'ts', ts: 'ts', event_type: 'event_type', source: 'source', host: 'host' }[k] || 'ts');

// Forward page navigation uses the keyset cursor returned by the previous
// page (a cheap range scan) instead of a deep OFFSET. Page 0, backward
// navigation and non-ts sorts fall back to offset.
function pageParams(view, pageSize, sort = 'ts') {
  const page = view.page || 0;
  if (page > 0 && view.next_cursor && sort === 'ts') {
    return { search_after: view.next_cursor, count: false };
  }
  return { offset: page * pageSize };
}

// count:false omits the total; carry it from the page-0 load so the pager
// still shows "X–Y of Z", and remember the cursor for the next page.
function mergePage(view, data) {
  if (data.total != null) view.total = data.total;
  else if (view.total != null) data.total = view.total;
  view.next_cursor = data.next_cursor || null;
  return data;
}

// Any filter/query change starts over: a stale keyset cursor from a previous
// page must not be reused against the new result set.
function resetPage(view) {
  view.page = 0;
  view.next_cursor = null;
  view.total = null;
  return view;
}

function query() {
  const q = {
    size: s().pageSize, offset: s().page * s().pageSize,
    sort: mapSort(s().sort.key), order: s().sort.dir < 0 ? 'desc' : 'asc',
    interval: intervalFor(s().range),
  };
  if (s().q) q.q = s().q;
  if (s().eventType) q.event_type = s().eventType;
  const t = secFilter(s().sec); if (t) q.event_types = t;
  const since = sinceISO(s().range); if (since) q.since = since;
  const filtered = !!(s().eventType || s().q);
  q.aggs = [
    { name: 'over_time', type: 'date_histogram', interval: q.interval, split: 'event_type' },
    { name: 'collectors', type: 'sample_terms', field: 'source', size: 12, sample: 10000 },
    { name: 'collectors_card', type: 'sample_cardinality', field: 'source', sample: 10000 },
    { name: 'hosts_card', type: 'sample_cardinality', field: 'host', sample: 10000 },
  ];
  // Event-type totals come from the histogram buckets, so the dashboard does
  // not scan the same window twice. Source IPs use a bounded recent sample:
  // exact grouping over millions of rows is what made the 24h view stall.
  if (!filtered) {
    q.aggs.push(
      { name: 'sources', type: 'sample_terms', field: (s().groupField || 'data.src_ip'), size: 12, sample: 10000 },
      { name: 'src_card', type: 'sample_cardinality', field: 'data.src_ip', sample: 10000 },
      { name: 'countries', type: 'sample_terms', field: (s().geoField || 'data.geoip.src_ip.iso'), size: 60, sample: 10000 },
      { name: 'countries_dst', type: 'sample_terms', field: 'data.geoip.dest_ip.iso', size: 60, sample: 10000 },
    );
  }
  return q;
}

async function load(background = false) {
  if (!background) document.body.dataset.busy = 'true';
  try { await loadRoute(background); }
  finally { if (!background) document.body.dataset.busy = 'false'; }
}

async function loadRoute(background = false) {
  if (!s().status) {
    // The shell footer needs the status on every route, not just Overview.
    api.apiFetch('/api/status').then((res) => {
      if (res && res.ok && res.data) store.set({ status: res.data, statusError: null });
      else store.set({ statusError: res && res.status === 401 ? 'auth' : 'down' });
    }).catch(() => store.set({ statusError: 'down' }));
  }
  if (s().view === 'wyrmwood') {
    store.set({ wyrm: s().wyrm && !s().wyrm.error ? s().wyrm : undefined });
    loadVpnProfiles().catch(() => {});
    api.deviceLabels().then((res) => {
      if (res.ok && res.data) store.set({ deviceLabels: res.data.labels || {} });
    }).catch(() => {});
    const wyrm = await loadWyrmwood(true);
    store.set({ wyrm: wyrm || { error: 'Wyrmwood is not connected' } });
    return;
  }
  if (s().view === 'cases') {
    store.set({
      cases: undefined, casesError: null, casePage: 0,
      caseObjects: undefined, caseObjectsError: null,
    });
    const [queue, objects] = await Promise.allSettled([
      api.cases(s().caseWindow),
      api.v1CaseList(),
    ]);
    if (queue.status === 'fulfilled') store.set({ cases: queue.value });
    else store.set({ cases: undefined, casesError: api.errorText(queue.reason, 'Cases could not be loaded.') });
    if (objects.status === 'fulfilled') {
      const res = objects.value;
      if (res.ok) store.set({ caseObjects: (res.data || {}).cases || [] });
      else store.set({ caseObjects: undefined, caseObjectsError: res.error });
    } else {
      store.set({ caseObjects: undefined, caseObjectsError: api.errorText(objects.reason, 'Cases could not be loaded.') });
    }
    return;
  }
  if (s().view === 'hunting') { await loadHunting(); return; }
  if (s().view === 'mitre') {
    store.set({ mitre: undefined, mitreError: null });
    try { store.set({ mitre: await api.mitre(), error: null }); }
    catch (e) { store.set({ mitre: undefined, mitreError: api.errorText(e, 'ATT&CK view could not be loaded.') }); }
    return;
  }
  if (s().view === 'status') {
    // Legacy section name: settings owns runtime health now.
    store.set({ view: 'settings', sec: 'settings' });
    await loadSettings();
    return;
  }
  if (s().view === 'settings') {
    // Nothing to fetch (and nothing to fail) for a role without admin.
    if (!can('admin')) return;
    await loadSettings();
    if (s().settingsSub === 'protection') await loadProtection();
    return;
  }
  if (s().view === 'setup') { if (can('admin')) await loadSetup(); return; }
  if (s().view === 'headless') { await loadHeadless(); return; }
  if (s().view === 'events') { await loadEvents(); return; }
  if (s().view === 'alerts') { await loadAlerts(); return; }
  if (s().view === 'network') { await loadNetwork(); return; }
  if (s().view === 'sc' || s().view === 'dependencies' || s().view === 'reports' || s().view === 'sc-overview') { await loadReports(); return; }
  if (s().view !== 'siem') { store.set({}); return; }
  if (!background) store.set({ searching: true, error: null });
  // Wyrmwood is independent and can be slower than the event query. Load it
  // without making the SIEM overview wait, and keep its tab availability
  // current even when the main query fails.
  if (!wyrmCache || Date.now() - wyrmAt > 60000) {
    loadWyrmwood().then((wyrm) => {
      if (wyrm) store.set({ wyrm });
    }).catch(() => {});
  }
  try {
    const res = await api.search(query());
    store.set({ data: res, error: null, refreshError: null,
                serverUnreachable: false,
                searching: false, lastUpdated: Date.now() });
    loadComparison(query());
  } catch (e) {
    const message = api.errorText(e, 'The security overview could not be loaded.');
    if (background) store.set({ refreshError: message });
    else store.set({ error: message, searching: false });
  }
}

// Delta baseline for the overview: the same elapsed window yesterday.
// Only for the partial "today" range, and never blocking the overview.
async function loadComparison(base) {
  const start = s().range === 'today' ? sinceISO('today') : null;
  if (!start) { store.set({ compare: null }); return; }
  const shift = 24 * 3600 * 1000;
  const since = new Date(new Date(start).getTime() - shift).toISOString();
  const until = new Date(Date.now() - shift).toISOString();
  try {
    const res = await api.search({
      ...base, size: 1, offset: 0, since, until,
      aggs: [{ name: 'types', type: 'terms', field: 'event_type', size: 50 }],
    });
    const types = (((res || {}).aggregations || {}).types || {}).buckets || [];
    const alerts = (types.find((t) => t.key === 'alert') || {}).count || 0;
    store.set({ compare: { events: Number(res.total) || 0, alerts,
      label: 'vs yesterday so far' } });
  } catch (_) {
    store.set({ compare: null });
  }
}

async function loadWyrmwood(force = false) {
  if (!force && wyrmCache && Date.now() - wyrmAt < 60000) return wyrmCache;
  if (wyrmPromise) return wyrmPromise;
  const q = {
    size: 50, offset: 0, event_types: ['alert'],
    filters: [{ field: 'source', op: 'in',
                value: ['wyrm', 'wyrm-ids', 'wyrm-nids', 'wyrm-nsm',
                        'wyrm-vpn', 'wyrm-honeypot', 'wyrm-rf'] }],
    interval: intervalFor(s().range),
    aggs: [
      { name: 'by_source', type: 'terms', field: 'source', size: 10 },
      { name: 'by_category', type: 'terms', field: 'data.alert.category', size: 12 },
      { name: 'signatures', type: 'terms', field: 'data.alert.signature', size: 10 },
      { name: 'signature_ids', type: 'terms', field: 'data.alert.signature_id', size: 20 },
      { name: 'bssids', type: 'terms', field: 'data.wifi.bssid', size: 10 },
      { name: 'vpn_events', type: 'terms', field: 'data.vpn.event', size: 10 },
      { name: 'honeypot_outcomes', type: 'terms', field: 'data.honeypot.outcome', size: 10 },
      { name: 'rf_events', type: 'terms', field: 'data.rf.event', size: 10 },
      { name: 'hosts', type: 'terms', field: 'host', size: 10 },
      { name: 'severity', type: 'terms', field: 'data.alert.severity_label', size: 6 },
      { name: 'over_time', type: 'date_histogram', interval: intervalFor(s().range), split: 'source' },
    ],
  };
  const healthQ = {
    size: 5, offset: 0, event_types: ['health'],
    filters: [{ field: 'source', op: 'eq', value: 'wyrm-health' }],
  };
  const devicesQ = {
    size: 200, offset: 0, event_type: 'inventory', sort: 'ts', order: 'desc',
    filters: [{ field: 'source', op: 'in', value: ['wyrm-devices', 'inventory'] },
               { field: 'data.device.stable', op: 'eq', value: true }],
    aggs: [{ name: 'unique', type: 'cardinality', field: 'data.device.mac' }],
  };
  const networkQ = s().view === 'wyrmwood' ? {
    size: 1, offset: 0, sort: 'ts', order: 'desc',
    event_types: ['flow', 'dns', 'tls', 'http'],
    filters: [{ field: 'source', op: 'in',
                value: ['wyrm-nids', 'wyrm-nsm'] }],
    interval: intervalFor(s().range),
    aggs: [
      { name: 'by_source', type: 'terms', field: 'source', size: 4 },
      { name: 'by_type', type: 'terms', field: 'event_type', size: 8 },
      { name: 'app_proto', type: 'terms', field: 'data.nids.app_proto', size: 12 },
      { name: 'over_time', type: 'date_histogram', interval: intervalFor(s().range), split: 'event_type' },
    ],
  } : null;
  const since = sinceISO(s().range); if (since) {
    q.since = since; healthQ.since = since; devicesQ.since = since;
    if (networkQ) networkQ.since = since;
  }
  wyrmPromise = (async () => {
    try {
      const [alerts, status, health] = await Promise.all([
        api.search(q), api.status(), api.search(healthQ)]);
      setMaskPolicy((status || {}).config && status.config.privacy);
      wyrmCache = {
        alerts, status, health: (health.hits || [])[0] || null,
        network: wyrmCache ? wyrmCache.network : null,
        devices: wyrmCache ? wyrmCache.devices : null,
      };
      if (networkQ) {
        api.search(networkQ).then((network) => {
          if (!wyrmCache) return;
          wyrmCache.network = network;
          if (s().wyrm) store.set({ wyrm: { ...s().wyrm, network } });
        }).catch(() => {});
      }
      wyrmAt = Date.now();
      const sources = ((status || {}).sources || []).filter(
        (src) => String(src.source || '').startsWith('wyrm'));
      // Once configuration advertises the tab, a quiet sensor must not
      // hide it again.
      const available = s().wyrmAvailable === true
        || sources.length > 0
        || Number((alerts || {}).total || 0) > 0
        || !!wyrmCache.health;
      if (s().wyrmAvailable !== available) store.set({ wyrmAvailable: available });
      // Inventory can be large; do not hold the edge panel hostage to it.
      api.search(devicesQ).then((devices) => {
        if (!wyrmCache) return;
        wyrmCache.devices = devices;
        if (s().wyrm) store.set({ wyrm: { ...s().wyrm, devices } });
      }).catch(() => {});
      return wyrmCache;
    } catch (e) {
      wyrmCache = {
        alerts: null, status: null, health: null, devices: null,
        network: null,
        error: api.errorText(e, 'Wyrmwood telemetry is unavailable.'),
      };
      wyrmAt = Date.now();
      return wyrmCache;
    } finally {
      wyrmPromise = null;
    }
  })();
  return wyrmPromise;
}

async function loadReports() {
  store.set({ reports: undefined, reportsError: null });
  try { store.set({ reports: await api.reports(), reportsError: null }); }
  catch (e) { store.set({ reports: undefined, reportsError: api.errorText(e, 'Reports could not be loaded.') }); }
}

async function loadReportById(id) {
  const r = await api.report(id);
  if (r && r.report) {
    const goFindings = ['reports', 'sc-overview'].includes(s().sec);
    const patch = { report: r.report, reportId: r.id, diff: null };
    if (goFindings) { patch.sec = 'findings'; patch.view = 'sc'; }
    store.set(patch);
    if (goFindings) history.replaceState(null, '', '#/findings?report=' + r.id);
  } else {
    await loadReports();
  }
}

async function loadEvents() {
  const e = s().events || {};
  const q = {
    size: e.pageSize || 50, ...pageParams(e, e.pageSize || 50, mapSort(s().sort.key)),
    sort: mapSort(s().sort.key), order: s().sort.dir < 0 ? 'desc' : 'asc',
    aggs: [
      { name: 'types', type: 'terms', field: 'event_type', size: 20 },
      { name: 'over_time', type: 'date_histogram', interval: intervalFor(s().range), split: 'event_type' },
    ],
  };
  if (e.q) q.q = e.q;
  if (e.eventType) q.event_type = e.eventType;
  if (e.host) q.host = e.host;
  if (e.source) q.source = e.source;
  const since = sinceISO(s().range); if (since) q.since = since;
  if (e.bucket && e.bucket.since) {
    q.since = e.bucket.since;
    if (e.bucket.until) q.until = e.bucket.until;
  }
  store.set({ events: { ...s().events, searching: true, error: null } });
  try {
    const data = mergePage(e, await api.search(q));
    store.set({ events: {
      ...s().events, data, error: null, searching: false,
    } });
  } catch (err) {
    store.set({ events: {
      ...s().events, error: api.errorText(err, 'Events could not be loaded.'), searching: false,
    } });
  }
}

async function loadAlerts(live = false) {
  const a = s().alerts || {};
  const pageSize = a.pageSize || 25;
  const q = {
    size: pageSize, ...pageParams(a, pageSize, a.sort || 'ts'),
    event_type: 'alert', sort: a.sort || 'ts', order: 'desc',
  };
  if (a.q) q.q = a.q;
  if (a.severity) q.filters = [{ field: 'data.alert.severity_label', op: 'eq', value: a.severity }];
  if (a.ackStatus) q.ack_status = a.ackStatus;
  if (a.view === 'mine' && currentUser && currentUser.username) q.assignee = currentUser.username;
  else if (a.view === 'unassigned') q.unassigned = true;
  const since = sinceISO(s().range); if (since) q.since = since;
  if (!live) store.set({ alerts: { ...s().alerts, searching: true, error: null } });
  try {
    const prevTop = a.data && a.data.hits && a.data.hits[0] ? a.data.hits[0].timestamp : null;
    const [summary, data, reviewCandidates] = await Promise.all([
      api.alertsSummary(since), api.search(q),
      can('alert_ack') ? api.alertReviewCandidates() : Promise.resolve([]),
    ]);
    if (!summary) throw new Error('The alert summary is unavailable.');
    mergePage(a, data);
    const top = data && data.hits && data.hits[0] ? data.hits[0].timestamp : null;
    const fresh = !!live && !!top && (!prevTop || String(top) > String(prevTop));
    store.set({ alerts: {
      ...s().alerts, summary, data, reviewCandidates,
      selected: restoreSelection(data && data.hits),
      error: null, fresh, searching: false,
    } });
  } catch (e) {
    store.set({ alerts: {
      ...s().alerts, error: api.errorText(e, 'Alerts could not be loaded.'), searching: false,
    } });
  }
}

// Selection survives a refresh within the tab.
function restoreSelection(hits) {
  try {
    const saved = JSON.parse(sessionStorage.getItem('oculi-alert-selection') || '[]');
    const present = new Set((hits || []).map((ev) => Number(ev._eid)));
    return (Array.isArray(saved) ? saved : []).map(Number).filter((id) => present.has(id));
  } catch (_) { return []; }
}

function syncAlertSelection(root) {
  if (!root) return;
  const a = s().alerts || {};
  try { sessionStorage.setItem('oculi-alert-selection', JSON.stringify(a.selected || [])); } catch (_) { /* private */ }
  const bar = root.querySelector('[data-bulkbar]');
  if (bar) {
    bar.hidden = !(a.selected || []).length;
    const n = bar.querySelector('[data-bulk-count]');
    if (n) n.textContent = String((a.selected || []).length);
  }
  const boxes = [...root.querySelectorAll('[data-alert-select]')];
  const all = root.querySelector('[data-alert-selectall]');
  if (all && boxes.length) {
    const checked = boxes.filter((b) => b.checked).length;
    all.checked = checked === boxes.length;
    all.indeterminate = checked > 0 && checked < boxes.length;
  }
}

async function loadNetwork() {
  store.set({ network: {
    ...(s().network || {}), searching: true, error: null,
  } });
  const q = {
    size: 200, offset: 0,
    event_types: ['flow', 'dns', 'http', 'tls', 'ssh'],
    interval: intervalFor(s().range),
    aggs: [
      { name: 'types', type: 'terms', field: 'event_type', size: 10 },
      { name: 'hosts', type: 'terms', field: 'host', size: 12 },
      { name: 'host_card', type: 'cardinality', field: 'host' },
    ],
  };
  const aq = {
    size: 8, offset: 0, event_type: 'alert', sort: 'ts', order: 'desc',
    aggs: [
      { name: 'severity', type: 'terms', field: 'data.alert.severity_label', size: 6 },
      { name: 'signatures', type: 'terms', field: 'data.alert.signature', size: 8 },
      { name: 'src', type: 'terms', field: 'data.src_ip', size: 8 },
      { name: 'dst', type: 'terms', field: 'data.dest_ip', size: 8 },
    ],
  };
  if (s().q) { q.q = s().q; aq.q = s().q; }
  const since = sinceISO(s().range);
  if (since) { q.since = since; aq.since = since; }

  // A single "latest 500" sample is usually all DNS from one host, which
  // makes the map look like a star and hides other protocols. Fetch a
  // protocol-balanced sample instead; the main hits remain the fallback.
  const sampleTypes = ['flow', 'dns', 'http', 'tls', 'ssh'];
  const sampleBase = { size: 50, offset: 0, sort: 'ts', order: 'desc' };
  if (s().q) sampleBase.q = s().q;
  if (since) sampleBase.since = since;
  const sampleQueries = sampleTypes.map((t) =>
    api.search({ ...sampleBase, event_type: t }).catch(() => null));

  try {
    const [data, alerts, samples] = await Promise.all([
      api.search(q),
      api.search(aq).catch(() => null),
      Promise.all(sampleQueries),
    ]);
    const merged = [];
    const seen = new Set();
    for (const sample of samples) {
      for (const ev of ((sample && sample.hits) || [])) {
        const key = ev._eid != null ? `e:${ev._eid}` : `t:${ev.event_id || ''}|${ev.timestamp || ''}`;
        if (seen.has(key)) continue;
        seen.add(key);
        merged.push(ev);
      }
    }
    if (merged.length) data.flowHits = merged;
    store.set({ network: { data, alerts, error: null, searching: false } });
  } catch (e) {
    store.set({ network: {
      ...(s().network || {}), error: api.errorText(e, 'Network telemetry could not be loaded.'), searching: false,
    } });
  }
}

async function loadHunting() {
  const h = s().hunt || {};
  store.set({ hunt: { ...h, data: undefined, error: null } });
  try {
    if (!h.fields || !h.fields.length) {
      h.fields = (await api.fields()).map((f) => f.name).filter((n) => !/^data\.__?/.test(n));
    }
    if (!h.typeNames || !h.typeNames.length) {
      h.typeNames = Object.keys(await api.counts()).sort();
    }
    if (!h.saved) h.saved = await api.listObjects('hunt');
  } catch (_) { /* keep defaults */ }
  const filters = (h.filters || []).filter((f) => f.field && (f.op === 'exists' || String(f.value ?? '').trim() !== ''));
  const q = { size: h.pageSize || 25, ...pageParams(h, h.pageSize || 25, 'ts'), sort: 'ts', order: 'desc', filters };
  if (h.q) q.q = h.q;
  if (h.eventType) q.event_type = h.eventType;
  const since = sinceISO(s().range); if (since) q.since = since;
  store.set({ hunt: { ...s().hunt, searching: true, error: null } });
  try {
    const data = mergePage(h, await api.search(q));
    store.set({ hunt: {
      ...s().hunt, data, error: null, searching: false,
    } });
  } catch (e) {
    store.set({ hunt: {
      ...s().hunt, error: api.errorText(e, 'Threat hunting results could not be loaded.'), searching: false,
    } });
  }
}

function readHuntForm() {
  const h = s().hunt || {};
  const q = document.getElementById('huntQ'); if (q) h.q = q.value.trim();
  const t = document.getElementById('huntType'); if (t) h.eventType = t.value;
  const rows = [...document.querySelectorAll('.huntrow')];
  if (rows.length) {
    h.filters = rows.map((row) => ({
      field: row.querySelector('[data-hf="field"]').value,
      op: row.querySelector('[data-hf="op"]').value,
      value: row.querySelector('[data-hf="value"]').value,
    }));
  }
  return h;
}

function wireHunting() {
  const run = document.querySelector('[data-hunt="run"]');
  if (run) run.addEventListener('click', () => { const h = readHuntForm(); resetPage(h); store.set({ hunt: { ...h } }); loadHunting(); });
  const add = document.querySelector('[data-hunt="add"]');
  if (add) add.addEventListener('click', () => {
    const h = readHuntForm(); h.filters = (h.filters || []).concat([{ field: h.fields && h.fields[0] || 'data.src_ip', op: 'contains', value: '' }]);
    store.set({ hunt: { ...h } });
  });
  const clear = document.querySelector('[data-hunt="clear"]');
  if (clear) clear.addEventListener('click', () => {
    const h = s().hunt || {};
    store.set({ hunt: { q: '', eventType: '', filters: [], page: 0, next_cursor: null, total: null, pageSize: h.pageSize || 25, data: null, fields: h.fields, typeNames: h.typeNames } });
  });
  document.querySelectorAll('[data-hunt-del]').forEach((b) => b.addEventListener('click', () => {
    const h = readHuntForm(); h.filters.splice(parseInt(b.dataset.huntDel, 10), 1); store.set({ hunt: { ...h } });
  }));
  document.querySelectorAll('[data-hunt-pg]').forEach((b) => b.addEventListener('click', () => {
    const h = readHuntForm();
    const delta = parseInt(b.dataset.huntPg, 10);
    h.page = Math.max(0, (h.page || 0) + delta);
    if (delta < 0) h.next_cursor = null;  // backward: recompute via offset
    store.set({ hunt: { ...h } }); loadHunting();
  }));
}

function parseHash() {
  const h = location.hash || '#/overview';
  const mm = h.match(/^#\/([a-z-]+)(?:\/([a-z-]+))?(?:\?(.*))?$/);
  const sec = mm ? mm[1] : 'overview';
  return { sec, sub: (mm && mm[2]) || '', params: new URLSearchParams((mm && mm[3]) || '') };
}
function applyHash() {
  const { sec, sub, params } = parseHash();
  const v = sec === 'cases' ? 'cases'
    : sec === 'hunting' ? 'hunting'
    : sec === 'mitre' ? 'mitre'
    : sec === 'wyrmwood' ? 'wyrmwood'
    : sec === 'settings' ? 'settings'
    : sec === 'setup' ? 'setup'
    : sec === 'headless' ? 'headless'
    : sec === 'alerts' ? 'alerts'
    : sec === 'events' ? 'events'
    : sec === 'network' ? 'network'
    : sec === 'dependencies' ? 'dependencies'
    : sec === 'reports' ? 'reports'
    : sec === 'sc-overview' ? 'sc-overview'
    : (sec === 'findings' ? 'sc' : 'siem');
  const settingsSub = sec === 'settings' && ['identity', 'data', 'sensors', 'protection', 'system', 'danger'].includes(sub) ? sub : '';
  const patch = {
    sec, view: v, settingsSub,
    setupStep: sec === 'setup' && params.has('step')
      ? Math.min(4, Math.max(0, parseInt(params.get('step'), 10) || 0))
      : null,
    q: params.get('q') || '', range: params.get('range') || 'today',
    eventType: params.get('type') || '', page: parseInt(params.get('page') || '0', 10) || 0,
    sort: {
      key: params.get('sort') || 'timestamp',
      dir: parseInt(params.get('dir') || '-1', 10) < 0 ? -1 : 1,
    },
    groupField: params.get('g') || 'data.src_ip', geoField: params.get('m') || 'data.geoip.src_ip.iso',
  };
  if (v === 'events') {
    patch.events = {
      ...(s().events || {}),
      q: params.get('q') || '', eventType: params.get('type') || '',
      host: params.get('host') || '', source: params.get('source') || '',
      page: parseInt(params.get('page') || '0', 10) || 0,
    };
  }
  if (v === 'alerts') {
    patch.alerts = {
      ...(s().alerts || {}),
      q: params.get('q') || '', severity: params.get('sev') || '',
      ackStatus: params.get('status') || '',
      page: parseInt(params.get('page') || '0', 10) || 0,
    };
  }
  if (v === 'hunting') {
    let hf = [];
    try { hf = JSON.parse(params.get('hf') || '[]'); } catch (_) { hf = []; }
    patch.hunt = {
      ...(s().hunt || {}),
      q: params.get('q') || '', eventType: params.get('type') || '',
      page: parseInt(params.get('page') || '0', 10) || 0,
      filters: Array.isArray(hf) ? hf : [],
    };
  }
  store.set(patch);
  syncControls();
  if (v === 'sc' || v === 'dependencies') {
    const rid = parseInt(params.get('report') || '0', 10);
    if (rid) { loadReportById(rid); return; }
    load(); return;
  }
  if (v === 'reports' || v === 'sc-overview') { load(); return; }
  if (v === 'siem' || v === 'cases' || v === 'hunting' || v === 'mitre'
      || v === 'wyrmwood' || v === 'settings' || v === 'setup'
      || v === 'headless' || v === 'alerts' || v === 'events'
      || v === 'network' || v === 'reports' || v === 'sc-overview') load(); else render();
}
function syncControls() {
  const q = $('#search');
  const value = currentSearch();
  if (q && q.value !== value) q.value = value;
  if (q) {
    q.placeholder = s().view === 'events' ? 'Search event payloads…'
      : s().view === 'alerts' ? 'Search alerts…'
        : s().view === 'network' ? 'Search network telemetry…'
          : s().view === 'wyrmwood' ? 'Search edge events…'
            : 'Search events, hosts, IPs…';
  }
  const r = $('#range');
  if (r && r.value !== (s().range || 'today')) r.value = s().range || 'today';
}
function syncHash() {
  const p = new URLSearchParams();
  if (s().view === 'hunting') {
    if (s().hunt && s().hunt.q) p.set('q', s().hunt.q);
    if (s().hunt && s().hunt.eventType) p.set('type', s().hunt.eventType);
    if (s().hunt && s().hunt.filters && s().hunt.filters.length) p.set('hf', JSON.stringify(s().hunt.filters));
    if (s().hunt && s().hunt.page) p.set('page', String(s().hunt.page));
  } else if (s().view === 'alerts') {
    if (s().alerts && s().alerts.q) p.set('q', s().alerts.q);
    if (s().alerts && s().alerts.severity) p.set('sev', s().alerts.severity);
    if (s().alerts && s().alerts.ackStatus) p.set('status', s().alerts.ackStatus);
    if (s().alerts && s().alerts.page) p.set('page', String(s().alerts.page));
  } else if (s().view === 'events') {
    if (s().events && s().events.q) p.set('q', s().events.q);
    if (s().events && s().events.eventType) p.set('type', s().events.eventType);
    if (s().events && s().events.host) p.set('host', s().events.host);
    if (s().events && s().events.source) p.set('source', s().events.source);
    if (s().events && s().events.page) p.set('page', String(s().events.page));
  } else if (!['sc', 'dependencies', 'reports', 'sc-overview', 'settings', 'setup', 'headless'].includes(s().view)) {
    if (s().q) p.set('q', s().q);
    if (s().eventType) p.set('type', s().eventType);
    if (s().page) p.set('page', String(s().page));
  }
  if (s().view === 'setup' && s().setupStep !== null && s().setupStep !== undefined) {
    p.set('step', String(s().setupStep));
  }
  if (s().range && s().range !== 'today') p.set('range', s().range);
  if ((s().view === 'sc' || s().view === 'dependencies') && s().reportId) p.set('report', String(s().reportId));
  if (s().groupField && s().groupField !== 'data.src_ip') p.set('g', s().groupField);
  if (s().geoField && s().geoField !== 'data.geoip.src_ip.iso') p.set('m', s().geoField);
  if (s().sort && s().sort.key && s().sort.key !== 'timestamp') {
    p.set('sort', s().sort.key);
    p.set('dir', String(s().sort.dir || -1));
  }
  const qs = p.toString();
  const path = s().view === 'setup' ? '#/setup'
    : s().view === 'headless' ? '#/headless'
      : s().sec === 'settings' && s().settingsSub ? '#/settings/' + s().settingsSub
        : '#/' + s().sec;
  const h = path + (qs ? ('?' + qs) : '');
  if (location.hash !== h) history.replaceState(null, '', h);
}
function wireChips(root) {
  root.querySelectorAll('.pill[data-type],.pill[data-alert-sev],.pill[data-alert-status],.pill[data-event-type]')
    .forEach((chip) => {
      chip.setAttribute('role', 'button');
      chip.setAttribute('tabindex', '0');
      chip.setAttribute('aria-pressed', chip.classList.contains('on') ? 'true' : 'false');
      // Enter/Space activation is owned by the single global keydown handler
      // (which already covers these selectors); a second per-element listener
      // would double-fire if render() ever became async.
    });
}

function wireSortHeaders(root) {
  const sort = s().sort || {};
  root.querySelectorAll('th[data-k]').forEach((th) => {
    th.tabIndex = 0;
    // The timestamp column is data-k="ts" but the store calls it "timestamp".
    const key = th.dataset.k === 'ts' ? 'timestamp' : th.dataset.k;
    th.setAttribute('aria-sort', key === sort.key
      ? (sort.dir < 0 ? 'descending' : 'ascending') : 'none');
  });
}

function labelTables(root) {
  root.querySelectorAll('table:not(.flow-table)').forEach((table) => {
    const heads = [...table.querySelectorAll('thead th')]
      .map((th) => th.textContent.trim());
    table.querySelectorAll('tbody tr').forEach((row) => {
      [...row.children].forEach((cell, i) => {
        if (!cell.dataset.label) cell.dataset.label = heads[i] || '';
      });
    });
  });
}

function setNavOpen(open) {
  document.body.dataset.navOpen = open ? 'true' : 'false';
  document.querySelectorAll('#navToggle, [data-nav-toggle]').forEach((button) => {
    button.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (button.id === 'navToggle') {
      button.setAttribute('aria-label', open ? 'Close navigation' : 'Open navigation');
    }
  });
}

let lastRenderKey = '';
// Build a selector that re-matches the same element after a re-render, so a
// background refresh does not silently drop keyboard focus to <body>. Most
// interactive controls (rows, pills, sort headers) have no id, so fall back to
// a stable data-* attribute.
function focusSelector(el) {
  if (!el || el === document.body || el === document.documentElement) return '';
  if (el.id) return '#' + el.id;
  for (const attr of ['data-aidx', 'data-eidx', 'data-v1cid', 'data-idx',
                      'data-alert-id', 'data-sec', 'data-type',
                      'data-alert-view', 'data-alert-sort', 'data-alert-sev',
                      'data-alert-status', 'data-event-type', 'data-tab',
                      'data-panel']) {
    const v = el.getAttribute(attr);
    if (v != null) {
      return `${el.tagName.toLowerCase()}[${attr}="${v.replace(/"/g, '\\"')}"]`;
    }
  }
  return '';
}
// A role without admin gets an explanation, not an API error.
function permissionPage(view) {
  const title = view === 'setup' ? 'Setup' : 'Settings';
  const role = currentUser ? currentUser.role : 'unknown';
  const canRead = view === 'setup'
    ? 'The deployment state is readable with your role, but saving a draft, applying it and creating administrators are administrator actions.'
    : 'Configuration lives behind administrator access on this server. Events, alerts and cases stay available to you.';
  return C.pagehead('Admin', title)
    + C.callout('warn', `Signed in as ${role}`, canRead)
    + C.emptyState('Administrator access required',
      'Ask an administrator of this Oculi deployment to make the change, or to grant your account a role that includes admin.',
      '<a class="btn" href="#/alerts">Back to alerts</a><a class="btn" href="#/events">Open events</a>');
}

function render() {
  const renderKey = `${s().view || ''}:${s().sec || ''}`;
  const keepScroll = renderKey === lastRenderKey;
  lastRenderKey = renderKey;
  const scrollY = window.scrollY;
  const active = document.activeElement;
  const focusSel = focusSelector(active);
  const scMode = ['sc', 'dependencies', 'reports', 'sc-overview'].includes(s().view);
  const logoMark = document.getElementById('logoMark');
  if (logoMark) logoMark.classList.toggle('web', scMode);
  const logoName = document.getElementById('logoName');
  if (logoName) logoName.textContent = scMode ? 'GOSSAMER' : 'OCULI';
  const footState = document.getElementById('navFootState');
  if (footState) {
    const st = s().status || {};
    const database = String((st.config || {}).database || '');
    const backend = /^postgres/i.test(database) ? 'PostgreSQL'
      : database ? 'SQLite' : '';
    const nodeCount = (Array.isArray(st.nodes) ? st.nodes : [])
      .filter((n) => n && n.active).length;
    const nodes = nodeCount
      ? `${nodeCount} node${nodeCount === 1 ? '' : 's'} · ` : '';
    const known = Boolean(backend);
    // A green dot means the status is actually known, not that a request is
    // pending: an unknown state stays neutral, a failure turns red.
    const failed = !known && s().statusError;
    if (footState.parentElement) {
      footState.parentElement.dataset.state = known ? 'ok'
        : s().statusError === 'down' ? 'bad' : 'unknown';
    }
    footState.textContent = known
      ? `${nodes}${backend} · v${st.version || '…'}`
      : failed ? (s().statusError === 'auth' ? 'Sign in required' : 'Server unreachable')
        : 'Connecting…';
  }
  const logoTab = document.getElementById('logoTab');
  if (logoTab) logoTab.textContent = scMode ? 'SUPPLY CHAIN' : 'LOCAL SIEM';
  const sectionTitles = { overview: 'Overview', alerts: 'Alerts', cases: 'Cases',
    events: 'Events', network: 'Network', hunting: 'Threat hunting',
    mitre: 'MITRE ATT&CK', setup: 'Setup', settings: 'Settings',
    wyrmwood: 'Wyrmwood', 'sc-overview': 'Supply Chain', reports: 'Reports',
    findings: 'Findings', dependencies: 'Dependencies', headless: 'Headless',
    siem: 'Overview', sc: 'Overview' };
  const titleBase = scMode ? 'GOSSAMER' : 'OCULI';
  const titleLabel = sectionTitles[s().view] || sectionTitles[s().sec] || '';
  document.title = titleLabel ? `${titleLabel} · ${titleBase}` : titleBase;
  const favicon = document.getElementById('favicon');
  if (favicon) {
    favicon.href = scMode ? '/static/icons/gossamer-mark.png'
      : '/static/icons/favicon.svg?v=3';
  }
  document.body.dataset.product = scMode ? 'sc' : 'siem';
  document.body.dataset.view = s().view || 'overview';
  const toolbar = document.getElementById('toolbar');
  if (toolbar) toolbar.hidden = !['siem', 'overview', 'alerts', 'events', 'network', 'wyrmwood'].includes(s().view);
  const searchWrap = document.querySelector('.toolbar .searchwrap');
  if (searchWrap) searchWrap.hidden = s().view === 'wyrmwood';
  const siemNav = document.getElementById('nav-siem');
  const scNav = document.getElementById('nav-sc');
  const wyrmNav = document.getElementById('nav-wyrm');
  if (siemNav) siemNav.hidden = scMode;
  if (scNav) scNav.hidden = !scMode;
  if (wyrmNav) wyrmNav.hidden = scMode || s().wyrmAvailable !== true;
  if (s().siemAvailable === false && !scMode) {
    if (siemNav) siemNav.hidden = true;
    if (scNav) scNav.hidden = true;
  }
  document.querySelectorAll('.nav[data-sec]').forEach((n) => {
    const active = n.dataset.sec === s().sec;
    n.classList.toggle('on', active);
    if (active) n.setAttribute('aria-current', 'page');
    else n.removeAttribute('aria-current');
  });
  document.querySelectorAll('.tab').forEach((t) => {
    if (t.dataset.view === 'siem') t.hidden = s().siemAvailable === false;
    t.classList.toggle('on', t.dataset.view === (scMode ? 'sc' : 'siem'));
  });
  const offline = !!s().error || s().live === false || s().serverUnreachable;
  const standalone = s().siemAvailable === false;
  $('#liveTxt').textContent = standalone ? 'Standalone' : offline ? 'Offline' : 'Live';
  $('#live').className = 'live' + (standalone ? ' warn' : offline ? ' bad' : '');
  const app = $('#app');
  const noSiem = standalone && !scMode && !['settings', 'setup', 'headless'].includes(s().view);
  let html = noSiem ? `<div class="big standalone">
      <div class="eyebrow">Standalone Web</div>
      <h2>Oculi SIEM is not connected</h2>
      <p>Supply Chain works now. The SIEM tab and its data stay hidden until an Oculi server registers them through <span class="mono">GET /tabs</span>. No SIEM data is fabricated.</p>
      <div class="standalone-grid">
        <div><h3>Supply Chain</h3><p>Upload or open a Gossamer report, inspect findings and dependencies, and keep working without Oculi.</p><a class="btn pri" href="#/sc-overview">Open Supply Chain</a></div>
        <div><h3>Connect Oculi</h3><p>Install the Oculi server, point its <span class="mono">web.dir</span> at the gossamer-web assets, and open the same origin. Oculi registers the SIEM tab automatically.</p><a class="btn" href="#/setup">Setup &amp; connection guidance</a></div>
      </div>
    </div>`
    : (s().view === 'setup' || s().view === 'settings') && !can('admin')
      ? permissionPage(s().view)
    : s().view === 'setup' ? renderSetup(s())
    : s().view === 'headless' ? renderHeadless(s())
    : s().view === 'cases' ? renderCases(s())
    : s().view === 'hunting' ? renderHunting(s())
    : s().view === 'mitre' ? renderMitre(s())
    : s().view === 'wyrmwood' ? renderWyrmwood(s())
    : s().view === 'settings' ? (s().settingsSub === 'protection' ? renderProtection(s()) : renderSettings(s()))
    : s().view === 'alerts' ? renderAlerts(s())
    : s().view === 'events' ? renderEvents(s())
    : s().view === 'network' ? renderNetwork(s())
    : s().view === 'dependencies' ? renderDependencies(s())
    : s().view === 'reports' ? renderReports(s())
    : s().view === 'sc-overview' ? renderScOverview(s())
    : (s().view === 'siem' ? renderSiem(s(), s().data, s().geo) : renderSupply(s()));
  if (standalone && scMode) {
    html = `<div class="standalone-banner" role="status"><span class="cap-badge warn"><span class="d" aria-hidden="true"></span>Standalone</span><span>SIEM is not connected. Supply Chain works without Oculi.</span><a class="btn" href="#/setup">Connect guidance</a></div>` + html;
  }
  document.body.classList.remove('topology-open');
  app.innerHTML = html;
  applyRoleGates(app);
  labelTables(app);
  wireSortHeaders(app);
  wireKpiGrids(app);
  wireChips(app);
  wireDetails(app);
  if (focusSel) {
    const el = document.querySelector(focusSel);
    if (el && typeof el.focus === 'function') el.focus({ preventScroll: true });
  }
  window.scrollTo(0, keepScroll ? scrollY : 0);
  wirePanels();
  applyMap(); wireMap(); wireFlowMap(); syncHash();
  if (s().view === 'hunting') wireHunting();
  if (s().view === 'setup') wireSetup();
  if (s().view === 'headless') wireHeadless();
  if (s().view === 'settings') {
    if (s().settingsSub === 'protection') wireProtection();
    else wireSettings();
  }
  if (s().view === 'wyrmwood') wireVpn();
  if (!(s().view === 'settings' && s().settingsSub === 'protection')) stopProtectionPolling();
  if (s().view === 'wyrmwood') setWyrmTab(wyrmActiveTab);
}

function panelKey(panel) {
  const title = panel.querySelector(':scope > .panel-head > h3');
  return title ? title.textContent.trim() : '';
}

function togglePanel(panel) {
  if (!panel) return;
  panel.classList.toggle('collapsed');
  const btn = panel.querySelector(':scope > .panel-head > .panel-toggle');
  if (btn) btn.setAttribute('aria-expanded', panel.classList.contains('collapsed') ? 'false' : 'true');
  const key = panelKey(panel);
  if (key) {
    if (panel.classList.contains('collapsed')) {
      collapsedPanels.add(key);
      expandedPanels.delete(key);
    } else {
      collapsedPanels.delete(key);
      expandedPanels.add(key);
    }
  }
}

function detailKey(details) {
  const summary = details.querySelector(':scope > summary');
  return summary ? summary.textContent.replace(/\s+/g, ' ').trim() : '';
}

function wireDetails(root) {
  root.querySelectorAll('details').forEach((details) => {
    const key = detailKey(details);
    // Keep an operator's open/closed choice across the periodic live refresh.
    if (key && detailState.has(key)) details.open = detailState.get(key);
    details.addEventListener('toggle', () => {
      if (key) detailState.set(key, details.open);
    });
  });
}

function wirePanels() {
  document.querySelectorAll('#app .panel').forEach((panel) => {
    const head = panel.querySelector(':scope > .panel-head');
    if (!head || head.querySelector(':scope > .panel-toggle')) return;
    const key = panelKey(panel);
    const collapsed = key && (collapsedPanels.has(key)
      || (panel.dataset.defaultCollapsed === '1' && !expandedPanels.has(key)));
    if (collapsed) panel.classList.add('collapsed');
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'panel-toggle';
    btn.setAttribute('aria-label', panel.classList.contains('collapsed') ? 'Expand section' : 'Collapse section');
    btn.setAttribute('aria-expanded', panel.classList.contains('collapsed') ? 'false' : 'true');
    btn.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>';
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      togglePanel(panel);
      btn.setAttribute('aria-label', panel.classList.contains('collapsed') ? 'Expand section' : 'Collapse section');
    });
    // Keep the collapse control with the panel's own actions instead of
    // letting space-between push the action toward the middle.
    (head.querySelector(':scope > .panel-controls') || head).appendChild(btn);
    const title = head.querySelector(':scope > h3, :scope > h2');
    if (title) {
      title.classList.add('panel-toggle-label');
      title.addEventListener('click', () => {
        togglePanel(panel);
        btn.setAttribute('aria-label', panel.classList.contains('collapsed') ? 'Expand section' : 'Collapse section');
      });
    }
  });
}

function applyMap() {
  const svg = document.getElementById('mapsvg'); if (!svg) return;
  const W = 760, H = 360, s = mapView.s, vw = W / s, vh = H / s;
  mapView.cx = Math.max(vw / 2, Math.min(W - vw / 2, mapView.cx));
  mapView.cy = Math.max(vh / 2, Math.min(H - vh / 2, mapView.cy));
  svg.setAttribute('viewBox', `${(mapView.cx - vw / 2).toFixed(1)} ${(mapView.cy - vh / 2).toFixed(1)} ${vw.toFixed(1)} ${vh.toFixed(1)}`);
}
function wireFlowMap() {
  const panel = document.querySelector('#app .flow-panel');
  if (!panel) {
    if (flowObserver) { flowObserver.disconnect(); flowObserver = null; }
    return;
  }
  const body = panel.querySelector('.flow-body');
  const svg = panel.querySelector('.flow-edges');
  if (!body || !svg) return;

  if (!panel._flowWired) {
    panel._flowWired = true;
    const clear = () => {
      svg.classList.remove('focus');
      svg.querySelectorAll('.flow-edge.on').forEach((p) => p.classList.remove('on'));
    };
    panel.addEventListener('mouseover', (e) => {
      const node = e.target.closest('[data-flow-node]');
      if (!node) return;
      const key = node.dataset.flowKey || '';
      svg.classList.add('focus');
      svg.querySelectorAll('.flow-edge').forEach((p) => {
        p.classList.toggle('on', p.dataset.srcKey === key || p.dataset.dstKey === key);
      });
    });
    panel.addEventListener('mouseout', (e) => {
      const node = e.target.closest('[data-flow-node]');
      if (!node) return;
      const to = e.relatedTarget && e.relatedTarget.closest && e.relatedTarget.closest('[data-flow-node]');
      if (to === node) return;
      clear();
    });
    panel.addEventListener('click', (e) => {
      const expand = e.target.closest('[data-expand-topology]');
      if (!expand) return;
      requestAnimationFrame(() => draw());
    });
  }

  const draw = () => {
    const br = body.getBoundingClientRect();
    if (!br.width || !br.height) return;
    const nodes = new Map();
    panel.querySelectorAll('[data-flow-node]').forEach((n) => nodes.set(n.dataset.flowKey, n));
    const bundled = [...panel.querySelectorAll('[data-flow-edge]')];
    const rows = bundled.length ? bundled : [...panel.querySelectorAll('[data-flow-pair]')];
    if (!rows.length) { svg.innerHTML = ''; return; }
    // Radial topology: the host stays in the middle, services surround it.
    const srcNodes = [...panel.querySelectorAll('.flow-src [data-flow-node]')];
    const dstNodes = [...panel.querySelectorAll('.flow-dst [data-flow-node]')];
    const cx = br.width / 2;
    const cy = br.height / 2;
    srcNodes.forEach((node, i) => {
      node.style.left = `${cx}px`;
      node.style.top = `${cy + (i - (srcNodes.length - 1) / 2) * 70}px`;
    });
    const nodeW = dstNodes.length ? dstNodes[0].getBoundingClientRect().width : 220;
    const nodeH = dstNodes.length ? dstNodes[0].getBoundingClientRect().height : 54;
    const rx = Math.max(120, br.width / 2 - nodeW / 2 - 24);
    // Few services should cluster around the host, not stretch to the edges.
    const ry = Math.min(
      Math.max(110, br.height / 2 - nodeH / 2 - 16),
      Math.max(90, (dstNodes.length - 1) * 95));
    dstNodes.forEach((node, i) => {
      const angle = -Math.PI / 2
        + (i * 2 * Math.PI) / Math.max(1, dstNodes.length);
      node.style.left = `${cx + rx * Math.cos(angle)}px`;
      node.style.top = `${cy + ry * Math.sin(angle)}px`;
    });
    const max = Math.max(1, ...rows.map((r) => parseInt(r.dataset.flowCount || '1', 10)));
    const colors = { flow: '#6f8fb8', dns: '#4b8dff', tls: '#2ecdb6', http: '#a67cff', ssh: '#2ecdb6', attack: '#ff5c7a' };
    const defs = Object.entries(colors).map(([key, color]) =>
      `<marker id="flowArrow-${key}" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 0L8 4L0 8Z" fill="${color}"/></marker>`).join('');
    const paths = [];
    const inBody = (r) => ({ left: r.left - br.left, top: r.top - br.top,
      width: r.width, height: r.height });
    const border = (rect, dx, dy) => {
      const x0 = rect.left + rect.width / 2;
      const y0 = rect.top + rect.height / 2;
      const tx = dx ? (rect.width / 2) / Math.abs(dx) : Infinity;
      const ty = dy ? (rect.height / 2) / Math.abs(dy) : Infinity;
      const t = Math.min(tx, ty);
      return { x: x0 + dx * t, y: y0 + dy * t };
    };
    rows.forEach((row) => {
      const a = nodes.get(row.dataset.flowSrcKey);
      const b = nodes.get(row.dataset.flowDstKey);
      if (!a || !b) return;
      const ar = inBody(a.getBoundingClientRect());
      const brr = inBody(b.getBoundingClientRect());
      const dx = (brr.left + brr.width / 2) - (ar.left + ar.width / 2);
      const dy = (brr.top + brr.height / 2) - (ar.top + ar.height / 2);
      const p1 = border(ar, dx, dy);
      const p2 = border(brr, -dx, -dy);
      const len = Math.hypot(p2.x - p1.x, p2.y - p1.y) || 1;
      const bow = Math.min(46, len * 0.12);
      const nx = -(p2.y - p1.y) / len;
      const ny = (p2.x - p1.x) / len;
      const mx = (p1.x + p2.x) / 2 + nx * bow;
      const my = (p1.y + p2.y) / 2 + ny * bow;
      const d = `M${p1.x.toFixed(1)} ${p1.y.toFixed(1)} Q${mx.toFixed(1)} ${my.toFixed(1)}, ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
      const count = parseInt(row.dataset.flowCount || '1', 10);
      const attack = row.dataset.flowAttack === '1';
      const raw = String(row.dataset.flowApp || 'flow');
      const kind = attack ? 'attack' : (colors[raw] ? raw : 'flow');
      const width = (1.2 + (count / max) * 3.2).toFixed(2);
      const title = row.getAttribute('title') || '';
      paths.push(`<path class="flow-edge ${kind}" d="${d}" style="stroke-width:${width}" marker-end="url(#flowArrow-${kind})" data-src-key="${esc(row.dataset.flowSrcKey || '')}" data-dst-key="${esc(row.dataset.flowDstKey || '')}"/>`);
      paths.push(`<path class="flow-edge-hit" d="${d}" data-src-key="${esc(row.dataset.flowSrcKey || '')}" data-dst-key="${esc(row.dataset.flowDstKey || '')}"><title>${esc(title)}</title></path>`);
    });
    svg.setAttribute('viewBox', `0 0 ${br.width.toFixed(1)} ${br.height.toFixed(1)}`);
    svg.innerHTML = `<defs>${defs}</defs>${paths.join('')}`;
  };

  draw();
  if (flowObserver) flowObserver.disconnect();
  flowObserver = new ResizeObserver(() => draw());
  flowObserver.observe(body);
}

function wireMap() {
  const svg = document.getElementById('mapsvg'); if (!svg || svg._wired) return; svg._wired = true;
  // Dragging is not the only way: arrows pan, +/- zoom when focused.
  svg.addEventListener('keydown', (e) => {
    const step = 40 / mapView.s;
    const zoom = (factor) => {
      const ns = Math.max(1, Math.min(8, mapView.s * factor));
      mapView.s = ns;
    };
    if (e.key === 'ArrowLeft') mapView.cx -= step;
    else if (e.key === 'ArrowRight') mapView.cx += step;
    else if (e.key === 'ArrowUp') mapView.cy -= step;
    else if (e.key === 'ArrowDown') mapView.cy += step;
    else if (e.key === '+' || e.key === '=') zoom(1.25);
    else if (e.key === '-' || e.key === '_') zoom(1 / 1.25);
    else return;
    e.preventDefault();
    applyMap();
  });
  svg.addEventListener('wheel', (e) => {
    e.preventDefault();
    const r = svg.getBoundingClientRect(), W = 760, H = 360;
    const fx = (e.clientX - r.left) / r.width, fy = (e.clientY - r.top) / r.height;
    const s0 = mapView.s, vw0 = W / s0, vh0 = H / s0;
    const bx = (mapView.cx - vw0 / 2) + fx * vw0, by = (mapView.cy - vh0 / 2) + fy * vh0;
    const ns = Math.max(1, Math.min(8, s0 * (e.deltaY < 0 ? 1.2 : 1 / 1.2)));
    const nvw = W / ns, nvh = H / ns;
    mapView.s = ns; mapView.cx = bx - fx * nvw + nvw / 2; mapView.cy = by - fy * nvh + nvh / 2; applyMap();
  }, { passive: false });
  let drag = null;
  svg.addEventListener('mousedown', (e) => { drag = { x: e.clientX, y: e.clientY, cx: mapView.cx, cy: mapView.cy, moved: false }; svg.style.cursor = 'grabbing'; });
  if (window._mapMove) window.removeEventListener('mousemove', window._mapMove);
  if (window._mapUp) window.removeEventListener('mouseup', window._mapUp);
  window._mapMove = (e) => { if (!drag) return; const r = svg.getBoundingClientRect(); const W = 760, H = 360, scale = mapView.s;
    if (Math.abs(e.clientX - drag.x) + Math.abs(e.clientY - drag.y) > 3) drag.moved = true;
    mapView.cx = drag.cx - (e.clientX - drag.x) * (W / scale) / r.width; mapView.cy = drag.cy - (e.clientY - drag.y) * (H / scale) / r.height; applyMap(); };
  window._mapUp = () => {
    if (drag && drag.moved) {
      svg._suppressClick = true;
      setTimeout(() => { svg._suppressClick = false; }, 0);
    }
    drag = null; svg.style.cursor = 'grab';
  };
  window.addEventListener('mousemove', window._mapMove);
  window.addEventListener('mouseup', window._mapUp);
}
let wyrmActiveTab = (() => {
  try { return sessionStorage.getItem('oculi-wyrm-tab') || 'overview'; }
  catch (_) { return 'overview'; }
})();

function setWyrmTab(id) {
  // A remembered tab can disappear when sections are consolidated.
  wyrmActiveTab = (id && document.querySelector(`.wyrm-tab[data-wyrm-tab="${id}"]`))
    ? id : 'overview';
  try { sessionStorage.setItem('oculi-wyrm-tab', wyrmActiveTab); } catch (_) { /* private */ }
  document.querySelectorAll('[data-wyrm-tab]').forEach((tab) => {
    const on = tab.dataset.wyrmTab === wyrmActiveTab && tab.classList.contains('wyrm-tab');
    tab.classList.toggle('active', on);
    if (tab.classList.contains('wyrm-tab')) {
      tab.setAttribute('aria-selected', on ? 'true' : 'false');
      tab.tabIndex = on ? 0 : -1;
    }
  });
  document.querySelectorAll('[data-wyrm-panel]').forEach((panel) => {
    const on = panel.dataset.wyrmPanel === wyrmActiveTab;
    panel.hidden = !on;
    panel.classList.toggle('active', on);
  });
}

// Defence in depth: a gated control refuses its action even if the
// disabling pass never reached it. Runs in capture, before the app handler.
document.addEventListener('click', (e) => {
  const el = e.target.closest && e.target.closest('[data-requires], [data-requires-scope]');
  if (!el) return;
  const action = el.dataset.requires || el.dataset.requiresScope;
  if (can(action)) return;
  e.preventDefault();
  e.stopImmediatePropagation();
  C.toast(`Your role (${currentUser ? currentUser.role : 'unknown'}) cannot do that.`, 'warn');
}, true);

// Alert queue keyboard flow: j/k move, Enter opens, Esc leaves the detail.
// Never while the operator is typing.
document.addEventListener('keydown', (e) => {
  if (e.altKey || e.ctrlKey || e.metaKey) return;
  const tag = String((e.target.tagName || '')).toLowerCase();
  if (tag === 'input' || tag === 'select' || tag === 'textarea' || e.target.isContentEditable) return;
  const rows = [...document.querySelectorAll('#app tbody tr[data-aidx]')];
  if (!rows.length) return;
  const focused = document.activeElement && document.activeElement.closest
    ? document.activeElement.closest('tr') : null;
  const at = rows.indexOf(focused);
  if (e.key === 'j' || e.key === 'ArrowDown') {
    e.preventDefault();
    (rows[at + 1] || rows[0]).focus();
  } else if (e.key === 'k' || e.key === 'ArrowUp') {
    e.preventDefault();
    (rows[at - 1] || rows[rows.length - 1]).focus();
  } else if (e.key === 'Enter' && at >= 0) {
    e.preventDefault();
    rows[at].click();
  } else if (e.key === 'Escape') {
    const fly = document.getElementById('flyout');
    if (fly && !fly.hidden) { fly.hidden = true; e.preventDefault(); }
  }
});

// Rows and pills with a click handler are buttons in disguise; Enter and
// Space must work like a click.
document.addEventListener('keydown', (e) => {
  const target = e.target.closest && e.target.closest(
    '[data-pivot-field], [data-alert-sig], [data-mitre-sig], .pill[data-type], .pill[data-event-type], .pill[data-alert-sev], .pill[data-alert-status], .pill[data-alert-view], .pill[data-alert-sort]');
  if (!target || (e.key !== 'Enter' && e.key !== ' ')) return;
  e.preventDefault();
  target.click();
});

// ARIA tabs: arrows move and activate, Home/End jump to the ends.
document.addEventListener('keydown', (e) => {
  const tab = e.target.closest && e.target.closest('.wyrm-tab');
  if (!tab) return;
  const tabs = [...document.querySelectorAll('.wyrm-tab')];
  const i = tabs.indexOf(tab);
  const next = e.key === 'ArrowRight' ? tabs[(i + 1) % tabs.length]
    : e.key === 'ArrowLeft' ? tabs[(i - 1 + tabs.length) % tabs.length]
      : e.key === 'Home' ? tabs[0]
        : e.key === 'End' ? tabs[tabs.length - 1] : null;
  if (!next) return;
  e.preventDefault();
  setWyrmTab(next.dataset.wyrmTab);
  next.focus();
});

// Android's back gesture closes an overlay before it leaves the page.
// One history entry per open-overlay period; a manual close consumes it.
let overlayEntry = false;
function overlayOpen() {
  const fly = document.getElementById('flyout');
  const modal = document.getElementById('modal');
  return !!((fly && !fly.hidden) || (modal && !modal.hidden)
    || document.querySelector('dialog[open]'));
}
function closeOverlays() {
  const fly = document.getElementById('flyout');
  if (fly) fly.hidden = true;
  const modal = document.getElementById('modal');
  if (modal) modal.hidden = true;
  document.querySelectorAll('dialog[open]').forEach((d) => {
    try { d.close(); } catch (_) { d.removeAttribute('open'); }
  });
}
function syncOverlayHistory() {
  const open = overlayOpen();
  if (open && !overlayEntry) {
    overlayEntry = true;
    history.pushState({ overlay: true }, '');
  } else if (!open && overlayEntry) {
    overlayEntry = false;
    // A hash link that closed the overlay pushed its own entry; going back
    // here would undo the navigation the operator just made.
    if (history.state && history.state.overlay) history.back();
  }
}
window.addEventListener('popstate', () => {
  if (!overlayEntry) return;
  overlayEntry = false;
  closeOverlays();
});
new MutationObserver(syncOverlayHistory).observe(document.body, {
  subtree: true, attributes: true, attributeFilter: ['hidden', 'open'],
});

function canBackgroundRefresh() {
  if (document.hidden) return false;
  if (document.body.dataset.navOpen === 'true') return false;
  const active = document.activeElement;
  if (active && /^(INPUT|TEXTAREA|SELECT)$/.test(active.tagName)) return false;
  // The operator is working somewhere in the console (a triage row, a filter
  // pill, a sort header, the nav): rebuilding app.innerHTML here would reset
  // their focus, selection and in-progress state mid-task.
  if (active && active !== document.body && active.closest
      && active.closest('#app, header.top, .sidenav, .bottombar, .toasts')) {
    return false;
  }
  if (document.querySelector('dialog[open], #flyout:not([hidden])')) return false;
  // Panel toggles start expanded, so aria-expanded alone would always block
  // the refresh; an open details section is the real "operator is working".
  if (document.querySelector('#app details[open]')) return false;
  return true;
}
function scheduleReload() {
  if (reloadTimer) return;
  reloadTimer = setTimeout(() => {
    reloadTimer = null;
    const liveRange = s().view === 'wyrmwood'
      || ['today', '1h'].includes(s().range);
    if ((s().view === 'siem' || s().view === 'wyrmwood')
        && liveRange && canBackgroundRefresh()) load(true);
  }, 30000);                                           // keep live data fresh without rebuilding while the operator is working
}
function scheduleAlertReload() {
  if (alertTimer) return;
  alertTimer = setTimeout(() => {
    alertTimer = null;
    if (!canBackgroundRefresh()) return;
    if (s().view === 'alerts' && (s().alerts.page || 0) === 0) loadAlerts(true);
  }, 30000);
}

function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }

function dialogBase(id, opts) {
  const root = document.getElementById('dialogRoot');
  if (!root) return null;
  const existing = document.getElementById(id);
  if (existing) existing.remove();
  root.insertAdjacentHTML('beforeend', C.dialog({
    id,
    title: opts.title,
    eyebrow: opts.eyebrow || '',
    body: opts.body,
    actions: opts.actions,
  }));
  return document.getElementById(id);
}

function openPasswordDialog() {
  const d = dialogBase('oculiPasswordDialog', {
    title: 'Change password',
    eyebrow: 'Account',
    body: `<form id="passwordForm" class="dialog-form" novalidate>
      <p class="dim" style="margin-top:0">Changes apply to your Keycloak account.</p>
      <div class="form-grid">
        ${C.field({ id: 'pwCurrent', label: 'Current password', type: 'password', required: true, autocomplete: 'current-password' })}
        ${C.field({ id: 'pwNew', label: 'New password', type: 'password', required: true, autocomplete: 'new-password', help: 'At least 12 characters.' })}
        ${C.field({ id: 'pwConfirm', label: 'Confirm new password', type: 'password', required: true, autocomplete: 'new-password' })}
        ${C.field({ id: 'pwOtp', label: 'Authenticator code', type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', optional: true, help: 'Only if MFA is enabled on your account.' })}
      </div>
      <div id="pwError" class="form-error" role="alert"></div>
    </form>`,
    actions: '<button type="button" class="btn" data-dialog-close>Cancel</button><button type="button" class="btn pri" id="passwordSubmit">Change password</button>',
  });
  if (!d) return;
  C.openDialog('oculiPasswordDialog');
  const form = d.querySelector('#passwordForm');
  const btn = d.querySelector('#passwordSubmit');
  const err = d.querySelector('#pwError');
  const submit = async () => {
    if (!form || !btn) return;
    if (err) err.textContent = '';
    const current = (form.querySelector('#pwCurrent').value || '');
    const next = (form.querySelector('#pwNew').value || '');
    const confirm = (form.querySelector('#pwConfirm').value || '');
    const otp = (form.querySelector('#pwOtp').value || '').trim();
    if (!current || !next) { if (err) err.textContent = 'Current and new password are required.'; return; }
    if (next.length < 12) { if (err) err.textContent = 'New password must be at least 12 characters.'; return; }
    if (next !== confirm) { if (err) err.textContent = 'New passwords do not match.'; return; }
    btn.disabled = true; btn.textContent = 'Changing…';
    const res = await api.changePassword(current, next, confirm, otp);
    if (res.ok) {
      C.closeDialog('oculiPasswordDialog');
      C.toast('Password changed. Signing you out…', 'ok');
      try { await api.logout(); } catch (_) {}
      setTimeout(() => location.reload(), 700);
      return;
    }
    if (err) err.textContent = res.mfa_required
      ? 'Enter your authenticator code and try again.'
      : (res.status === 501 ? 'Password change is not configured on this server.'
        : res.error || 'The password change was rejected.');
    btn.disabled = false; btn.textContent = 'Change password';
    if (res.mfa_required) { const otpEl = form.querySelector('#pwOtp'); if (otpEl) otpEl.focus(); }
  };
  if (btn) btn.addEventListener('click', submit);
  if (form) form.addEventListener('submit', (e) => { e.preventDefault(); submit(); });
}

function openNameDialog({ title, label, value = '', submit = 'Save' }) {

  return new Promise((resolve) => {
    const id = 'oculiNameDialog';
    const d = dialogBase(id, {
      title,
      eyebrow: 'Save',
      body: `<label class="field"><span class="field-label">${esc(label)}</span><input id="oculiNameInput" class="search" value="${esc(value)}" autocomplete="off"></label>`,
      actions: `<button type="button" class="btn" data-dialog-close>Cancel</button><button type="button" class="btn pri" id="oculiNameSubmit">${esc(submit)}</button>`,
    });
    if (!d) { resolve(null); return; }
    C.openDialog(id);
    const input = d.querySelector('#oculiNameInput');
    const done = (result) => { C.closeDialog(id); resolve(result); };
    const submitFn = () => {
      const name = (input && input.value || '').trim();
      if (!name) { if (input) input.focus(); return; }
      done(name);
    };
    const btn = d.querySelector('#oculiNameSubmit');
    if (btn) btn.addEventListener('click', submitFn);
    if (input) input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); submitFn(); }
    });
    d.addEventListener('close', () => resolve(null), { once: true });
  });
}

function confirmDialog({ title, body, confirmLabel = 'Confirm', danger = false, eyebrow = 'Confirm' }) {
  return new Promise((resolve) => {
    const id = 'oculiConfirmDialog';
    const d = dialogBase(id, {
      title,
      eyebrow,
      body,
      actions: `<button type="button" class="btn" data-dialog-close>Cancel</button><button type="button" class="btn ${danger ? 'danger' : 'pri'}" id="oculiConfirmSubmit">${esc(confirmLabel)}</button>`,
    });
    if (!d) { resolve(false); return; }
    C.openDialog(id);
    let answer = false;
    const btn = d.querySelector('#oculiConfirmSubmit');
    if (btn) btn.addEventListener('click', () => {
      answer = true;
      C.closeDialog(id);
      resolve(true);
    });
    d.addEventListener('close', () => resolve(answer), { once: true });
  });
}

function detailGroups(ev) {
  const d = ev.data || {};
  const group = (title, rows) => [title, rows.filter(([, v]) =>
    v !== undefined && v !== null && String(v).trim() !== '')];
  const path = [fmtEndpoint(d.src_ip, d.src_port),
    fmtEndpoint(d.dest_ip, d.dest_port)].filter(Boolean).join(' → ');
  return [
    group('Connection', [
      ['Path', path],
      ['Protocol', d.proto || d.app_proto],
    ]),
    group('Detection', [
      ['Signature', d.alert && d.alert.signature],
      ['Severity', d.alert && (d.alert.severity_label || d.alert.severity)],
      ['Category', d.alert && d.alert.category],
      ['Signature ID', d.alert && d.alert.signature_id],
    ]),
    group('Detail', [
      ['DNS query', d.dns && (d.dns.query || (d.dns.queries && d.dns.queries[0] && d.dns.queries[0].rrname))],
      ['DNS response', d.dns && d.dns.rcode],
      ['HTTP method', d.http && (d.http.method || d.http.http_method)],
      ['HTTP host', d.http && d.http.hostname],
      ['HTTP status', d.http && d.http.status],
      ['TLS SNI', d.tls && d.tls.sni],
      ['TLS version', d.tls && d.tls.version],
      ['JA3', d.tls && d.tls.ja3 && d.tls.ja3.hash],
      ['Command', d.comm],
      ['Executable', d.exe],
      ['Audit key', d.key],
      ['Syscall', d.syscall],
      ['Sensor status', d.health && d.status],
      ['Capture', d.health && d.health.capture && d.health.capture.state],
    ]),
    group('Provenance', [
      ['Time', ev.timestamp ? new Date(ev.timestamp).toLocaleString(undefined,
        { dateStyle: 'medium', timeStyle: 'medium' }) : null],
      ['Event type', ev.event_type],
      ['Collector', ev.source],
      ['Host', ev.host],
      ['Sensor', ev.sensor_id],
    ]),
  ].filter(([, rows]) => rows.length);
}

function openEvent(ev) {
  const f = document.getElementById('flyout');
  if (!f) return;
  const summary = summarizeEvent(ev);
  document.getElementById('flyKicker').textContent = `${(ev.event_type || 'Event')} event`;
  document.getElementById('flyTitle').textContent = summary || 'Event';
  const groups = detailGroups(ev);
  const fields = flattenEventData(ev, 70);
  const d = ev.data || {};
  // Exact field filters, not free text: an IP is a value, not a keyword.
  const hunt = (field, value, label) => `<a class="btn" href="#/hunting?hf=${encodeURIComponent(JSON.stringify([{ field, op: 'eq', value }]))}" data-close-modal>${label}</a>`;
  const actions = [];
  if (ev.host) actions.push(`<a class="btn" href="#/events?host=${encodeURIComponent(ev.host)}" data-close-modal>Filter events by host</a>`);
  if (d.src_ip) actions.push(hunt('data.src_ip', d.src_ip, 'Hunt source IP'));
  if (d.dest_ip) actions.push(hunt('data.dest_ip', d.dest_ip, 'Hunt destination IP'));
  actions.push('<button class="btn" type="button" data-copy-json>Copy JSON</button>');
  const body = document.getElementById('flyBody');
  const when = ev.timestamp ? new Date(ev.timestamp).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' }) : 'time not reported';
  body.innerHTML = `<div class="detail-meta">${esc(when)} · ${esc(ev.source || 'unknown collector')} · ${esc(ev.host || 'unknown host')}</div>
    <div class="detail-actions">${actions.join('')}</div>
    ${groups.map(([title, rows]) => `<section class="detail-group"><h4>${esc(title)}</h4><div class="detail-grid">${rows.map(([k, v]) => `<div><span>${esc(k)}</span><b>${esc(String(v))}</b></div>`).join('')}</div></section>`).join('')}
    <details class="detail-raw"><summary>All normalized fields and raw JSON</summary>
      <div class="detail-fields">${fields.map(([k, v]) => `<div><span class="mono">${esc(k)}</span><b>${esc(v)}</b></div>`).join('')}</div>
      <pre>${esc(JSON.stringify(ev, null, 2))}</pre>
    </details>`;
  applyRoleGates(body);
  const copy = body.querySelector('[data-copy-json]');
  if (copy) copy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(ev, null, 2));
      C.toast('Event JSON copied to clipboard.', 'ok');
    } catch (_) {
      C.toast('Clipboard access was denied.', 'warn');
    }
  });
  applyRoleGates(body);
  body.querySelectorAll('[data-close-modal]').forEach((a) => {
    a.addEventListener('click', () => { f.hidden = true; });
  });
  f.hidden = false;
}

function openAlert(ev) {
  const f = document.getElementById('flyout');
  const d = ev.data || {}; const al = d.alert || {};
  document.getElementById('flyKicker').textContent = 'Alert triage';
  document.getElementById('flyTitle').textContent = (al.severity_label || 'alert') + ' · ' + (al.signature || 'alert');
  const body = document.getElementById('flyBody');
  const opt = (v) => `<option value="${v}"${(ev.ack_status || 'open') === v ? ' selected' : ''}>${v}</option>`;
  const reasonOpts = CLOSE_REASONS.map(([v, l]) => `<option value="${v}"${ev.ack_reason === v ? ' selected' : ''}>${l}</option>`).join('');
  const when = ev.timestamp ? new Date(ev.timestamp).toLocaleString() : '—';
  const path = [d.src_ip, d.dest_ip].filter(Boolean).join(' → ');
  const actions = [];
  if (ev.host) actions.push(`<a class="btn" href="#/events?host=${encodeURIComponent(ev.host)}" data-close-modal>Filter host events</a>`);
  if (al.signature) actions.push(`<a class="btn" href="#/hunting?type=alert&q=${encodeURIComponent(al.signature)}" data-close-modal>Hunt signature</a>`);
  body.innerHTML = `<div class="detail-meta">${C.severityBadge(al.severity_label || 'INFO')} ${esc(when)} · ${esc(ev.host || 'unknown host')}${path ? ' · ' + esc(path) : ''}</div>
    <div class="detail-actions">${actions.join('')}</div>
    <div class="caseform triage" data-requires-scope="alert_ack">
      <div class="cfrow">
        <label>Status<select id="alertStatus" class="sel">${opt('open')}${opt('ack')}${opt('closed')}</select></label>
        <label>Assignee<input id="alertAssignee" class="search" value="${esc(ev.ack_assignee || '')}" placeholder="analyst"></label>
        <label>Close reason<select id="alertReason" class="sel"><option value="">not set</option>${reasonOpts}</select></label>
      </div>
      <label class="cfnote">Note<textarea id="alertNote" class="search" rows="3" placeholder="Investigation note">${esc(ev.ack_note || '')}</textarea></label>
      <div class="cfactions"><button class="btn pri" id="alertSave" type="button">Save triage</button><span id="alertMsg" class="loginerr"></span></div>
    </div>
    <details class="detail-raw"><summary>Raw alert JSON</summary><pre>${esc(JSON.stringify(ev, null, 2))}</pre></details>`;
  body.querySelectorAll('[data-close-modal]').forEach((a) => a.addEventListener('click', () => { f.hidden = true; }));
  f.hidden = false;
  applyRoleGates(body);
  document.getElementById('alertSave').addEventListener('click', async () => {
    const status = document.getElementById('alertStatus').value;
    const payload = {
      status,
      assignee: document.getElementById('alertAssignee').value.trim(),
      note: document.getElementById('alertNote').value,
    };
    const reason = (document.getElementById('alertReason') || {}).value || '';
    if (status === 'closed' && !reason) {
      const m = document.getElementById('alertMsg');
      if (m) m.textContent = 'Choose a close reason first.';
      return;
    }
    if (status === 'closed') payload.reason = reason;
    const r = await api.updateAlert(ev._eid, payload);
    if (r) {
      ev.ack_status = r.status; ev.ack_assignee = r.assignee; ev.ack_note = r.note;
      ev.ack_reason = r.reason;
      f.hidden = true;
      C.toast('Alert triage saved.', 'ok');
      loadAlerts();
    } else {
      const m = document.getElementById('alertMsg');
      if (m) m.textContent = 'Not permitted or failed';
    }
  });
}

function openNetworkNode(n) {
  const modal = document.getElementById('flyout');
  if (!modal) return;
  const kind = ({ endpoint: 'Endpoint', service: 'Service',
    cloud: 'Internet / cloud', alert: 'Alert source', center: 'Monitored network' })[n.kind] || n.kind;
  document.getElementById('flyKicker').textContent = 'Network topology';
  document.getElementById('flyTitle').textContent = n.label || n.value || 'Network entity';
  const hits = (s().network && s().network.alerts && s().network.alerts.hits) || [];
  const related = hits.filter((ev) => {
    const d = ev.data || {};
    return d.src_ip === n.value || d.dest_ip === n.value;
  }).slice(0, 4);
  const body = document.getElementById('flyBody');
  const value = String(n.value || '');
  const rows = [
    ['Kind', kind],
    ['Value', value],
    ['Observed events', n.count],
    ['Context', n.sub || '—'],
  ];
  body.innerHTML = `<div class="detail-meta">${esc(kind)} · ${esc(n.count)} events in the selected window</div>
    <div class="detail-actions">
      <a class="btn" href="#/events?q=${encodeURIComponent(value)}" data-close-modal>Filter events</a>
      <a class="btn" href="#/hunting?q=${encodeURIComponent(value)}" data-close-modal>Hunt entity</a>
      <button class="btn" type="button" data-copy-network>Copy value</button>
    </div>
    <div class="detail-grid">${rows.map(([k, v]) => `<div><span>${esc(k)}</span><b>${esc(v)}</b></div>`).join('')}</div>
    ${related.length ? `<div class="detail-section"><h4>Related alerts</h4>${related.map((ev) => {
      const a = (ev.data || {}).alert || {};
      return `<div class="net-related"><span>${C.severityBadge(a.severity_label || 'INFO')}</span><b>${esc(a.signature || 'Network alert')}</b></div>`;
    }).join('')}</div>` : ''}`;
  const copy = body.querySelector('[data-copy-network]');
  if (copy) copy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(value);
      C.toast('Network entity copied.', 'ok');
    } catch (_) {
      C.toast('Clipboard access was denied.', 'warn');
    }
  });
  body.querySelectorAll('[data-close-modal]').forEach((a) => a.addEventListener('click', () => { modal.hidden = true; }));
  modal.hidden = false;
}

function openDeviceDetail(dataset) {
  const modal = document.getElementById('flyout');
  if (!modal) return;
  const mac = dataset.deviceMac || '';
  const ip = dataset.deviceIp || '';
  const host = dataset.deviceHost || '';
  document.getElementById('flyKicker').textContent = 'Observed device';
  document.getElementById('flyTitle').textContent = host || ip || mac || 'Device';
  const target = ip || mac;
  const currentLabel = ((s().deviceLabels || {})[mac.toLowerCase()]) || null;
  const facts = [
    ['MAC', mac], ['IP', ip], ['Hostname', host],
    ['Kind', dataset.deviceKind], ['Vendor', dataset.deviceVendor],
    ['SSID', dataset.deviceSsid], ['Interface', dataset.deviceIface],
    ['State', dataset.deviceState], ['Last seen', dataset.deviceLast],
  ];
  const body = document.getElementById('flyBody');
  body.innerHTML = `<div class="detail-meta">Merged from Oculi collectors</div>
    <div class="detail-actions">
      ${target ? `<a class="btn" href="#/events?q=${encodeURIComponent(target)}" data-close-modal>Filter events</a>
      <a class="btn" href="#/alerts?q=${encodeURIComponent(target)}" data-close-modal>Open alerts</a>
      <a class="btn" href="#/hunting?q=${encodeURIComponent(target)}" data-close-modal>Hunt</a>` : ''}
      ${mac ? '<button class="btn" type="button" data-copy-device>Copy MAC</button>' : ''}
    </div>
    <div class="detail-grid">${facts.map(([k, v]) => `<div><span>${esc(k)}</span><b>${esc(v || '—')}</b></div>`).join('')}</div>
    <div id="deviceActions" class="detail-section"></div>
    <div class="detail-section"><h4>Device label</h4>
      <form id="deviceLabelForm" class="caseform" data-requires-scope="admin">
        <div class="cfrow">
          <label>Label<input id="deviceLabelText" class="search" maxlength="64" value="${esc((currentLabel && currentLabel.label) || '')}" placeholder="e.g. living-room TV"></label>
          <label class="fldrow"><input type="checkbox" id="deviceAllow"${currentLabel && currentLabel.allow ? ' checked' : ''}> Allowlisted</label>
        </div>
        <div class="cfactions"><button class="btn pri" type="submit">Save label</button><button class="btn" type="button" id="deviceLabelClear">Clear</button><span id="deviceLabelMsg" class="loginerr"></span></div>
      </form>
    </div>`;
  const copy = body.querySelector('[data-copy-device]');
  if (copy) copy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(mac);
      C.toast('MAC copied.', 'ok');
    } catch (_) {
      C.toast('Clipboard access was denied.', 'warn');
    }
  });
  body.querySelectorAll('[data-close-modal]').forEach((a) => a.addEventListener('click', () => { modal.hidden = true; }));
  applyRoleGates(body);
  modal.hidden = false;
  const labelForm = document.getElementById('deviceLabelForm');
  if (labelForm && mac) {
    labelForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const label = (document.getElementById('deviceLabelText').value || '').trim();
      const allow = document.getElementById('deviceAllow').checked;
      const res = await api.setDeviceLabel(mac, { label, allow });
      const msg = document.getElementById('deviceLabelMsg');
      if (!res.ok) { if (msg) msg.textContent = res.error || 'Could not save.'; return; }
      const next = { ...(s().deviceLabels || {}) };
      const key = mac.toLowerCase();
      if (res.data && res.data.label) next[key] = res.data.label; else delete next[key];
      store.set({ deviceLabels: next });
      C.toast('Device label saved.', 'ok');
    });
    document.getElementById('deviceLabelClear').addEventListener('click', async () => {
      const res = await api.removeDeviceLabel(mac);
      if (!res.ok) return;
      const next = { ...(s().deviceLabels || {}) };
      delete next[mac.toLowerCase()];
      store.set({ deviceLabels: next });
      C.toast('Device label cleared.', 'ok');
    });
  }
  (async () => {
    const box = document.getElementById('deviceActions');
    if (!box) return;
    const res = await api.wyrmActionCapabilities();
    const caps = (res.ok && res.data && Array.isArray(res.data.capabilities))
      ? res.data.capabilities : [];
    if (!caps.length) {
      box.innerHTML = `<h4>Enforce</h4><div class="mnote">${esc((res.data && res.data.error) || 'Device enforcement is not available in this Wyrmwood build.')}</div>`;
      return;
    }
    const target = ip || mac;
    const labels = { block: 'Block', unblock: 'Unblock', deauth: 'Kick Wi-Fi', quarantine: 'Quarantine' };
    box.innerHTML = `<h4>Enforce</h4>
      <div class="detail-actions">${caps.map((kind) => `<button class="btn${kind === 'block' ? ' danger' : ''}" type="button" data-device-action="${esc(kind)}" data-requires="admin"${target ? '' : ' disabled'}>${esc(labels[kind] || kind)}</button>`).join('')}</div>
      <div class="mnote">Actions run on the network-edge enforcer with a TTL, are audited and can be undone. Oculi itself never blocks or kicks anything.</div>`;
    applyRoleGates(box);
    box.querySelectorAll('[data-device-action]').forEach((button) => {
      button.addEventListener('click', async () => {
        const kind = button.dataset.deviceAction;
        const confirmed = await confirmDialog({
          title: `${labels[kind] || kind} ${target}?`,
          eyebrow: 'Enforcement',
          body: `<p>The enforcer will act on <b>${esc(target)}</b> for 15 minutes and record the result.</p>`,
          confirmLabel: labels[kind] || kind,
          danger: kind === 'block',
        });
        if (!confirmed) return;
        button.disabled = true;
        const result = await api.startDeviceAction(kind, {
          target, mac, ttl_s: 900, reason: 'admin action from device view',
        });
        button.disabled = false;
        if (!result.ok) { C.toast(result.error || 'The action failed.', 'bad', 9000); return; }
        const data = result.data || {};
        const steps = (data.steps || [])
          .map((x) => `${x.step}: ${x.ok ? 'ok' : 'failed'}${x.detail ? ' (' + x.detail + ')' : ''}`)
          .join('; ');
        const partial = (data.steps || []).some((x) => !x.ok);
        C.toast(`Action ${data.action_id || ''} ${data.state || 'submitted'}${steps ? ' · ' + steps : ''}${data.expires_at ? ' · expires ' + data.expires_at : ''}.`, partial ? 'warn' : 'ok', 12000);
      });
    });
  })();
}

function exportDeviceCsv(scope) {
  const root = scope ? document.querySelector(`[data-device-panel="${scope}"]`) : null;
  const rows = [...(root || document).querySelectorAll('tbody tr[data-device]')];
  if (!rows.length) { C.toast('No devices to export.', 'warn'); return; }
  const fields = ['mac', 'ip', 'host', 'kind', 'vendor', 'ssid', 'iface', 'state', 'last'];
  const key = (f) => 'device' + f[0].toUpperCase() + f.slice(1);
  const cell = (value) => {
    let s = String(value || '');
    // Neutralise spreadsheet formulas even when preceded by whitespace/control
    // characters, so a crafted SSID/hostname cannot execute in a spreadsheet.
    if (/^[\s\x00-\x1f]*[=+\-@]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  };
  const lines = [fields.join(',')]
    .concat(rows.map((r) => fields.map((f) => cell(r.dataset[key(f)])).join(',')));
  const url = URL.createObjectURL(new Blob([lines.join('\n')], { type: 'text/csv' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = scope ? `devices-${scope}.csv` : 'devices.csv';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

function openNetworkPair(p) {
  const modal = document.getElementById('flyout');
  if (!modal) return;
  const when = p.last ? new Date(p.last).toLocaleString() : '—';
  document.getElementById('flyKicker').textContent = 'Observed network flow';
  document.getElementById('flyTitle').textContent = `${p.src} → ${p.dst}`;
  const body = document.getElementById('flyBody');
  const rows = [
    ['Source', p.src || '—'],
    ['Destination', p.dst || '—'],
    ['Service', p.service || '—'],
    ['Application', p.app || '—'],
    ['Sampled events', p.count || '0'],
    ['Share of sample', `${p.share || 0}%`],
    ['Last seen', when],
  ];
  if (p.detail) rows.push([p.app === 'dns' ? 'Query name' : 'Observed name', p.detail]);
  body.innerHTML = `<div class="detail-meta">${esc(p.count || '0')} events in the network sample · ${esc(p.share || '0')}% of sampled traffic</div>
    <div class="detail-actions">
      <a class="btn" href="#/events?q=${encodeURIComponent(p.src || '')}" data-close-modal>Filter source events</a>
      <a class="btn" href="#/hunting?q=${encodeURIComponent(p.dst || '')}" data-close-modal>Hunt destination</a>
      <button class="btn" type="button" data-copy-flow>Copy flow</button>
    </div>
    <div class="detail-grid">${rows.map(([k, v]) => `<div><span>${esc(k)}</span><b>${esc(v)}</b></div>`).join('')}</div>
    <div class="detail-section"><h4>Direction</h4><p>Arrow points from the observed source to the observed destination. DNS responses are normalized back to the query direction, so resolver replies do not appear as server-originated traffic.</p></div>`;
  const copy = body.querySelector('[data-copy-flow]');
  if (copy) copy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(`${p.src} → ${p.dst} · ${p.service} · ${p.count} events`);
      C.toast('Flow copied.', 'ok');
    } catch (_) {
      C.toast('Clipboard access was denied.', 'warn');
    }
  });
  body.querySelectorAll('[data-close-modal]').forEach((a) => a.addEventListener('click', () => { modal.hidden = true; }));
  modal.hidden = false;
}

function openFinding(f, report) {

  const modal = document.getElementById('flyout');
  if (!modal || !f) return;
  document.getElementById('flyKicker').textContent = 'Finding detail';
  document.getElementById('flyTitle').textContent = f.title || 'Finding';
  const toolKey = String(f.id || '').split('-')[0] || '';
  const tool = ({ TW: 'tokenwatch', PW: 'pipewatch', VS: 'vsac',
    ML: 'molt', OC: 'oculi' })[toolKey] || toolKey || 'report';
  const location = String(f.location || '');
  const rows = [
    ['Finding ID', f.id || '—'],
    ['Tool', tool],
    ['Category', f.category || '—'],
    ['Location', location || '—'],
    ['Package', f.package || f.dependency || '—'],
    ['Version', f.version || '—'],
    ['License', f.license || '—'],
    ['PURL', f.purl || '—'],
    ['Scored', f.non_scored === true ? 'no — coverage gap' : 'yes'],
    ['Report', report ? (report.repo || report.name || 'loaded report') : '—'],
  ];
  const actions = [];
  if (/^https?:\/\//i.test(location)) {
    actions.push(`<a class="btn" href="${esc(location)}" target="_blank" rel="noreferrer noopener">Open location</a>`);
  }
  actions.push('<button class="btn" type="button" data-copy-finding>Copy JSON</button>');
  const description = f.description || f.details || f.message || '';
  const remediation = f.remediation || f.fix || '';
  const body = document.getElementById('flyBody');
  body.innerHTML = `<div class="detail-meta">${C.severityBadge(f.severity || 'INFO')} ${esc(f.id || '')} · ${esc(report ? (report.repo || report.name || '') : '')}</div>
    <div class="detail-actions">${actions.join('')}</div>
    <div class="detail-grid">${rows.map(([k, v]) => `<div><span>${esc(k)}</span><b>${esc(v)}</b></div>`).join('')}</div>
    ${description ? `<div class="detail-section"><h4>Description</h4><p>${esc(description)}</p></div>` : ''}
    ${remediation ? `<div class="detail-section"><h4>Remediation</h4><p>${esc(remediation)}</p></div>` : ''}
    <details class="detail-raw"><summary>Raw finding JSON</summary><pre>${esc(JSON.stringify(f, null, 2))}</pre></details>`;
  const copy = body.querySelector('[data-copy-finding]');
  if (copy) copy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(f, null, 2));
      C.toast('Finding JSON copied to clipboard.', 'ok');
    } catch (_) {
      C.toast('Clipboard access was denied.', 'warn');
    }
  });
  modal.hidden = false;
}

function parseCaseTime(value) {
  const raw = String(value || '');
  const normalized = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(raw)
    ? raw.replace(' ', 'T') + 'Z' : raw;
  return new Date(normalized);
}

function caseObjectDateInput(value) {
  if (!value) return '';
  const date = parseCaseTime(value);
  if (!Number.isFinite(date.getTime())) return '';
  const pad = (n) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function caseObjectDateIso(value) {
  if (!value) return '';
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toISOString() : '';
}

function parseAlertIds(text) {
  const ids = [];
  for (const part of String(text || '').split(/[\s,]+/)) {
    const id = part.trim();
    if (id && !ids.includes(id)) ids.push(id);
  }
  return ids;
}

function parseObservables(text) {
  const items = [];
  for (const line of String(text || '').split('\n')) {
    const raw = line.trim();
    if (!raw) continue;
    const match = raw.match(/^([a-zA-Z0-9_.-]+)\s*[:=]\s*(.+)$/);
    if (!match) continue;
    items.push({ type: match[1].slice(0, 64), value: match[2].trim().slice(0, 500) });
  }
  return items;
}

function edgeObservables(group) {
  const value = String(group.entity || '').trim();
  if (!value || value === 'edge') return [];
  let type = 'text';
  if (/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(value)) type = 'mac';
  else if (/^(\d{1,3}\.){3}\d{1,3}$/.test(value)) type = 'ip';
  else if (/^[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,}$/i.test(value)) type = 'ipv6';
  else if (group.kind === 'WIDS' || group.kind === 'RF') type = 'ssid';
  return [{ type, value, source: 'wyrmwood' }];
}

function caseStatusClass(status) {
  if (status === 'resolved' || status === 'closed') return 'closed';
  if (status === 'acknowledged' || status === 'investigating') return 'ack';
  return 'open';
}

function caseActivityText(entry) {
  const detail = entry.detail || {};
  if (entry.action === 'case.create') return 'created the case';
  if (entry.action === 'case.update') {
    const keys = Object.keys(detail.changes || {});
    return keys.length ? `updated ${keys.join(', ')}` : 'updated the case';
  }
  if (entry.action === 'case.observable') {
    return `added ${detail.type || 'observable'} ${detail.value || ''}`.trim();
  }
  if (entry.action === 'case.backfill') return 'created by legacy backfill';
  return String(entry.action || 'activity').replace(/[._]/g, ' ');
}

async function openNewCaseDialog() {
  const dialog = C.openDialog('caseNewDialog');
  if (!dialog) return;
  const form = dialog.querySelector('#caseNewForm');
  if (!form || form._wired) return;
  form._wired = true;
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const submit = dialog.querySelector('#caseNewSubmit');
    const title = (dialog.querySelector('#caseNewTitle').value || '').trim();
    if (!title) { C.toast('A case title is required.', 'warn'); return; }
    if (submit) submit.disabled = true;
    const payload = {
      title,
      severity: dialog.querySelector('#caseNewSeverity').value || null,
      assignee: dialog.querySelector('#caseNewAssignee').value.trim() || null,
      category: dialog.querySelector('#caseNewCategory').value.trim() || null,
      summary: dialog.querySelector('#caseNewSummary').value.trim() || null,
      sla_due_at: caseObjectDateIso(dialog.querySelector('#caseNewSla').value) || null,
      alert_ids: parseAlertIds(dialog.querySelector('#caseNewAlerts').value),
      observables: parseObservables(dialog.querySelector('#caseNewObservables').value),
    };
    const res = await api.v1CaseCreate(payload);
    if (submit) submit.disabled = false;
    if (!res.ok) { C.toast(res.error || 'The case could not be created.', 'bad'); return; }
    C.closeDialog('caseNewDialog');
    form.reset();
    C.toast('Case created.', 'ok');
    if (s().view === 'cases') load();
    openFirstClassCase(res.data.id, true);
  });
}

async function openFirstClassCase(id, force = false) {
  const flyout = document.getElementById('flyout');
  if (!flyout) return;
  let item = (s().caseObjects || []).find((c) => c.id === id);
  // List rows carry counts only; the detail arrays require the full record.
  if (force || !item || !Array.isArray(item.alerts)
      || !Array.isArray(item.observables)) {
    const fetched = await api.v1CaseGet(id);
    if (!fetched.ok || !fetched.data) {
      C.toast(fetched.error || 'The case could not be loaded.', 'bad');
      return;
    }
    item = fetched.data;
  }
  const statuses = ['open', 'acknowledged', 'investigating', 'resolved', 'closed'];
  const severity = item.severity || '';
  document.getElementById('flyKicker').textContent = 'Case investigation';
  document.getElementById('flyTitle').textContent = item.title || 'Case';
  const alerts = (item.alerts || []).map((a) => `<tr>
      <td class="mono">${esc(a.alert_id)}</td>
      <td><span class="cst st-${a.role === 'primary' ? 'ack' : 'open'}">${esc(a.role || 'primary')}</span></td>
      <td class="dim">${esc(a.added_by || '—')}</td>
      <td class="dim">${esc(a.added_at ? parseCaseTime(a.added_at).toLocaleString() : '—')}</td>
    </tr>`).join('') || '<tr><td colspan="4" class="empty">No linked alerts yet.</td></tr>';
  const observables = (item.observables || []).map((o) => `<tr>
      <td>${esc(o.type)}</td>
      <td class="mono">${esc(o.value)}</td>
      <td class="dim">${esc(o.source || '—')}</td>
      <td class="dim">${esc(o.confidence ?? '—')}</td>
      <td class="dim">${esc(o.last_seen ? parseCaseTime(o.last_seen).toLocaleString() : '—')}</td>
    </tr>`).join('') || '<tr><td colspan="5" class="empty">No observables yet.</td></tr>';
  const activity = (item.activity || []).slice(-40).reverse().map((a) => `<li>
      <span class="dim">${esc(a.ts ? parseCaseTime(a.ts).toLocaleString() : '')}</span>
      <b>${esc(a.actor || 'system')}</b> ${esc(caseActivityText(a))}
    </li>`).join('');
  const body = document.getElementById('flyBody');
  body.innerHTML = `<div class="detail-meta">${C.severityBadge(severity || 'INFO')}
      <span class="cst st-${caseStatusClass(item.status)}">${esc(String(item.status || 'open'))}</span>
      ${esc(String(item.alert_count ?? 0))} linked alerts · ${esc(String(item.observable_count ?? 0))} observables
      ${item.sla_due_at ? ` · SLA ${esc(parseCaseTime(item.sla_due_at).toLocaleString())}` : ''}</div>
    <form id="caseObjectForm" class="caseform">
      <label>Title<input id="caseObjectTitle" class="search" value="${esc(item.title || '')}"></label>
      <div class="cfrow">
        <label>Status<select id="caseObjectStatus" class="sel">${statuses.map((s) => `<option value="${s}"${(item.status || 'open') === s ? ' selected' : ''}>${s}</option>`).join('')}</select></label>
        <label>Assignee<input id="caseObjectAssignee" class="search" value="${esc(item.assignee || '')}" placeholder="analyst"></label>
      </div>
      <div class="cfrow">
        <label>Severity<select id="caseObjectSeverity" class="sel"><option value="">Unset</option>${['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map((s) => `<option value="${s}"${severity === s ? ' selected' : ''}>${s}</option>`).join('')}</select></label>
        <label>Category<input id="caseObjectCategory" class="search" value="${esc(item.category || '')}" placeholder="credential-access"></label>
      </div>
      <div class="cfrow">
        <label>SLA due<input id="caseObjectSla" class="search" type="datetime-local" value="${esc(caseObjectDateInput(item.sla_due_at))}"></label>
      </div>
      <label class="cfnote">Summary<textarea id="caseObjectSummary" class="search" rows="3">${esc(item.summary || '')}</textarea></label>
      <div class="cfactions"><button class="btn pri" type="submit" id="caseObjectSave">Save case</button><span id="caseObjectMsg" class="loginerr"></span></div>
    </form>
    <div class="detail-section"><h4>Linked alerts</h4>
      <table class="edgetable"><thead><tr><th>Alert id</th><th>Role</th><th>Linked by</th><th>Linked at</th></tr></thead><tbody>${alerts}</tbody></table>
      <div class="mnote">Alert ids refer to stored alert events. Open the alert queue or hunt the signature to inspect the underlying event.</div>
    </div>
    <div class="detail-section"><h4>Observables</h4>
      <table class="edgetable"><thead><tr><th>Type</th><th>Value</th><th>Source</th><th>Confidence</th><th>Last seen</th></tr></thead><tbody>${observables}</tbody></table>
      <form id="caseObjectObsForm" class="caseform">
        <div class="cfrow">
          <label>Type<input id="caseObjectObsType" class="search" placeholder="ip, user, domain"></label>
          <label>Value<input id="caseObjectObsValue" class="search" placeholder="192.0.2.10"></label>
          <label>Source<input id="caseObjectObsSource" class="search" placeholder="dns"></label>
        </div>
        <div class="cfactions"><button class="btn" type="submit">Add observable</button><span id="caseObjectObsMsg" class="loginerr"></span></div>
      </form>
    </div>
    <div class="detail-section"><h4>Activity</h4>
      <ul class="case-activity">${activity || '<li class="dim">No activity recorded.</li>'}</ul>
    </div>`;
  flyout.hidden = false;
  const form = document.getElementById('caseObjectForm');
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const msg = document.getElementById('caseObjectMsg');
    const save = document.getElementById('caseObjectSave');
    if (save) save.disabled = true;
    const res = await api.v1CaseUpdate(item.id, {
      title: document.getElementById('caseObjectTitle').value.trim(),
      status: document.getElementById('caseObjectStatus').value,
      assignee: document.getElementById('caseObjectAssignee').value.trim(),
      severity: document.getElementById('caseObjectSeverity').value || null,
      category: document.getElementById('caseObjectCategory').value.trim(),
      sla_due_at: caseObjectDateIso(document.getElementById('caseObjectSla').value),
      summary: document.getElementById('caseObjectSummary').value,
    });
    if (save) save.disabled = false;
    if (!res.ok) { if (msg) msg.textContent = res.error || 'Save failed'; return; }
    C.toast('Case updated.', 'ok');
    flyout.hidden = true;
    if (s().view === 'cases') load();
  });
  const obsForm = document.getElementById('caseObjectObsForm');
  obsForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const msg = document.getElementById('caseObjectObsMsg');
    const type = document.getElementById('caseObjectObsType').value.trim();
    const value = document.getElementById('caseObjectObsValue').value.trim();
    if (!type || !value) { if (msg) msg.textContent = 'Type and value are required'; return; }
    const res = await api.v1CaseObservable(item.id, {
      type, value,
      source: document.getElementById('caseObjectObsSource').value.trim() || null,
    });
    if (!res.ok) { if (msg) msg.textContent = res.error || 'Add failed'; return; }
    C.toast('Observable added.', 'ok');
    await openFirstClassCase(item.id, true);
    if (s().view === 'cases') load();
  });
}

async function ackEdgeGroup(group) {
  if (!group || !Array.isArray(group.openEids) || !group.openEids.length) {
    C.toast('All alerts in this group are already acknowledged.', 'info');
    return;
  }
  const res = await api.v1AlertAck(group.openEids, { status: 'ack' });
  if (!res.ok) { C.toast(res.error || 'Acknowledge failed.', 'bad'); return; }
  C.toast(`Acknowledged ${res.data.updated} alert(s).`, 'ok');
  wyrmCache = null; wyrmAt = 0;
  const wyrm = await loadWyrmwood(true);
  store.set({ wyrm: wyrm || { error: 'Wyrmwood is not connected' } });
  if (s().view === 'alerts') loadAlerts();
}

async function createCaseFromEdgeGroup(group) {
  if (!group || !Array.isArray(group.eids) || !group.eids.length) {
    C.toast('This group has no alert ids to link.', 'warn');
    return;
  }
  const payload = {
    title: group.signature || 'Edge alert group',
    summary: `${group.count} ${group.kind} alert(s) on ${group.entity}${group.sensor ? ` from ${group.sensor}` : ''}.`,
    severity: group.severity,
    category: group.category || null,
    alert_ids: group.eids.map((eid) => ({ id: String(eid), role: 'primary' })),
    observables: edgeObservables(group),
  };
  const res = await api.v1CaseCreate(payload);
  if (!res.ok) { C.toast(res.error || 'The case could not be created.', 'bad'); return; }
  C.toast('Case created from the edge alert group.', 'ok');
  wyrmCache = null; wyrmAt = 0;
  const wyrm = await loadWyrmwood(true);
  store.set({ wyrm: wyrm || { error: 'Wyrmwood is not connected' } });
  openFirstClassCase(res.data.id, true);
}

async function openCaseById(id) {
  let target = (s().cases || []).find((c) => c.id === id);
  if (!target) target = (await api.cases(0)).find((c) => c.id === id);
  if (target) openCase(target);
}

function openCase(g) {
  const f = document.getElementById('flyout');
  document.getElementById('flyKicker').textContent = 'Case investigation';
  document.getElementById('flyTitle').textContent = g.title + ' · ' + g.host + ' (' + g.count + ')';
  const body = document.getElementById('flyBody');
  const members = (g.members || []).map((m) => `${m.timestamp || ''}  ${m.signature}  ${m.src} -> ${m.dst} ${m.proto || ''}${m.rule ? '  [' + m.rule + ']' : ''}`).join('\n') || 'no members';
  const opt = (v) => `<option value="${v}"${(g.status || 'open') === v ? ' selected' : ''}>${v}</option>`;
  const others = (s().cases || []).filter((c) => c.id !== g.id && c.status !== 'closed');
  const mergeOptions = others.map((c) => `<option value="${esc(c.id)}">${esc(c.title)} · ${esc(c.host)} (${esc(c.id)})</option>`).join('');
  const renderAttachments = (rows) => {
    const box = document.getElementById('caseAttachments');
    if (!box) return;
    box.textContent = '';
    if (!rows.length) { box.textContent = 'No attachments yet.'; return; }
    const list = document.createElement('div');
    rows.forEach((a) => {
      const row = document.createElement('div');
      row.className = 'dim';
      const link = document.createElement('a');
      link.href = api.caseAttachmentUrl(g.id, a.id);
      link.download = a.filename || 'attachment';
      link.textContent = a.filename || 'attachment';
      row.appendChild(link);
      row.appendChild(document.createTextNode(
        ` (${a.size || 0} bytes)${a.note ? ' — ' + a.note : ''}`));
      list.appendChild(row);
    });
    box.appendChild(list);
  };
  body.innerHTML = `<div class="caseform" data-requires-scope="case_edit">
    <div class="cfrow">
      <label>Status<select id="caseStatus" class="sel">${opt('open')}${opt('ack')}${opt('closed')}</select></label>
      <label>Assignee<input id="caseAssignee" class="search" value="${esc(g.assignee || '')}" placeholder="analyst"></label>
      <label>Due<input type="date" id="caseDue" class="sel" value="${esc((g.due || '').slice(0, 10))}"></label>
    </div>
    <div class="cfrow">
      <label>Severity<select id="caseSeverity" class="sel">${['','CRITICAL','HIGH','MEDIUM','LOW','INFO'].map((v) => `<option value="${v}"${(g.case_severity || g.severity || '') === v ? ' selected' : ''}>${v || 'Use alert severity'}</option>`).join('')}</select></label>
      <label>Category<input id="caseCategory" class="search" value="${esc(g.category || '')}" placeholder="phishing, malware, policy"></label>
    </div>
    <label class="cfnote">Note<textarea id="caseNote" class="search" rows="3">${esc(g.note || '')}</textarea></label>
    <div class="cfactions"><button class="btn pri" id="caseSave">Save</button><button class="btn" id="caseExport" data-allow-any-role>Export JSON</button><span id="caseMsg" class="loginerr"></span></div>
    <div class="cftl">${esc(members)}</div>
    <div class="cfnote"><b>Comments</b><div id="caseComments">loading…</div></div>
    <label class="cfnote">Comment<textarea id="caseComment" class="search" rows="2" placeholder="Investigation note"></textarea></label>
    <div class="cfactions"><button class="btn" id="caseCommentAdd">Add comment</button><span id="caseCommentMsg" class="loginerr"></span></div>
    <div class="cfnote"><b>Evidence</b><div id="caseEvidence">loading…</div></div>
    <div class="cfrow">
      <label>Kind<select id="caseEvidenceKind" class="sel"><option>link</option><option>hash</option><option>path</option><option>text</option></select></label>
      <label>Value<input id="caseEvidenceValue" class="search" placeholder="URL, hash, path or note"></label>
    </div>
    <div class="cfactions"><button class="btn" id="caseEvidenceAdd">Add evidence</button><span id="caseEvidenceMsg" class="loginerr"></span></div>
    <div class="cfnote"><b>Attachments</b><div id="caseAttachments">loading…</div></div>
    <div class="cfrow"><label>File<input type="file" id="caseAttachmentFile" class="sel"></label></div>
    <div class="cfactions"><button class="btn" id="caseAttachmentAdd">Upload attachment</button><span id="caseAttachmentMsg" class="loginerr"></span></div>
    <div class="cfnote"><b>Host timeline</b><div id="caseTimeline">loading…</div></div>
    <div class="cfnote"><b>Entity graph</b><div id="caseGraph"></div></div>
    <div class="cfnote"><b>Activity</b><div id="caseActivity">loading…</div></div>
    <div class="cfnote"><b>Related cases</b><div id="caseRelated">loading…</div></div>
    ${others.length ? `<div class="cfrow"><label>Merge into<select id="caseMergeTarget" class="sel">${mergeOptions}</select></label></div>
    <div class="cfactions"><button class="btn" id="caseMerge">Merge this case</button><span id="caseMergeMsg" class="loginerr"></span></div>` : ''}
  </div>`;
  applyRoleGates(body);
  f.hidden = false;
  (async () => {
    const detail = await api.caseDetail(g.id);
    const box = document.getElementById('caseComments');
    if (!box) return;
    box.textContent = '';
    const rows = (detail && detail.comments) || [];
    if (!rows.length) { box.textContent = 'No comments yet.'; }
    else {
      const list = document.createElement('div');
      rows.forEach((c) => {
        const row = document.createElement('div');
        row.className = 'dim';
        row.style.whiteSpace = 'pre-wrap';
        row.textContent = `${c.ts || ''} ${c.actor || ''}: ${c.body || ''}`;
        list.appendChild(row);
      });
      box.appendChild(list);
    }
    renderAttachments((detail && detail.attachments) || []);
    const actbox = document.getElementById('caseActivity');
    if (actbox) {
      actbox.textContent = '';
      const acts = (detail && detail.activity) || [];
      if (!acts.length) actbox.textContent = 'No activity recorded yet.';
      else {
        const list = document.createElement('div');
        acts.forEach((a) => {
          const row = document.createElement('div');
          row.className = 'dim';
          let summary = a.action || 'change';
          const d = a.detail || {};
          if (a.action === 'case.update' && d.changes) {
            summary = Object.entries(d.changes).map(([k, v]) => `${k}: ${v.from == null ? 'none' : v.from} to ${v.to == null ? 'none' : v.to}`).join(', ');
          } else if (a.action === 'case.create') {
            summary = `created${d.severity ? ' as ' + d.severity : ''}${d.category ? ' (' + d.category + ')' : ''}`;
          } else if (a.action === 'comment') summary = 'comment added';
          else if (a.action === 'evidence') summary = `${d.kind || 'evidence'} added`;
          else if (a.action === 'attachment') summary = `attachment ${d.filename || ''} added`;
          else if (a.action === 'case.merge') summary = `merged ${d.source || 'another case'}`;
          else if (a.action === 'case.merged') summary = `merged into ${d.target || 'another case'}`;
          row.textContent = `${a.ts || ''} ${a.actor || ''}: ${summary}`;
          list.appendChild(row);
        });
        actbox.appendChild(list);
      }
    }
    const evbox = document.getElementById('caseEvidence');
    if (!evbox) return;
    evbox.textContent = '';
    const evrows = (detail && detail.evidence) || [];
    if (!evrows.length) { evbox.textContent = 'No evidence yet.'; return; }
    const evlist = document.createElement('div');
    evrows.forEach((e) => {
      const row = document.createElement('div');
      row.className = 'dim';
      row.style.whiteSpace = 'pre-wrap';
      row.textContent = `${e.ts || ''} ${e.actor || ''} [${e.kind || ''}] ${e.value || ''}${e.note ? ' — ' + e.note : ''}`;
      evlist.appendChild(row);
    });
    evbox.appendChild(evlist);
  })();
  (async () => {
    const box = document.getElementById('caseTimeline');
    if (!box) return;
    const data = await api.caseTimeline(g.id, 100);
    box.textContent = '';
    const rows = (data && data.events) || [];
    if (!rows.length) { box.textContent = 'No host events.'; return; }
    const list = document.createElement('div');
    rows.forEach((e) => {
      const d = e.data || {};
      const msg = d.message || (d.alert && d.alert.signature) || '';
      const row = document.createElement('div');
      row.className = 'dim';
      row.style.whiteSpace = 'pre-wrap';
      row.textContent = `${e.timestamp || ''} [${e.event_type || ''}/${e.source || ''}] ${msg}`;
      list.appendChild(row);
    });
    box.appendChild(list);
  })();
  const renderCaseGraph = (data) => {
    const box = document.getElementById('caseGraph');
    if (!box) return;
    box.textContent = '';
    const entities = ((data && data.entities) || []).slice(0, 8);
    const related = ((data && data.related) || []).slice(0, 8);
    if (!entities.length && !related.length) return;
    const NS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', '0 0 640 340');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'Case entity graph');
    const cx = 320, cy = 170;
    const add = (tag, attrs, text) => {
      const el = document.createElementNS(NS, tag);
      Object.entries(attrs || {}).forEach(([k, v]) => el.setAttribute(k, v));
      if (text !== undefined) el.textContent = text;
      svg.appendChild(el);
      return el;
    };
    const nodes = [];
    const epos = Object.create(null);
    entities.forEach((e, i) => {
      const angle = (Math.PI * 2 * i) / Math.max(1, entities.length) - Math.PI / 2;
      const x = cx + Math.cos(angle) * 105;
      const y = cy + Math.sin(angle) * 85;
      epos[`${e.type}=${e.value}`] = { x, y };
      nodes.push({ x, y, label: `${e.type}=${e.value}`, kind: 'entity' });
    });
    related.forEach((r, i) => {
      const angle = (Math.PI * 2 * i) / Math.max(1, related.length) - Math.PI / 2;
      const x = cx + Math.cos(angle) * 190;
      const y = cy + Math.sin(angle) * 130;
      nodes.push({ x, y, label: r.title, kind: 'related', id: r.id });
      (r.shared || []).forEach((s) => {
        const p = epos[`${s.type}=${s.value}`];
        if (p) add('line', {
          x1: x, y1: y, x2: p.x, y2: p.y,
          stroke: '#3b4658', 'stroke-width': 1,
        });
      });
    });
    add('circle', { cx, cy, r: 26, fill: '#36a2ef', opacity: 0.9 });
    add('text', {
      x: cx, y: cy + 44, 'text-anchor': 'middle', fill: '#dfe5ef',
      'font-size': 11, 'font-weight': 600,
    }, (data && data.title) || 'case');
    nodes.forEach((n) => {
      add('line', {
        x1: cx, y1: cy, x2: n.x, y2: n.y,
        stroke: n.kind === 'related' ? '#54b399' : '#2b313d',
        'stroke-width': 1,
      });
      const g = add('g', { tabindex: 0, role: n.kind === 'related' ? 'button' : 'img' });
      const circle = document.createElementNS(NS, 'circle');
      circle.setAttribute('cx', n.x);
      circle.setAttribute('cy', n.y);
      circle.setAttribute('r', n.kind === 'related' ? 18 : 12);
      circle.setAttribute('fill', n.kind === 'related' ? '#233b34' : '#232833');
      circle.setAttribute('stroke', n.kind === 'related' ? '#54b399' : '#3b4658');
      g.appendChild(circle);
      const label = document.createElementNS(NS, 'text');
      label.setAttribute('x', n.x);
      label.setAttribute('y', n.y + 30);
      label.setAttribute('text-anchor', 'middle');
      label.setAttribute('fill', '#98a2b3');
      label.setAttribute('font-size', '9');
      label.textContent = n.label.length > 28 ? n.label.slice(0, 27) + '…' : n.label;
      g.appendChild(label);
      if (n.kind === 'related') {
        g.style.cursor = 'pointer';
        g.addEventListener('click', () => openCaseById(n.id));
        g.addEventListener('keydown', (e) => {
          if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openCaseById(n.id); }
        });
      }
      svg.appendChild(g);
    });
    box.appendChild(svg);
  };
  (async () => {
    const box = document.getElementById('caseRelated');
    if (!box) return;
    const data = await api.caseRelated(g.id, 50);
    renderCaseGraph(data);
    box.textContent = '';
    const entities = ((data && data.entities) || []).slice(0, 8)
      .map((e) => `${e.type}=${e.value}`).join(', ');
    if (entities) {
      const erow = document.createElement('div');
      erow.className = 'dim';
      erow.textContent = 'Entities: ' + entities;
      box.appendChild(erow);
    }
    const rows = (data && data.related) || [];
    if (!rows.length) {
      const row = document.createElement('div');
      row.className = 'dim';
      row.textContent = 'No related cases.';
      box.appendChild(row);
      return;
    }
    const list = document.createElement('div');
    rows.forEach((r) => {
      const row = document.createElement('div');
      row.className = 'dim';
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn';
      btn.textContent = `${r.title} · ${r.host} (${r.count})`;
      btn.addEventListener('click', () => openCaseById(r.id));
      row.appendChild(btn);
      const shared = (r.shared || [])
        .map((s) => `${s.type}=${s.value}`).join(', ');
      if (shared) row.appendChild(document.createTextNode(' shared: ' + shared));
      list.appendChild(row);
    });
    box.appendChild(list);
  })();
  document.getElementById('caseCommentAdd').addEventListener('click', async () => {
    const input = document.getElementById('caseComment');
    const msg = document.getElementById('caseCommentMsg');
    const text = (input.value || '').trim();
    if (!text) return;
    const saved = await api.caseComment(g.id, text);
    if (saved) {
      input.value = '';
      const box = document.getElementById('caseComments');
      if (box) {
        if (box.textContent === 'No comments yet.') box.textContent = '';
        const row = document.createElement('div');
        row.className = 'dim';
        row.style.whiteSpace = 'pre-wrap';
        row.textContent = `${saved.ts || ''} ${saved.actor || ''}: ${saved.body || ''}`;
        box.appendChild(row);
      }
    } else if (msg) msg.textContent = 'Not permitted or failed';
  });
  document.getElementById('caseExport').addEventListener('click', async () => {
    const data = await api.caseExport(g.id);
    if (!data) return;
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'case-' + g.id + '.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(a.href);
  });
  document.getElementById('caseEvidenceAdd').addEventListener('click', async () => {
    const value = (document.getElementById('caseEvidenceValue').value || '').trim();
    const msg = document.getElementById('caseEvidenceMsg');
    if (!value) return;
    const saved = await api.caseEvidence(g.id, {
      kind: document.getElementById('caseEvidenceKind').value,
      value,
    });
    if (saved) {
      document.getElementById('caseEvidenceValue').value = '';
      const box = document.getElementById('caseEvidence');
      if (box) {
        if (box.textContent === 'No evidence yet.') box.textContent = '';
        const row = document.createElement('div');
        row.className = 'dim';
        row.style.whiteSpace = 'pre-wrap';
        row.textContent = `${saved.ts || ''} ${saved.actor || ''} [${saved.kind || ''}] ${saved.value || ''}`;
        box.appendChild(row);
      }
    } else if (msg) msg.textContent = 'Not permitted or failed';
  });
  const attachBtn = document.getElementById('caseAttachmentAdd');
  if (attachBtn) attachBtn.addEventListener('click', () => {
    const input = document.getElementById('caseAttachmentFile');
    const msg = document.getElementById('caseAttachmentMsg');
    const file = input && input.files && input.files[0];
    if (!file) return;
    if (file.size > 8 * 1024 * 1024) {
      if (msg) msg.textContent = 'Too large (8 MiB max)';
      return;
    }
    const reader = new FileReader();
    reader.onload = async () => {
      const b64 = String(reader.result || '').split(',', 2)[1] || '';
      const saved = await api.caseAttachmentUpload(g.id, file.name, b64);
      if (saved) {
        input.value = '';
        if (msg) msg.textContent = '';
        const detail = await api.caseDetail(g.id);
        renderAttachments((detail && detail.attachments) || []);
      } else if (msg) {
        msg.textContent = 'Upload failed or not permitted';
      }
    };
    reader.onerror = () => { if (msg) msg.textContent = 'Could not read file'; };
    reader.readAsDataURL(file);
  });
  const mergeBtn = document.getElementById('caseMerge');
  if (mergeBtn) mergeBtn.addEventListener('click', async () => {
    const target = document.getElementById('caseMergeTarget').value;
    if (!target) return;
    const ok = await confirmDialog({
      title: 'Merge cases',
      body: `<p>Merge <b>${esc(g.id)}</b> into <b>${esc(target)}</b>? The source case is consumed and cannot be undone.</p>`,
      confirmLabel: 'Merge case', danger: true, eyebrow: 'Cases',
    });
    if (!ok) return;
    const msg = document.getElementById('caseMergeMsg');
    const merged = await api.mergeCase(target, g.id);
    if (merged) { f.hidden = true; load(); }
    else if (msg) msg.textContent = 'Merge failed or not permitted';
  });
  document.getElementById('caseSave').addEventListener('click', async () => {
    const payload = {
      status: document.getElementById('caseStatus').value,
      assignee: document.getElementById('caseAssignee').value.trim(),
      note: document.getElementById('caseNote').value,
      due: document.getElementById('caseDue').value || null,
      severity: document.getElementById('caseSeverity').value || null,
      category: document.getElementById('caseCategory').value.trim(),
      title: g.title,
      host: g.host,
    };
    const r = await api.updateCase(g.id, payload);
    if (r) {
      g.status = r.status; g.assignee = r.assignee; g.note = r.note;
      g.due = r.due; g.severity = r.severity || g.severity;
      g.case_severity = r.severity; g.category = r.category;
      f.hidden = true; load();
    }
    else { const m = document.getElementById('caseMsg'); if (m) m.textContent = 'Not permitted or failed'; }
  });
}

async function verifyWyrmVpn(button) {
  const out = document.getElementById('wyrmVpnVerifyResult');
  if (!out) return;
  const original = button.textContent;
  button.disabled = true;
  button.textContent = 'Verifying…';
  out.className = 'table-hint';
  out.textContent = 'Waiting for Wyrmwood…';
  const res = await api.verifyWyrmVpn();
  button.disabled = false;
  button.textContent = original;
  if (!res.ok || !res.data || res.data.supported === false) {
    const unsupported = res.status === 501 && res.data
      && res.data.supported === false;
    out.className = 'table-hint ' + (unsupported ? 'warn' : 'bad');
    out.textContent = (res.data && res.data.error)
      || res.error || 'Live VPN verification failed.';
    if (!unsupported) C.toast(out.textContent, 'bad', 9000);
    return;
  }
  const state = String(res.data.live_state || res.data.state || 'unknown');
  // Keep the verified snapshot so the Devices & VPN panel can show it too.
  store.set({ vpnLive: { ...res.data, at: Date.now() } });
  const peers = res.data.connected_peer_count ?? res.data.peer_count;
  if (state === 'up') {
    out.className = 'table-hint ok';
    out.textContent = `Verified up${peers != null ? ` · ${peers} peer(s)` : ''} · ${res.data.checked_at || 'now'}`;
    C.toast('Wyrmwood verified the VPN is up.', 'ok', 7000);
  } else if (state === 'down') {
    out.className = 'table-hint bad';
    out.textContent = `Verified down · ${res.data.checked_at || 'now'}`;
    C.toast('Wyrmwood verified the VPN is down.', 'bad', 9000);
  } else {
    out.className = 'table-hint warn';
    out.textContent = `Wyrmwood returned ${state || 'unknown'} without a live up/down result.`;
  }
}

function onClick(e) {
  const vpnVerify = e.target.closest('[data-wyrm-vpn-verify]');
  if (vpnVerify) { verifyWyrmVpn(vpnVerify); return; }
  const caseNew = e.target.closest('[data-case-new]');
  if (caseNew) { openNewCaseDialog(); return; }
  const edgeAck = e.target.closest('[data-edge-ack]');
  if (edgeAck) {
    const groups = wyrmGroupAlerts(((s().wyrm || {}).alerts || {}).hits || []);
    ackEdgeGroup(groups.find((group) => group.key === edgeAck.dataset.edgeAck));
    return;
  }
  const edgeCase = e.target.closest('[data-edge-case]');
  if (edgeCase) {
    const groups = wyrmGroupAlerts(((s().wyrm || {}).alerts || {}).hits || []);
    createCaseFromEdgeGroup(groups.find((group) => group.key === edgeCase.dataset.edgeCase));
    return;
  }
  const caseOpen = e.target.closest('[data-case-open]');
  if (caseOpen) { openFirstClassCase(caseOpen.dataset.caseOpen); return; }
  const v1row = e.target.closest('#app tbody tr[data-v1cid]');
  if (v1row) { openFirstClassCase(v1row.dataset.v1cid); return; }
  const reveal = e.target.closest('[data-reveal-password]');
  if (reveal) {
    const input = reveal.parentElement && reveal.parentElement.querySelector('input');
    if (input) {
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      reveal.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
      reveal.setAttribute('title', show ? 'Hide password' : 'Show password');
      reveal.setAttribute('aria-pressed', show ? 'true' : 'false');
      reveal.innerHTML = C.icon(show ? 'eye-off' : 'eye');
      input.focus();
    }
    return;
  }
  if (e.target.closest('#navToggle, [data-nav-toggle]')) {
    setNavOpen(document.body.dataset.navOpen !== 'true');
    return;
  }
  if (document.body.dataset.navOpen === 'true'
      && !e.target.closest('.sidenav')) {
    setNavOpen(false);
  }
  const country = e.target.closest('[data-map-country]');
  if (country) {
    // A drag across the map ends in a click; it must not open the detail.
    const map = country.closest('.mapbox');
    const svg = map && map.querySelector('svg');
    if (svg && svg._suppressClick) return;
    const detail = map && map.querySelector('.mapdetail');
    if (detail) {
      const iso = country.dataset.mapCountry || '';
      const name = country.dataset.mapName || iso;
      const src = Number(country.dataset.mapSrc || 0);
      const dst = Number(country.dataset.mapDst || 0);
      const same = detail.dataset.iso === iso && !detail.hidden;
      map.querySelectorAll('.mapcountry.selected').forEach((p) => p.classList.remove('selected'));
      if (same) { detail.hidden = true; detail.dataset.iso = ''; return; }
      country.classList.add('selected');
      const hunt = (field, label) => `<a class="btn" href="#/hunting?hf=${encodeURIComponent(JSON.stringify([{ field, op: 'eq', value: iso }]))}">Hunt ${esc(label)}</a>`;
      detail.dataset.iso = iso;
      detail.innerHTML = `<b>${esc(name)}</b><span class="dim">${src ? `${src.toLocaleString()} source` : ''}${src && dst ? ' · ' : ''}${dst ? `${dst.toLocaleString()} destination` : ''} event${src + dst === 1 ? '' : 's'}</span><span class="mapdetail-actions">${src ? hunt('data.geoip.src_ip.iso', 'sources') : ''}${dst ? hunt('data.geoip.dest_ip.iso', 'destinations') : ''}</span>`;
      detail.hidden = false;
    }
    return;
  }
  const pivot = e.target.closest('[data-pivot-field]');
  if (pivot) {
    const filters = [{ field: pivot.dataset.pivotField, op: 'eq', value: pivot.dataset.pivotValue }];
    location.hash = '#/hunting?hf=' + encodeURIComponent(JSON.stringify(filters));
    return;
  }
  const reportSave = e.target.closest('[data-report-save]');
  if (reportSave) {
    (async () => {
      const rep = s().report; if (!rep) return;
      const name = await openNameDialog({
        title: 'Save report to server',
        label: 'Report name',
        value: (rep.repo || 'report') + ' · ' + new Date().toLocaleString(),
        submit: 'Save report',
      });
      if (!name) return;
      const r = await api.saveReport(name, rep);
      if (r) { store.set({ reportId: r.id }); await loadReports(); C.toast('Report saved to the server.', 'ok'); }
      else C.toast('The report could not be saved.', 'bad');
    })();
    return;
  }
  const reportLoad = e.target.closest('[data-report-load]');
  if (reportLoad) { loadReportById(parseInt(reportLoad.dataset.reportLoad, 10)); return; }
  const reportDel = e.target.closest('[data-report-del]');
  if (reportDel) {
    (async () => {
      const ok = await confirmDialog({
        title: 'Delete report',
        body: '<p>Delete this stored report? The source JSON and any immutable audit records are not affected.</p>',
        confirmLabel: 'Delete report', danger: true,
      });
      if (!ok) return;
      await api.deleteReport(reportDel.dataset.reportDel);
      await loadReports();
      C.toast('Report deleted.', 'ok');
    })();
    return;
  }
  const reportClose = e.target.closest('[data-report-close]');
  if (reportClose) { store.set({ report: null, reportId: null, diff: null }); load(); return; }
  const diffRun = e.target.closest('[data-diff-run]');
  if (diffRun) {
    const sel = document.getElementById('diffTarget');
    const target = sel ? parseInt(sel.value, 10) : 0;
    if (target && s().reportId) {
      (async () => { const d = await api.reportDiff(s().reportId, target); store.set({ diff: d }); })();
    }
    return;
  }
  const netLink = e.target.closest('[data-net-link]');
  if (netLink) { location.hash = '#/hunting?type=' + netLink.dataset.netType + '&q=' + encodeURIComponent(netLink.dataset.netLink); return; }
  const alertSev = e.target.closest('[data-alert-sev]');
  if (alertSev) {
    const a = s().alerts || {};
    a.severity = a.severity === alertSev.dataset.alertSev ? '' : alertSev.dataset.alertSev;
    resetPage(a); a.selected = []; store.set({ alerts: { ...a } }); loadAlerts(); return;
  }
  const alertSort = e.target.closest('[data-alert-sort]');
  if (alertSort) {
    const a = s().alerts || {};
    a.sort = alertSort.dataset.alertSort || 'ts';
    resetPage(a); a.selected = [];
    store.set({ alerts: { ...a } });
    loadAlerts();
    return;
  }
  const alertView = e.target.closest('[data-alert-view]');
  if (alertView) {
    const a = s().alerts || {};
    a.view = alertView.dataset.alertView || '';
    resetPage(a); a.selected = [];
    store.set({ alerts: { ...a } });
    loadAlerts();
    return;
  }
  const alertStatus = e.target.closest('[data-alert-status]');
  if (alertStatus) {
    const a = s().alerts || {};
    a.ackStatus = a.ackStatus === alertStatus.dataset.alertStatus ? '' : alertStatus.dataset.alertStatus;
    resetPage(a); a.selected = []; store.set({ alerts: { ...a } }); loadAlerts(); return;
  }
  const alertSearch = e.target.closest('[data-alert-search]');
  if (alertSearch) {
    const a = s().alerts || {}; const q = document.getElementById('alertQ');
    a.q = q ? q.value.trim() : ''; resetPage(a); store.set({ alerts: { ...a } }); loadAlerts(); return;
  }
  const alertClear = e.target.closest('[data-alert-clear]');
  if (alertClear) {
    store.set({ alerts: { ...(s().alerts || {}), q: '', severity: '', ackStatus: '', selected: [], page: 0, next_cursor: null, total: null, data: undefined, summary: undefined, error: null } });
    syncControls();
    loadAlerts();
    return;
  }
  const casePg = e.target.closest('[data-case-pg]');
  if (casePg) {
    store.set({ casePage: Math.max(0, (s().casePage || 0)
      + parseInt(casePg.dataset.casePg, 10)) });
    return;
  }
  const caseObjectPg = e.target.closest('[data-case-object-pg]');
  if (caseObjectPg) {
    store.set({ caseObjectPage: Math.max(0, (s().caseObjectPage || 0)
      + parseInt(caseObjectPg.dataset.caseObjectPg, 10)) });
    return;
  }
  const alertPg = e.target.closest('[data-alert-pg]');
  if (alertPg) {
    const a = s().alerts || {};
    const delta = parseInt(alertPg.dataset.alertPg, 10);
    a.page = Math.max(0, (a.page || 0) + delta);
    if (delta < 0) a.next_cursor = null;  // backward: recompute via offset
    a.selected = [];
    store.set({ alerts: { ...a } }); loadAlerts(); return;
  }
  const alertSig = e.target.closest('[data-alert-sig]');
  if (alertSig) { location.hash = '#/hunting?type=alert&q=' + encodeURIComponent(alertSig.dataset.alertSig); return; }
  const eventType = e.target.closest('[data-event-type]');
  if (eventType) {
    const ev = s().events || {};
    ev.eventType = ev.eventType === eventType.dataset.eventType ? '' : eventType.dataset.eventType;
    resetPage(ev); store.set({ events: { ...ev } }); loadEvents(); return;
  }
  const eventSearch = e.target.closest('[data-event-search]');
  if (eventSearch) {
    const ev = s().events || {}; const q = document.getElementById('eventQ');
    ev.q = q ? q.value.trim() : ''; resetPage(ev); store.set({ events: { ...ev } }); loadEvents(); return;
  }
  const eventClear = e.target.closest('[data-event-clear]');
  if (eventClear) {
    store.set({ events: { ...(s().events || {}), q: '', eventType: '', host: '', source: '', page: 0, next_cursor: null, total: null, data: undefined, error: null } });
    syncControls();
    loadEvents();
    return;
  }
  const eventPg = e.target.closest('[data-event-pg]');
  if (eventPg) {
    const ev = s().events || {};
    const delta = parseInt(eventPg.dataset.eventPg, 10);
    ev.page = Math.max(0, (ev.page || 0) + delta);
    if (delta < 0) ev.next_cursor = null;  // backward: recompute via offset
    store.set({ events: { ...ev } }); loadEvents(); return;
  }
  const topologyExpand = e.target.closest('[data-expand-topology]');
  if (topologyExpand) {
    const panel = topologyExpand.closest('.topo-panel');
    if (panel) {
      const open = panel.classList.toggle('expanded');
      document.body.classList.toggle('topology-open', open);
      topologyExpand.textContent = open ? 'Close' : 'Expand';
      topologyExpand.setAttribute('aria-expanded', open ? 'true' : 'false');
    }
    return;
  }
  const netAlert = e.target.closest('[data-net-alert]');
  if (netAlert) {
    const i = parseInt(netAlert.dataset.netAlert, 10);
    const ev = s().network && s().network.alerts && s().network.alerts.hits && s().network.alerts.hits[i];
    if (ev) openEvent(ev);
    return;
  }
  const pairBtn = e.target.closest('[data-net-pair]');
  if (pairBtn) {
    const row = pairBtn.closest('[data-flow-pair]');
    if (row) {
      openNetworkPair({
        src: row.dataset.pairSrc || '',
        dst: row.dataset.pairDst || '',
        count: row.dataset.pairCount || '0',
        share: row.dataset.pairShare || '0',
        service: row.dataset.pairService || 'flow',
        app: row.dataset.pairApp || 'flow',
        detail: row.dataset.pairDetail || '',
        last: row.dataset.pairLast || '',
      });
    }
    return;
  }
  const netNode = e.target.closest('[data-net-node]');
  if (netNode) {
    openNetworkNode({
      kind: netNode.dataset.netKind || 'endpoint',
      value: netNode.dataset.netValue || '',
      label: netNode.dataset.netLabel || netNode.dataset.netValue || '',
      count: netNode.dataset.netCount || '0',
      sub: netNode.dataset.netSub || '',
    });
    return;
  }
  const frow = e.target.closest('#app tbody tr[data-finding-id]');
  if (frow) {
    const id = frow.dataset.findingId;
    const finding = ((s().report && s().report.findings) || []).find((f) => String(f.id || '') === id);
    if (finding) openFinding(finding, s().report);
    return;
  }
  const erow = e.target.closest('#app tbody tr[data-eidx]');
  if (erow) {
    const i = parseInt(erow.dataset.eidx, 10);
    const ev = s().events && s().events.data && s().events.data.hits && s().events.data.hits[i];
    if (ev) openEvent(ev);
    return;
  }
  const huntSave = e.target.closest('[data-hunt-save]');
  if (huntSave) {
    (async () => {
      const h = readHuntForm();
      const name = await openNameDialog({
        title: 'Save hunt',
        label: 'Hunt name',
        value: (h.q || 'hunt') + (h.eventType ? ' · ' + h.eventType : ''),
        submit: 'Save hunt',
      });
      if (!name) return;
      const payload = { q: h.q || '', eventType: h.eventType || '', filters: h.filters || [], range: s().range, pageSize: h.pageSize || 25 };
      const r = await api.createObject('hunt', name, payload);
      if (r) { h.saved = await api.listObjects('hunt'); store.set({ hunt: { ...h } }); C.toast('Hunt saved.', 'ok'); }
      else C.toast('The hunt could not be saved.', 'bad');
    })();
    return;
  }
  const huntLoad = e.target.closest('[data-hunt-load]');
  if (huntLoad) {
    (async () => {
      const o = await api.getObject(huntLoad.dataset.huntLoad); if (!o) return;
      const p = o.payload || {};
      store.set({ range: p.range || 'today', sec: 'hunting', view: 'hunting',
        hunt: { ...(s().hunt || {}), q: p.q || '', eventType: p.eventType || '', filters: p.filters || [], page: 0, data: null } });
      loadHunting();
    })();
    return;
  }
  const huntDel = e.target.closest('[data-hunt-del]');
  if (huntDel) {
    (async () => {
      const ok = await confirmDialog({ title: 'Delete saved hunt', body: '<p>Delete this saved query? Event data is unaffected.</p>', confirmLabel: 'Delete hunt', danger: true });
      if (!ok) return;
      await api.deleteObject(huntDel.dataset.huntDel);
      const h = s().hunt || {}; h.saved = await api.listObjects('hunt'); store.set({ hunt: { ...h } });
      C.toast('Hunt deleted.', 'ok');
    })();
    return;
  }
  const alertSelect = e.target.closest('[data-alert-select]');
  if (alertSelect) {
    const a = s().alerts || {};
    const selected = new Set((a.selected || []).map(String));
    const eid = String(alertSelect.dataset.alertSelect);
    if (alertSelect.checked) selected.add(eid); else selected.delete(eid);
    a.selected = [...selected];
    const tr = alertSelect.closest('tr');
    if (tr) tr.classList.toggle('sel', alertSelect.checked);
    syncAlertSelection(document.getElementById('app'));
    return;
  }
  const alertSelectAll = e.target.closest('[data-alert-selectall]');
  if (alertSelectAll) {
    const a = s().alerts || {};
    const hits = (a.data && a.data.hits) || [];
    a.selected = alertSelectAll.checked
      ? hits.filter((ev) => ev._eid != null).map((ev) => ev._eid) : [];
    document.querySelectorAll('#app [data-alert-select]').forEach((box) => {
      box.checked = alertSelectAll.checked;
      const tr = box.closest('tr');
      if (tr) tr.classList.toggle('sel', alertSelectAll.checked);
    });
    syncAlertSelection(document.getElementById('app'));
    return;
  }
  const alertUndo = e.target.closest('[data-alert-undo]');
  if (alertUndo) {
    const undo = (s().alerts || {}).undo;
    if (!undo || !(undo.previous || []).length) return;
    alertUndo.disabled = true;
    (async () => {
      let failed = 0;
      for (const prev of undo.previous) {
        const payload = { status: prev.status, assignee: prev.assignee, note: prev.note };
        if (prev.status === 'closed' && prev.reason) payload.reason = prev.reason;
        const r = await api.updateAlert(prev.eid, payload);
        if (!r) failed += 1;
      }
      const next = { ...(s().alerts || {}) };
      next.undo = null;
      store.set({ alerts: next });
      C.toast(failed ? `Undo finished with ${failed} failure(s).` : 'Bulk change undone.',
        failed ? 'warn' : 'ok');
      loadAlerts();
    })();
    return;
  }
  const alertBulkClear = e.target.closest('[data-alert-bulk-clear]');
  if (alertBulkClear) {
    const a = s().alerts || {};
    a.selected = [];
    document.querySelectorAll('#app [data-alert-select], #app [data-alert-selectall]').forEach((box) => { box.checked = false; });
    document.querySelectorAll('#app tbody tr.sel').forEach((tr) => tr.classList.remove('sel'));
    syncAlertSelection(document.getElementById('app'));
    return;
  }
  const alertBulk = e.target.closest('[data-alert-bulk]');
  if (alertBulk) {
    const ids = ((s().alerts || {}).selected || []).map(Number).filter(Number.isFinite);
    if (!ids.length) return;
    const status = alertBulk.dataset.alertBulk;
    const assignee = ((document.querySelector('[data-bulk-assignee]') || {}).value || '').trim();
    const note = ((document.querySelector('[data-bulk-note]') || {}).value || '').trim();
    const payload = { status };
    if (assignee) payload.assignee = assignee;
    if (note) payload.note = note;
    const reason = ((document.querySelector('[data-bulk-reason]') || {}).value || '').trim();
    if (status === 'closed' && !reason) {
      C.toast('Choose a close reason before closing.', 'warn');
      return;
    }
    if (status === 'closed') payload.reason = reason;
    const hits = ((s().alerts || {}).data || {}).hits || [];
    const chosen = hits.filter((ev) => ids.includes(Number(ev._eid)));
    const mix = {};
    chosen.forEach((ev) => {
      const label = (((ev.data || {}).alert || {}).severity_label) || 'INFO';
      mix[label] = (mix[label] || 0) + 1;
    });
    const mixText = Object.entries(mix).map(([k, v]) => `${v} ${k}`).join(' · ') || 'severity not reported';
    // Undo needs the state each alert had before the change.
    const previous = chosen.map((ev) => ({
      eid: Number(ev._eid), status: ev.ack_status || 'open',
      assignee: ev.ack_assignee || '', note: ev.ack_note || '',
      reason: ev.ack_reason || '',
    }));
    alertBulk.disabled = true;
    (async () => {
      const confirmed = await confirmDialog({
        title: `${status === 'closed' ? 'Close' : 'Acknowledge'} ${ids.length} alert${ids.length === 1 ? '' : 's'}?`,
        eyebrow: 'Bulk triage',
        body: `<p>${ids.length} selected · ${esc(mixText)}</p>`
          + (status === 'closed' ? `<p>Reason: <b>${esc(reason)}</b></p>` : '')
          + (note ? `<p>Note: ${esc(note)}</p>` : '')
          + (previous.length ? '<p class="dim">This can be undone from the queue.</p>' : ''),
        confirmLabel: status === 'closed' ? 'Close alerts' : 'Acknowledge',
        danger: status === 'closed',
      });
      if (!confirmed) { alertBulk.disabled = false; return; }
      const res = await api.v1AlertAck(ids, payload);
      if (!res || !res.ok) {
        alertBulk.disabled = false;
        C.toast((res && res.error) || 'The bulk action failed.', 'bad');
        return;
      }
      const a = s().alerts || {};
      a.selected = [];
      a.undo = previous.length
        ? { count: res.data.updated || previous.length, previous } : null;
      C.toast(`${status === 'closed' ? 'Closed' : 'Acknowledged'} ${res.data.updated} alert(s).`, 'ok');
      loadAlerts();
    })();
    return;
  }
  const deviceRow = e.target.closest('#app tbody tr[data-device]');
  if (deviceRow) { openDeviceDetail(deviceRow.dataset); return; }
  const deviceExport = e.target.closest('[data-device-export]');
  if (deviceExport) { exportDeviceCsv(deviceExport.dataset.deviceExport || ''); return; }
  const arow = e.target.closest('#app tbody tr[data-aidx]');
  if (arow) {
    const i = parseInt(arow.dataset.aidx, 10);
    const ev = s().alerts && s().alerts.data && s().alerts.data.hits && s().alerts.data.hits[i];
    if (ev) openAlert(ev);
    return;
  }

  const crow = e.target.closest('#app tbody tr[data-cidx]');
  if (crow) { const i = parseInt(crow.dataset.cidx, 10); const g = (s().cases || [])[i]; if (g) openCase(g); return; }
  const refresh = e.target.closest('[data-act="status-refresh"]'); if (refresh) { load(); return; }
  const mitreTech = e.target.closest('[data-mitre-sig]'); if (mitreTech) { location.hash = '#/hunting?type=alert&q=' + encodeURIComponent(mitreTech.dataset.mitreSig || ''); return; }
  const row = e.target.closest('#app tbody tr[data-idx]'); if (row) { const i = parseInt(row.dataset.idx, 10); const ev = s().data && s().data.hits && s().data.hits[i]; if (ev) openEvent(ev); return; }
  const hrow = e.target.closest('#app tbody tr[data-hidx]'); if (hrow) { const i = parseInt(hrow.dataset.hidx, 10); const ev = s().hunt && s().hunt.data && s().hunt.data.hits && s().hunt.data.hits[i]; if (ev) openEvent(ev); return; }
  const loadReport = e.target.closest('[data-act="load-report"]'); if (loadReport) { const f = document.getElementById('file'); if (f) f.click(); return; }
  const wyrmTab = e.target.closest('[data-wyrm-tab]');
  if (wyrmTab) { setWyrmTab(wyrmTab.dataset.wyrmTab); return; }
  const nav = e.target.closest('.nav[data-sec]');
  if (nav) { setNavOpen(false); router.go(nav.dataset.sec); return; }
  const tab = e.target.closest('.tab[data-view]');
  if (tab) { setNavOpen(false); router.go(tab.dataset.view === 'sc' ? 'sc-overview' : 'overview'); return; }
  const pill = e.target.closest('.pill[data-type]'); if (pill) { store.set({ eventType: s().eventType === pill.dataset.type ? '' : pill.dataset.type, page: 0 }); load(); return; }
  const pg = e.target.closest('.pg[data-pg]'); if (pg) { store.set({ page: Math.max(0, s().page + parseInt(pg.dataset.pg)) }); load(); return; }
  const bucket = e.target.closest('[data-bucket]');
  if (bucket && s().view === 'events') {
    store.set({ events: { ...s().events, bucket: { since: bucket.dataset.bucket, until: bucket.dataset.bucketEnd || '' }, page: 0 } });
    load(); return;
  }
  const clearBucket = e.target.closest('[data-event-bucket-clear]');
  if (clearBucket) { store.set({ events: { ...s().events, bucket: null, page: 0 } }); load(); return; }
  const th = e.target.closest('th[data-k]');
  if (th) {
    const k = th.dataset.k;
    const dir = s().sort.key === k ? -s().sort.dir : 1;
    store.set({ sort: { key: k, dir }, page: 0 });
    load();
    return;
  }
  const mz = e.target.closest('.mz[data-z]'); if (mz) { const z = parseInt(mz.dataset.z); mapView.s = z === 0 ? 1 : Math.max(1, Math.min(8, mapView.s * (z > 0 ? 1.4 : 1 / 1.4))); if (z === 0) { mapView.cx = 380; mapView.cy = 180; } applyMap(); return; }
}

function norm(o) { return Array.isArray(o) ? { findings: o } : o; }

function onFile(e) {
  const files = [...e.target.files]; if (!files.length) return;
  Promise.all(files.map((f) => new Promise((res) => { const r = new FileReader(); r.onload = () => res(r.result); r.readAsText(f); })))
    .then((texts) => {
      const objs = texts.map((t) => JSON.parse(t));
      const o = objs.length === 1 ? objs[0] : objs;
      let findings = [];
      if (Array.isArray(o) && o.length && o[0].findings) o.forEach((r) => findings.push(...(r.findings || [])));
      else if (Array.isArray(o)) findings = o;
      else findings = o.findings || [];
      const base = (o && !Array.isArray(o) && typeof o === 'object') ? o : {};
      window.GossamerWeb.load({
        ...base,
        findings,
        repo: Array.isArray(o) ? 'merged' : (base.repo || 'uploaded report'),
        timestamp: Array.isArray(o) ? null : (base.timestamp || new Date().toISOString()),
      });
    }).catch((err) => C.toast('Could not read that report: ' + err.message, 'bad', 9000));
}

async function exportCsv() {
  C.toast('Exporting CSV…', 'info');
  let rows;
  let truncated = false;
  if (s().view === 'sc') {
    const f = (s().report && s().report.findings) || [];
    rows = [['severity', 'id', 'category', 'title', 'location']].concat(f.map((x) => [x.severity, x.id, x.category || '', x.title, x.location || '']));
  } else {
    // Export the whole current result set (capped), not just the visible page.
    let h = (s().data && s().data.hits) || [];
    try {
      let q;
      if (s().view === 'events') {
        const e = s().events || {};
        q = { size: 5000, offset: 0, sort: 'ts', order: 'desc' };
        if (e.q) q.q = e.q;
        if (e.eventType) q.event_type = e.eventType;
        if (e.host) q.host = e.host;
        if (e.source) q.source = e.source;
        if (sinceISO(s().range)) q.since = sinceISO(s().range);
        h = (await api.search(q)).hits || [];
      } else if (s().view === 'alerts') {
        const a = s().alerts || {};
        q = { size: 5000, offset: 0, sort: 'ts', order: 'desc', event_type: 'alert' };
        if (a.q) q.q = a.q;
        if (a.severity) q.filters = [{ field: 'data.alert.severity_label', op: 'eq', value: a.severity }];
        if (sinceISO(s().range)) q.since = sinceISO(s().range);
        h = (await api.search(q)).hits || [];
      } else if (s().view === 'hunting') {
        const hunt = s().hunt || {};
        q = { size: 5000, offset: 0, sort: 'ts', order: 'desc', filters: (hunt.filters || []).filter((f) => f.field && (f.op === 'exists' || String(f.value ?? '').trim() !== '')) };
        if (hunt.q) q.q = hunt.q;
        if (hunt.eventType) q.event_type = hunt.eventType;
        if (sinceISO(s().range)) q.since = sinceISO(s().range);
        h = (await api.search(q)).hits || [];
      } else if (s().view === 'network') {
        q = { size: 5000, offset: 0, sort: 'ts', order: 'desc', event_types: ['flow', 'dns', 'http', 'tls', 'ssh'] };
        if (s().q) q.q = s().q;
        if (sinceISO(s().range)) q.since = sinceISO(s().range);
        h = (await api.search(q)).hits || [];
      } else {
        q = Object.assign(query(), { size: 5000, offset: 0, aggs: [] });
        h = (await api.search(q)).hits || h;
      }
    } catch (_) { truncated = true; /* fall back to the current page */ }
    rows = [['timestamp', 'event_type', 'source', 'host', 'data']].concat(
      h.map((e) => [e.timestamp || '', e.event_type, e.source || '', e.host || '', JSON.stringify(maskEventData(e.data || {}))]),
    );
  }
  // Quote cells and neutralise spreadsheet formulas (=, +, -, @) so an
  // attacker-controlled log field cannot execute when the CSV is opened.
  const csvCell = (c) => {
    let s = String(c);
    // Test the value after any leading whitespace/control characters, so a
    // field such as " =CMD" cannot slip a formula prefix past the check.
    if (/^[\s\x00-\x1f]*[=+\-@]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  };
  const csv = rows.map((r) => r.map(csvCell).join(',')).join('\n');
  const u = URL.createObjectURL(new Blob([csv], { type: 'text/csv' })); const a = document.createElement('a'); a.href = u; a.download = 'oculi-export.csv'; a.click(); URL.revokeObjectURL(u);
  const n = Math.max(0, rows.length - 1);
  C.toast(truncated
    ? `CSV exported (${n} rows from the current page; the full fetch failed).`
    : `CSV exported (${n} rows).`, 'ok');
}

// embedding API for other suite tools
window.GossamerWeb = {
  load: (o) => { store.set({ report: norm(o), reportId: null, diff: null, view: 'sc' }); router.go('findings'); },
  show: (v) => router.go(v === 'sc' ? 'findings' : 'overview'),
};

function safeUi(label, fn) {
  try {
    fn();
  } catch (err) {
    // Cosmetic wiring failing must not take the console down with it.
    console.error(`[ui] ${label} failed`, err);
  }
}

function showLogin(msg) {
  const box = document.getElementById('login');
  if (!box) return;
  box.hidden = false;
  const err = document.getElementById('loginErr');
  if (err && msg) err.textContent = msg;
  const u = document.getElementById('loginUser');
  if (u) u.focus();
}

let checkingAuth = false;
async function onUnauthorized() {
  // A 401 can mean "not permitted", not "session over": a viewer clicking an
  // admin-only control must not be thrown out. Ask who we are first.
  if (checkingAuth) return;
  checkingAuth = true;
  let user = null;
  try { user = await api.me(); } finally { checkingAuth = false; }
  if (user) {
    currentUser = user;
    applyRoleGates(document);
    C.toast('You do not have permission for that action.', 'warn');
    return;
  }
  currentUser = null;
  showLogin('Your session expired. Sign in again.');
}

function renderUser() {
  const av = document.getElementById('avatar');
  if (!av) return;
  if (!currentUser) { av.textContent = '?'; av.title = 'Sign in'; return; }
  av.textContent = (currentUser.username || '?').slice(0, 1).toUpperCase();
  av.title = currentUser.enforced
    ? `${currentUser.username} (${currentUser.role}, tenant ${currentUser.tenant || 'default'}) — click to sign out`
    : 'Local access — authentication disabled';
}

async function boot() {
  store.set({ geo: await api.getWorld() });
  store.subscribe(render);
  window.addEventListener('hashchange', applyHash);
  window.addEventListener('oculi:unauthorized', onUnauthorized);
  // Installable console; the worker deliberately caches nothing.
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('/static/sw.js', { scope: '/' }).catch(() => {});
  }
  window.addEventListener('oculi:change-password', openPasswordDialog);
  currentUser = await api.me();
  renderUser();
  applyRoleGates(document);
  if (currentUser) loadVpnProfiles().catch(() => {});
  const probe = await api.tabsProbe();
  const serverDown = !probe.ok && probe.status === 0;
  const hasSiem = serverDown
    || probe.tabs.some((t) => t && (t.view === 'siem' || t.id === 'oculi'));
  if (probe.tabs.some((t) => t && (t.view === 'wyrmwood' || t.id === 'wyrmwood'))) {
    store.state.wyrmAvailable = true;
  }
  // Do not notify subscribers yet: a render before applyHash() would
  // syncHash() the still-default SIEM state over a deep link.
  store.state.siemAvailable = hasSiem;
  store.state.standalone = !hasSiem;
  store.state.serverUnreachable = serverDown;
  if (!hasSiem && (!location.hash || location.hash === '#/overview')) {
    history.replaceState(null, '', '#/sc-overview');
  }
  const authCfg = hasSiem ? await api.authConfig() : null;
  const loginForm = document.getElementById('loginForm');
  if (loginForm && authCfg) {
    const directOidc = !!(authCfg.oidc && authCfg.oidc.password_login);
    const providers = [
      ['oidc', '/auth/oidc/start'],
      ['saml', '/auth/saml/start'],
    ];
    const err = document.getElementById('loginErr');
    safeUi('sso links', () => providers.forEach(([key, href]) => {
      const p = authCfg[key];
      if (!p || !p.enabled) return;
      // The password form already authenticates against the IdP, so a
      // second SSO button is noise. Keep the browser redirect only when
      // there is no direct-grant form to use.
      if (key === 'oidc' && directOidc) return;
      const sso = document.createElement('a');
      sso.className = 'btn pri';
      sso.style.cssText = 'display:block;text-align:center;text-decoration:none';
      sso.textContent = 'SIGN IN';
      sso.href = href + '?next=' + encodeURIComponent('/');
      const ssoBox = document.getElementById('loginSso');
      if (ssoBox) ssoBox.appendChild(sso);
      else loginForm.insertBefore(sso, err);
    }));
  }
  const otpToggle = document.getElementById('otpToggle');
  const otpField = document.getElementById('otpField');
  const otpInput = document.getElementById('loginOtp');
  const directOidc = !!(authCfg && authCfg.oidc && authCfg.oidc.password_login);
  const passwordAvailable = !!(authCfg && (authCfg.local !== false || directOidc));
  if (loginForm && authCfg && !passwordAvailable) safeUi('login form trim', () => {
    ['loginUser', 'loginPass', 'loginOtp'].forEach((id) => {
      const el = document.getElementById(id); if (el) el.parentElement.hidden = true;
    });
    if (otpToggle) otpToggle.parentElement.hidden = true;
    const submit = loginForm.querySelector('button[type="submit"]');
    if (submit) submit.hidden = true;
  });
  if (loginForm && authCfg && authCfg.local === false && directOidc) safeUi('sso hint', () => {
    const hint = document.createElement('div');
    hint.className = 'login-hint';
    hint.textContent = 'Use your account credentials.';
    const err = document.getElementById('loginErr');
    if (err && err.parentElement) err.parentElement.insertBefore(hint, err);
    else loginForm.appendChild(hint);
  });
  if (otpToggle && otpField) {
    otpToggle.addEventListener('click', () => {
      const show = otpField.hidden;
      otpField.hidden = !show;
      otpToggle.setAttribute('aria-expanded', String(show));
      if (show && otpInput) otpInput.focus();
    });
  }
  if (otpInput) {
    otpInput.addEventListener('input', () => {
      const shown = otpInput.value;
      let raw = otpInput.dataset.raw || '';
      if (shown.length > raw.length) {
        const added = shown.slice(raw.length).replace(/\*/g, '');
        raw = raw.slice(0, Math.max(0, shown.length - added.length)) + added;
      } else {
        raw = raw.slice(0, shown.length);
      }
      if (!raw && shown && /[^*]/.test(shown)) raw = shown.replace(/\*/g, '');
      otpInput.dataset.raw = raw;
      otpInput.value = '*'.repeat(raw.length);
      otpInput.setSelectionRange(otpInput.value.length, otpInput.value.length);
    });
  }
  if (loginForm) loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = document.getElementById('loginErr');
    const submit = loginForm.querySelector('.login-submit');
    if (err) err.textContent = '';
    const otpEl = document.getElementById('loginOtp');
    const otpValue = otpEl ? (otpEl.dataset.raw ?? otpEl.value ?? '') : '';
    if (submit) { submit.disabled = true; submit.textContent = 'SIGNING IN…'; }
    const res = await api.login(
      document.getElementById('loginUser').value.trim(),
      document.getElementById('loginPass').value,
      String(otpValue).trim(),
    );
    if (res.ok) { location.reload(); return; }
    if (submit) { submit.disabled = false; submit.textContent = 'SIGN IN'; }
    if (res.error === 'mfa_required') {
      if (err) err.textContent = 'Enter your authenticator or recovery code';
      if (otpField && otpToggle) {
        otpField.hidden = false;
        otpToggle.setAttribute('aria-expanded', 'true');
      }
      if (otpInput) otpInput.focus();
      return;
    }
    if (res.status === 429) {
      const wait = Math.max(1, parseInt(res.retry_after, 10) || 60);
      const until = Date.now() + wait * 1000;
      if (submit) submit.disabled = true;
      const tick = () => {
        const left = Math.max(0, Math.ceil((until - Date.now()) / 1000));
        if (err) err.textContent = left ? `Too many attempts. Try again in ${left}s.` : 'You can try signing in again.';
        if (left) { setTimeout(tick, 1000); if (submit) submit.disabled = true; }
        else if (submit) { submit.disabled = false; submit.textContent = 'SIGN IN'; }
      };
      tick();
      return;
    }
    if (res.status === 0) {
      if (err) err.textContent = res.error === 'timeout'
        ? 'The sign-in request timed out. Try again.'
        : 'Oculi server is unreachable. Check that the service is running.';
      return;
    }
    if (res.status === 403) { if (err) err.textContent = 'The identity provider rejected the sign-in. Check your username and password.'; return; }
    if (res.status >= 500) {
      if (err) err.textContent = 'The identity service is temporarily unavailable. Try again.';
      return;
    }
    if (err) err.textContent = 'Invalid username, password, or code.';
  });
  // Show the login form only after its submit handler is wired. This avoids a
  // native form submit if an operator clicks before the boot sequence finishes.
  if (!currentUser) showLogin('');
  const avatar = document.getElementById('avatar');
  const umenu = document.getElementById('userMenu');
  if (avatar && umenu) avatar.addEventListener('click', () => {
    umenu.hidden = !umenu.hidden;
    if (umenu.hidden) return;
    if (!currentUser) { showLogin(''); umenu.hidden = true; return; }
    umenu.innerHTML = `<div class="umhead">${esc(currentUser.username)} · ${esc(currentUser.role)} · tenant ${esc(currentUser.tenant || 'default')}</div>` +
      (currentUser.external && currentUser.password_change ? '<button class="btn" data-account-password style="margin:4px 10px 8px">Change password</button>' : '') +
      '<button class="btn" data-logout style="margin:4px 10px 8px">Sign out</button>';
    const pw = umenu.querySelector('[data-account-password]');
    if (pw) pw.addEventListener('click', () => { umenu.hidden = true; openPasswordDialog(); });
    const out = umenu.querySelector('[data-logout]');
    if (out) out.addEventListener('click', async () => { await api.logout(); location.reload(); });
  });
  if (!location.hash || !/^#\//.test(location.hash)) history.replaceState(null, '', '#/overview');
  applyHash();
  // Probe Wyrmwood once so its tab appears even when the operator lands on a
  // settings or case page instead of the overview.
  if (s().siemAvailable !== false) loadWyrmwood().catch(() => {});
  const applySearch = (value) => {
    const text = String(value || '').trim();
    if (s().view === 'events') store.set({ events: { ...(s().events || {}), q: text, page: 0 } });
    else if (s().view === 'alerts') store.set({ alerts: { ...(s().alerts || {}), q: text, page: 0 } });
    else if (s().view === 'hunting') store.set({ hunt: { ...(s().hunt || {}), q: text, page: 0 } });
    else store.set({ q: text, page: 0 });
    load();
  };
  const searchInput = $('#search');
  if (searchInput) searchInput.addEventListener('input', debounce((e) => applySearch(e.target.value), 320));
  const rangeInput = $('#range');
  if (rangeInput) rangeInput.addEventListener('change', (e) => {
    store.set({ range: e.target.value, page: 0,
      events: { ...(s().events || {}), page: 0 },
      alerts: { ...(s().alerts || {}), page: 0 },
      hunt: { ...(s().hunt || {}), page: 0 } });
    load();
  });
  const refreshBtn = $('#refreshBtn');
  if (refreshBtn) refreshBtn.addEventListener('click', () => load());
  const themeBtn = $('#themeToggle');
  if (themeBtn) {
    applyMode(document.documentElement.dataset.mode || 'light');
    themeBtn.addEventListener('click', () => {
      applyMode(document.documentElement.dataset.mode === 'dark' ? 'light' : 'dark');
    });
  }
  document.addEventListener('change', (e) => {
    if (!e.target) return;
    if (e.target.id === 'caseWindow') {
      store.set({ caseWindow: parseInt(e.target.value, 10) || 0, casePage: 0 });
      load();
    } else if (e.target.id === 'caseStatus') {
      store.set({ caseStatus: e.target.value, casePage: 0 });
    } else if (e.target.id === 'caseSearch') {
      store.set({ caseQ: e.target.value, casePage: 0 });
    } else if (e.target.id === 'caseObjectStatus') {
      store.set({ caseObjectStatus: e.target.value, caseObjectPage: 0 });
    } else if (e.target.id === 'caseObjectSearch') {
      store.set({ caseObjectQ: e.target.value, caseObjectPage: 0 });
    }
  });
  document.addEventListener('keydown', (e) => {
    if (e.target && (e.target.id === 'caseSearch' || e.target.id === 'caseObjectSearch') && e.key === 'Enter') {
      e.preventDefault();
      if (e.target.id === 'caseSearch') store.set({ caseQ: e.target.value, casePage: 0 });
      else store.set({ caseObjectQ: e.target.value, caseObjectPage: 0 });
    }
  });
  const loadBtn = $('#loadBtn');
  if (loadBtn) loadBtn.addEventListener('click', () => $('#file').click());
  const fileInput = $('#file');
  if (fileInput) fileInput.addEventListener('change', onFile);
  $('#exportBtn').addEventListener('click', exportCsv);
  document.addEventListener('click', onClick);
  document.querySelectorAll('.nav[data-sec]').forEach((n) => {
    n.setAttribute('role', 'button');
    n.setAttribute('tabindex', '0');
    if (n.title) n.setAttribute('aria-label', n.title);
    n.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); n.click(); }
    });
  });
  const flyout = document.getElementById('flyout');
  let flyReturn = null;
  new MutationObserver(() => {
    document.body.classList.toggle('modal-open', !flyout.hidden);
    if (!flyout.hidden) {
      document.querySelectorAll('.top,.app-shell').forEach((el) => { el.inert = true; });
      labelTables(flyout);
      flyReturn = document.activeElement;
      const close = document.getElementById('flyClose');
      if (close) close.focus();
    } else {
      document.querySelectorAll('.top,.app-shell').forEach((el) => { el.inert = false; });
      if (flyReturn) { flyReturn.focus(); flyReturn = null; }
    }
  }).observe(flyout, { attributes: true, attributeFilter: ['hidden'] });
  document.addEventListener('keydown', (e) => {
    const login = document.getElementById('login');
    const typing = e.target && /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName);
    if (e.key === '/' && !typing && !e.ctrlKey && !e.metaKey && !e.altKey
        && (!login || login.hidden)) {
      const search = document.getElementById('search');
      if (search && search.offsetParent !== null) { e.preventDefault(); search.focus(); }
      return;
    }
    if (e.key === 'Escape' && document.body.dataset.navOpen === 'true') {
      setNavOpen(false);
      return;
    }
    if (e.key === 'Escape' && !flyout.hidden) flyout.hidden = true;
    if (e.key === 'Tab' && !flyout.hidden) {
      const focusables = [...flyout.querySelectorAll('a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])')]
        .filter((el) => el.offsetParent !== null);
      if (focusables.length) {
        const first = focusables[0], last = focusables[focusables.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
      }
    }
    if (e.key === 'Escape') {
      const expanded = document.querySelector('.topo-panel.expanded');
      if (expanded) {
        expanded.classList.remove('expanded');
        document.body.classList.remove('topology-open');
        const btn = expanded.querySelector('[data-expand-topology]');
        if (btn) btn.textContent = 'Expand';
      }
    }
    if (e.key === 'Enter') {
      const target = e.target;
      if (target && target.id === 'huntQ') {
        const run = document.querySelector('[data-hunt="run"]');
        if (run) { e.preventDefault(); run.click(); }
      } else if (target && target.id === 'eventQ') {
        const run = document.querySelector('[data-event-search]');
        if (run) { e.preventDefault(); run.click(); }
      } else if (target && target.id === 'alertQ') {
        const run = document.querySelector('[data-alert-search]');
        if (run) { e.preventDefault(); run.click(); }
      } else {
        const netTarget = target && target.closest && target.closest('[data-net-node],[data-net-alert]');
        if (netTarget) {
          e.preventDefault();
          netTarget.dispatchEvent(new MouseEvent('click', { bubbles: true }));
        } else {
          const sortTh = target && target.closest && target.closest('th[data-k]');
          if (sortTh) { e.preventDefault(); sortTh.click(); return; }
          const interactive = target && target.closest && target.closest('input,button,a,select,textarea,[role="button"]');
          if (interactive) return;
          const row = target && target.closest && target.closest('tr[data-eidx],tr[data-aidx],tr[data-cidx],tr[data-idx],tr[data-hidx],tr[data-finding-id],tr[data-v1cid],tr[data-device]');
          if (row) { e.preventDefault(); row.click(); }
        }
      }
    }
    if (e.key === '/' && !/input|textarea|select/i.test((e.target && e.target.tagName) || '')) {
      const q = document.getElementById('search');
      if (q && !document.getElementById('toolbar').hidden) { e.preventDefault(); q.focus(); }
    }
  });
  document.getElementById('reportBtn').addEventListener('click', () => {
    const p = new URLSearchParams({ format: 'html' });
    if (currentSearch()) p.set('q', currentSearch());
    const since = sinceISO(s().range); if (since) p.set('since', since);
    if (currentType()) p.set('event_type', currentType());
    window.open('/api/report?' + p.toString(), '_blank');
  });
  document.getElementById('flyClose').addEventListener('click', () => { document.getElementById('flyout').hidden = true; });
  document.querySelectorAll('[data-modal-close]').forEach((el) => {
    el.addEventListener('click', () => { document.getElementById('flyout').hidden = true; });
  });
  if (s().siemAvailable !== false) {
    api.stream((ev) => { scheduleReload(); if (ev && ev.event_type === 'alert') scheduleAlertReload(); }, (ok) => store.set({ live: ok }));
  }
  setInterval(() => {
    if (s().siemAvailable === false) return;
    if (!canBackgroundRefresh() || document.hidden) return;
    // Keep the overview fresh, and relative times ("3m ago") honest on the
    // read-only dashboards that have no other auto-refresh. Stateful views
    // (cases, events, alerts, settings) are deliberately left alone so a tick
    // never resets pagination or unsaved form state.
    if (s().view === 'siem') load();
    else if (['network', 'mitre'].includes(s().view)) loadRoute(true);
  }, 60000);

  // saved objects (dashboards/searches)
  const menu = document.getElementById('savedMenu');
  document.getElementById('saveBtn').addEventListener('click', async () => {
    const name = await openNameDialog({
      title: 'Save current view',
      label: 'View name',
      value: s().sec + ' — ' + (currentSearch() || 'all'),
      submit: 'Save view',
    });
    if (!name) return;
    const payload = {
      sec: s().sec, view: s().view, q: currentSearch(),
      range: s().range, eventType: currentType(), sort: s().sort,
      page: s().page, groupField: s().groupField, geoField: s().geoField,
      events: s().events ? { host: s().events.host || '', source: s().events.source || '' } : undefined,
      alerts: s().alerts ? { severity: s().alerts.severity || '', ackStatus: s().alerts.ackStatus || '' } : undefined,
    };
    const r = await api.createObject('dashboard', name, payload);
    if (r) { C.toast('View saved.', 'ok'); }
    else C.toast('The view could not be saved.', 'bad');
  });
  document.getElementById('savedBtn').addEventListener('click', async () => {
    menu.hidden = !menu.hidden;
    if (menu.hidden) return;
    const objs = (await api.listObjects('dashboard')).concat(await api.listObjects('search'));
    menu.innerHTML = objs.length ? objs.map((o) => `<div class="savedrow"><span class="sn">${esc(o.name)}</span><span class="st">${esc(o.type)}</span><button class="btn" data-load="${o.id}">Load</button><button class="btn" data-del="${o.id}">✕</button></div>`).join('') : '<div class="empty">none saved</div>';
    menu.querySelectorAll('[data-load]').forEach((b) => b.addEventListener('click', async () => {
      const o = await api.getObject(b.dataset.load); if (!o) return;
      const p = o.payload || {};
      const view = p.view || (p.sec === 'events' ? 'events' : p.sec === 'alerts' ? 'alerts' : p.sec === 'network' ? 'network' : p.sec === 'hunting' ? 'hunting' : 'siem');
      const patch = {
        sec: p.sec || 'overview', view, q: p.q || '', range: p.range || 'today',
        eventType: p.eventType || '', page: p.page || 0, sort: p.sort || s().sort,
        groupField: p.groupField || 'data.src_ip', geoField: p.geoField || 'data.geoip.src_ip.iso',
      };
      if (view === 'events') patch.events = { q: p.q || '', eventType: p.eventType || '', host: (p.events && p.events.host) || '', source: (p.events && p.events.source) || '', page: p.page || 0, pageSize: 50, data: undefined, error: null };
      if (view === 'alerts') patch.alerts = { q: p.q || '', severity: (p.alerts && p.alerts.severity) || '', ackStatus: (p.alerts && p.alerts.ackStatus) || '', selected: [], page: p.page || 0, pageSize: 25, data: undefined, summary: undefined, error: null };
      if (view === 'hunting') patch.hunt = { ...(s().hunt || {}), q: p.q || '', eventType: p.eventType || '', page: 0, data: undefined };
      store.set(patch);
      menu.hidden = true;
      syncHash();
      syncControls();
      load();
    }));
    menu.querySelectorAll('[data-del]').forEach((b) => b.addEventListener('click', async () => {
      const row = b.closest('.savedrow');
      const name = row && row.querySelector('.sn') ? row.querySelector('.sn').textContent : 'this saved view';
      const ok = await confirmDialog({ title: 'Delete saved view', body: `<p>Delete <b>${esc(name)}</b>? This does not delete any events.</p>`, confirmLabel: 'Delete view', danger: true });
      if (!ok) return;
      await api.deleteObject(b.dataset.del);
      if (row) row.remove();
    }));
  });
  // data-view / field picker
  const fmenu = document.getElementById('fieldsMenu');
  document.getElementById('fieldsBtn').addEventListener('click', async () => {
    fmenu.hidden = !fmenu.hidden;
    if (fmenu.hidden) return;
    const fl = (await api.fields()).filter((f) => !/^data\.__?/.test(f.name));
    const withCurrent = (sel, list) => {
      const names = list.map((f) => f.name);
      if (sel && !names.includes(sel)) names.unshift(sel);
      return names;
    };
    const opts = (sel, names) => names.map((name) => `<option value="${esc(name)}" ${name === sel ? 'selected' : ''}>${esc(name)}</option>`).join('');
    const grpNames = withCurrent(s().groupField, fl);
    const geoNames = withCurrent(s().geoField, fl.filter((f) => /geoip|country|\.iso$/i.test(f.name)));
    fmenu.innerHTML = `<div class="fldhead">Aggregate fields</div>
      <label class="fldrow">Group by<select id="grpSel" class="sel">${opts(s().groupField, grpNames)}</select></label>
      <label class="fldrow">Map by<select id="geoSel" class="sel">${opts(s().geoField, geoNames)}</select></label>
      <div class="fldhead" style="margin-top:8px">Available fields (${fl.length})</div>
      <div class="fldlist">${fl.map((f) => `<span class="fldtag">${esc(f.name)}</span>`).join('')}</div>`;
    const g = fmenu.querySelector('#grpSel'); if (g) g.addEventListener('change', (e) => { store.set({ groupField: e.target.value, page: 0 }); load(); });
    const gm = fmenu.querySelector('#geoSel'); if (gm) gm.addEventListener('change', (e) => { store.set({ geoField: e.target.value }); load(); });
  });
  document.body.dataset.booted = 'true';
}

window.addEventListener('pageshow', (event) => {
  if (event.persisted) {
    document.body.dataset.booted = '';
    location.reload();
  }
});

boot().catch((err) => {
  document.body.dataset.booted = 'true';
  showLogin('The console could not finish loading. Sign in again or reload.');
  console.error(err);
});
