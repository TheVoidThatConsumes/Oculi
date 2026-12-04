// main.js — app bootstrap: router + store + api(aggregations) + views
import * as api from './api.js';
import * as store from './store.js';
import * as router from './router.js';
import { renderSiem } from './views/siem.js';
import { renderSupply } from './views/supply.js';
import { renderCases } from './views/cases.js';
import { renderHunting } from './views/hunting.js';
import { renderMitre } from './views/mitre.js';
import { renderSettings, loadSettings, wireSettings } from './views/settings.js';
import { renderProtection, loadProtection, wireProtection, stopProtectionPolling } from './views/protection.js';
import { renderSetup, loadSetup, wireSetup } from './views/setup.js';
import { renderHeadless, loadHeadless, wireHeadless } from './views/headless.js';
import { renderAlerts } from './views/alerts.js';
import { renderEvents } from './views/events.js';
import { renderReports } from './views/reports.js';
import { renderScOverview } from './views/sc_overview.js';
import { renderNetwork } from './views/network.js';
import { renderDependencies } from './views/dependencies.js';

const $ = (s) => document.querySelector(s);
const esc = (x) => String(x ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
let mapView = { s: 1, cx: 380, cy: 180 }, reloadTimer = null, alertTimer = null, currentUser = null;

const s = () => store.state;
const secFilter = (sec) => sec === 'alerts' ? ['alert'] : (sec === 'network' ? ['flow', 'dns', 'http', 'tls', 'ssh'] : null);
const sinceISO = (range) => { const m = { '1h': 3600, '24h': 86400, '7d': 604800, '30d': 2592000 }[range]; return m ? new Date(Date.now() - m * 1000).toISOString() : null; };
const intervalFor = (range) => ({ '1h': 60, '24h': 900, '7d': 10800, '30d': 43200 }[range] || 3600);
const mapSort = (k) => ({ timestamp: 'ts', ts: 'ts', event_type: 'event_type', source: 'source', host: 'host' }[k] || 'ts');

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
  q.aggs = [
    { name: 'over_time', type: 'date_histogram', interval: q.interval, split: 'event_type' },
    { name: 'types', type: 'terms', field: 'event_type', size: 10 },
    { name: 'sources', type: 'terms', field: (s().groupField || 'data.src_ip'), size: 12 },
    { name: 'src_card', type: 'cardinality', field: 'data.src_ip' },
    { name: 'hosts_card', type: 'cardinality', field: 'host' },
    { name: 'countries', type: 'terms', field: (s().geoField || 'data.geoip.src_ip.iso'), size: 60 },
    { name: 'countries_dst', type: 'terms', field: 'data.geoip.dest_ip.iso', size: 60 },
  ];
  return q;
}

async function load() {
  if (s().view === 'cases') { try { store.set({ cases: await api.cases(s().caseWindow) }); } catch (e) { store.set({ error: e.message }); } return; }
  if (s().view === 'hunting') { await loadHunting(); return; }
  if (s().view === 'mitre') {
    try { store.set({ mitre: await api.mitre(), error: null }); }
    catch (e) { store.set({ error: e.message }); }
    return;
  }
  if (s().view === 'status') {
    // Legacy section name: settings owns runtime health now.
    store.set({ view: 'settings', sec: 'settings' });
    await loadSettings();
    return;
  }
  if (s().view === 'settings') {
    await loadSettings();
    if (s().settingsSub === 'protection') await loadProtection();
    return;
  }
  if (s().view === 'setup') { await loadSetup(); return; }
  if (s().view === 'headless') { await loadHeadless(); return; }
  if (s().view === 'events') { await loadEvents(); return; }
  if (s().view === 'alerts') { await loadAlerts(); return; }
  if (s().view === 'network') { await loadNetwork(); return; }
  if (s().view === 'sc' || s().view === 'dependencies' || s().view === 'reports' || s().view === 'sc-overview') { await loadReports(); return; }
  if (s().view !== 'siem') { store.set({}); return; }
  try {
    const [res, wyrm] = await Promise.all([api.search(query()), loadWyrmwood()]);
    store.set({ data: res, wyrm, error: null });
  } catch (e) { store.set({ error: e.message }); }
}

async function loadWyrmwood() {
  const q = {
    size: 50, offset: 0, event_types: ['alert'],
    filters: [{ field: 'source', op: 'in',
                value: ['wyrm', 'wyrm-ids', 'wyrm-vpn', 'wyrm-honeypot',
                        'wyrm-rf'] }],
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
  const since = sinceISO(s().range); if (since) {
    q.since = since; healthQ.since = since;
  }
  try {
    const [alerts, status, health] = await Promise.all([
      api.search(q), api.status(), api.search(healthQ)]);
    return { alerts, status, health: (health.hits || [])[0] || null };
  } catch (_) {
    return { alerts: null, status: null, health: null };
  }
}

async function loadReports() {
  try { store.set({ reports: await api.reports() }); }
  catch (e) { store.set({ error: e.message }); }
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
    size: e.pageSize || 50, offset: (e.page || 0) * (e.pageSize || 50),
    sort: 'ts', order: 'desc',
    aggs: [{ name: 'types', type: 'terms', field: 'event_type', size: 20 }],
  };
  if (e.q) q.q = e.q;
  if (e.eventType) q.event_type = e.eventType;
  const since = sinceISO(s().range); if (since) q.since = since;
  try { store.set({ events: { ...s().events, data: await api.search(q) } }); }
  catch (err) { store.set({ error: err.message }); }
}

async function loadAlerts(live = false) {
  const a = s().alerts || {};
  const q = {
    size: a.pageSize || 10, offset: (a.page || 0) * (a.pageSize || 10),
    event_type: 'alert', sort: 'ts', order: 'desc',
  };
  if (a.q) q.q = a.q;
  if (a.severity) q.filters = [{ field: 'data.alert.severity_label', op: 'eq', value: a.severity }];
  const since = sinceISO(s().range); if (since) q.since = since;
  try {
    const prevTop = a.data && a.data.hits && a.data.hits[0] ? a.data.hits[0].timestamp : null;
    const [summary, data] = await Promise.all([api.alertsSummary(), api.search(q)]);
    const top = data && data.hits && data.hits[0] ? data.hits[0].timestamp : null;
    const fresh = !!live && !!top && (!prevTop || String(top) > String(prevTop));
    store.set({ alerts: { ...s().alerts, summary, data, error: null, fresh } });
  } catch (e) { store.set({ alerts: { ...s().alerts, error: e.message } }); }
}

async function loadNetwork() {
  const q = {
    size: 1, offset: 0,
    event_types: ['flow', 'dns', 'http', 'tls', 'ssh'],
    interval: intervalFor(s().range),
    aggs: [
      { name: 'types', type: 'terms', field: 'event_type', size: 10 },
      { name: 'src', type: 'terms', field: 'data.src_ip', size: 10 },
      { name: 'dst', type: 'terms', field: 'data.dest_ip', size: 10 },
      { name: 'ports', type: 'terms', field: 'data.dest_port', size: 10 },
      { name: 'dns', type: 'terms', field: 'data.dns.query', size: 10 },
      { name: 'sni', type: 'terms', field: 'data.tls.sni', size: 10 },
      { name: 'hosts', type: 'terms', field: 'host', size: 12 },
      { name: 'src_card', type: 'cardinality', field: 'data.src_ip' },
      { name: 'dst_card', type: 'cardinality', field: 'data.dest_ip' },
      { name: 'host_card', type: 'cardinality', field: 'host' },
      { name: 'over_time', type: 'date_histogram', interval: intervalFor(s().range), split: 'event_type' },
    ],
  };
  const since = sinceISO(s().range); if (since) q.since = since;
  try { store.set({ network: { data: await api.search(q) } }); }
  catch (e) { store.set({ network: { error: e.message } }); }
}

async function loadHunting() {
  const h = s().hunt || {};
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
  const q = { size: h.pageSize || 25, offset: (h.page || 0) * (h.pageSize || 25), sort: 'ts', order: 'desc', filters };
  if (h.q) q.q = h.q;
  if (h.eventType) q.event_type = h.eventType;
  const since = sinceISO(s().range); if (since) q.since = since;
  try { const data = await api.search(q); store.set({ hunt: { ...s().hunt, data, error: null } }); }
  catch (e) { store.set({ hunt: { ...s().hunt, error: e.message } }); }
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
  if (run) run.addEventListener('click', () => { const h = readHuntForm(); h.page = 0; store.set({ hunt: { ...h } }); loadHunting(); });
  const add = document.querySelector('[data-hunt="add"]');
  if (add) add.addEventListener('click', () => {
    const h = readHuntForm(); h.filters = (h.filters || []).concat([{ field: h.fields && h.fields[0] || 'data.src_ip', op: 'contains', value: '' }]);
    store.set({ hunt: { ...h } });
  });
  const clear = document.querySelector('[data-hunt="clear"]');
  if (clear) clear.addEventListener('click', () => {
    const h = s().hunt || {};
    store.set({ hunt: { q: '', eventType: '', filters: [], page: 0, pageSize: h.pageSize || 25, data: null, fields: h.fields, typeNames: h.typeNames } });
  });
  document.querySelectorAll('[data-hunt-del]').forEach((b) => b.addEventListener('click', () => {
    const h = readHuntForm(); h.filters.splice(parseInt(b.dataset.huntDel, 10), 1); store.set({ hunt: { ...h } });
  }));
  document.querySelectorAll('[data-hunt-pg]').forEach((b) => b.addEventListener('click', () => {
    const h = readHuntForm(); h.page = Math.max(0, (h.page || 0) + parseInt(b.dataset.huntPg, 10)); store.set({ hunt: { ...h } }); loadHunting();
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
    q: params.get('q') || '', range: params.get('range') || 'all',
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
      page: parseInt(params.get('page') || '0', 10) || 0,
    };
  }
  if (v === 'alerts') {
    patch.alerts = {
      ...(s().alerts || {}),
      q: params.get('q') || '', severity: params.get('sev') || '',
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
      || v === 'settings' || v === 'setup' || v === 'headless'
      || v === 'alerts' || v === 'events' || v === 'network'
      || v === 'reports' || v === 'sc-overview') load(); else render();
}
function syncControls() {
  const q = $('#search');
  if (q && q.value !== (s().q || '')) q.value = s().q || '';
  const r = $('#range');
  if (r && r.value !== (s().range || 'all')) r.value = s().range || 'all';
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
    if (s().alerts && s().alerts.page) p.set('page', String(s().alerts.page));
  } else if (s().view === 'events') {
    if (s().events && s().events.q) p.set('q', s().events.q);
    if (s().events && s().events.eventType) p.set('type', s().events.eventType);
    if (s().events && s().events.page) p.set('page', String(s().events.page));
  } else if (!['sc', 'dependencies', 'reports', 'sc-overview', 'settings', 'setup', 'headless'].includes(s().view)) {
    if (s().q) p.set('q', s().q);
    if (s().eventType) p.set('type', s().eventType);
    if (s().page) p.set('page', String(s().page));
  }
  if (s().view === 'setup' && s().setupStep !== null && s().setupStep !== undefined) {
    p.set('step', String(s().setupStep));
  }
  if (s().range && s().range !== 'all') p.set('range', s().range);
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
function render() {
  const scMode = ['sc', 'dependencies', 'reports', 'sc-overview'].includes(s().view);
  const logoMark = document.getElementById('logoMark');
  if (logoMark) logoMark.classList.toggle('web', scMode);
  const logoName = document.getElementById('logoName');
  if (logoName) logoName.textContent = scMode ? 'GOSSAMER' : 'OCELLI';
  document.title = scMode ? 'GOSSAMER' : 'OCELLI';
  const siemNav = document.getElementById('nav-siem');
  const scNav = document.getElementById('nav-sc');
  if (siemNav) siemNav.hidden = scMode;
  if (scNav) scNav.hidden = !scMode;
  if (s().siemAvailable === false && !scMode) {
    if (siemNav) siemNav.hidden = true;
    if (scNav) scNav.hidden = true;
  }
  document.querySelectorAll('.nav[data-sec]').forEach((n) => n.classList.toggle('on', n.dataset.sec === s().sec));
  document.querySelectorAll('.tab').forEach((t) => {
    if (t.dataset.view === 'siem') t.hidden = s().siemAvailable === false;
    t.classList.toggle('on', t.dataset.view === (scMode ? 'sc' : 'siem'));
  });
  const offline = !!s().error || s().live === false;
  const standalone = s().siemAvailable === false;
  $('#liveTxt').textContent = standalone ? 'Standalone' : offline ? 'Offline' : 'Live';
  $('#live').className = 'live' + (standalone ? ' warn' : offline ? ' bad' : '');
  const app = $('#app');
  const noSiem = standalone && !scMode && !['settings', 'setup', 'headless'].includes(s().view);
  let html = noSiem ? `<div class="big standalone">
      <div class="eyebrow">Standalone Web</div>
      <h2>Ocelli SIEM is not connected</h2>
      <p>Supply Chain works now. The SIEM tab and its data stay hidden until an Ocelli server registers them through <span class="mono">GET /tabs</span>. No SIEM data is fabricated.</p>
      <div class="standalone-grid">
        <div><h3>Supply Chain</h3><p>Upload or open a Gossamer report, inspect findings and dependencies, and keep working without Ocelli.</p><a class="btn pri" href="#/sc-overview">Open Supply Chain</a></div>
        <div><h3>Connect Ocelli</h3><p>Install the Ocelli server, point its <span class="mono">web.dir</span> at the gossamer-web assets, and open the same origin. Ocelli registers the SIEM tab automatically.</p><a class="btn" href="#/setup">Setup &amp; connection guidance</a></div>
      </div>
    </div>`
    : s().view === 'setup' ? renderSetup(s())
    : s().view === 'headless' ? renderHeadless(s())
    : s().view === 'cases' ? renderCases(s())
    : s().view === 'hunting' ? renderHunting(s())
    : s().view === 'mitre' ? renderMitre(s())
    : s().view === 'settings' ? (s().settingsSub === 'protection' ? renderProtection(s()) : renderSettings(s()))
    : s().view === 'alerts' ? renderAlerts(s())
    : s().view === 'events' ? renderEvents(s())
    : s().view === 'network' ? renderNetwork(s())
    : s().view === 'dependencies' ? renderDependencies(s())
    : s().view === 'reports' ? renderReports(s())
    : s().view === 'sc-overview' ? renderScOverview(s())
    : (s().view === 'siem' ? renderSiem(s(), s().data, s().geo) : renderSupply(s()));
  if (standalone && scMode) {
    html = `<div class="standalone-banner" role="status"><span class="cap-badge warn"><span class="d" aria-hidden="true"></span>Standalone</span><span>SIEM is not connected. Supply Chain works without Ocelli.</span><a class="btn" href="#/setup">Connect guidance</a></div>` + html;
  }
  app.innerHTML = html;
  applyMap(); wireMap(); syncHash();
  if (s().view === 'hunting') wireHunting();
  if (s().view === 'setup') wireSetup();
  if (s().view === 'headless') wireHeadless();
  if (s().view === 'settings') {
    if (s().settingsSub === 'protection') wireProtection();
    else wireSettings();
  }
  if (!(s().view === 'settings' && s().settingsSub === 'protection')) stopProtectionPolling();
}

function applyMap() {
  const svg = document.getElementById('mapsvg'); if (!svg) return;
  const W = 760, H = 360, s = mapView.s, vw = W / s, vh = H / s;
  mapView.cx = Math.max(vw / 2, Math.min(W - vw / 2, mapView.cx));
  mapView.cy = Math.max(vh / 2, Math.min(H - vh / 2, mapView.cy));
  svg.setAttribute('viewBox', `${(mapView.cx - vw / 2).toFixed(1)} ${(mapView.cy - vh / 2).toFixed(1)} ${vw.toFixed(1)} ${vh.toFixed(1)}`);
}
function wireMap() {
  const svg = document.getElementById('mapsvg'); if (!svg || svg._wired) return; svg._wired = true;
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
  svg.addEventListener('mousedown', (e) => { drag = { x: e.clientX, y: e.clientY, cx: mapView.cx, cy: mapView.cy }; svg.style.cursor = 'grabbing'; });
  window.addEventListener('mousemove', (e) => { if (!drag) return; const r = svg.getBoundingClientRect(); const W = 760, H = 360, s = mapView.s;
    mapView.cx = drag.cx - (e.clientX - drag.x) * (W / s) / r.width; mapView.cy = drag.cy - (e.clientY - drag.y) * (H / s) / r.height; applyMap(); });
  window.addEventListener('mouseup', () => { drag = null; svg.style.cursor = 'grab'; });
}
function scheduleReload() {
  if (reloadTimer) return;
  reloadTimer = setTimeout(() => {
    reloadTimer = null;
    if (document.hidden) return;                       // no work for a hidden tab
    if (s().view === 'siem') load();
  }, 2500);                                            // coalesce bursts of SSE events
}
function scheduleAlertReload() {
  if (alertTimer) return;
  alertTimer = setTimeout(() => {
    alertTimer = null;
    if (document.hidden) return;
    const fly = document.getElementById('flyout');
    if (fly && !fly.hidden) return;                       // don't clobber an open triage form
    if (s().view === 'alerts' && (s().alerts.page || 0) === 0) loadAlerts(true);
  }, 1500);
}

function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }

function openAlert(ev) {
  const f = document.getElementById('flyout');
  const d = ev.data || {}; const al = d.alert || {};
  document.getElementById('flyTitle').textContent = (al.severity_label || 'alert') + ' · ' + (al.signature || 'alert');
  const body = document.getElementById('flyBody');
  const opt = (v) => `<option value="${v}"${(ev.ack_status || 'open') === v ? ' selected' : ''}>${v}</option>`;
  body.innerHTML = `<div class="caseform">
    <div class="cfrow">
      <label>Status<select id="alertStatus" class="sel">${opt('open')}${opt('ack')}${opt('closed')}</select></label>
      <label>Assignee<input id="alertAssignee" class="search" value="${esc(ev.ack_assignee || '')}" placeholder="analyst"></label>
    </div>
    <label class="cfnote">Note<textarea id="alertNote" class="search" rows="3">${esc(ev.ack_note || '')}</textarea></label>
    <div class="cfactions"><button class="btn pri" id="alertSave">Save</button><span id="alertMsg" class="loginerr"></span></div>
    <div class="cftl">${esc(JSON.stringify(ev, null, 2))}</div>
  </div>`;
  f.hidden = false;
  document.getElementById('alertSave').addEventListener('click', async () => {
    const payload = {
      status: document.getElementById('alertStatus').value,
      assignee: document.getElementById('alertAssignee').value.trim(),
      note: document.getElementById('alertNote').value,
    };
    const r = await api.updateAlert(ev._eid, payload);
    if (r) { ev.ack_status = r.status; ev.ack_assignee = r.assignee; ev.ack_note = r.note; f.hidden = true; loadAlerts(); }
    else { const m = document.getElementById('alertMsg'); if (m) m.textContent = 'Not permitted or failed'; }
  });
}

async function openCaseById(id) {
  let target = (s().cases || []).find((c) => c.id === id);
  if (!target) target = (await api.cases(0)).find((c) => c.id === id);
  if (target) openCase(target);
}

function openCase(g) {
  const f = document.getElementById('flyout');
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
  body.innerHTML = `<div class="caseform">
    <div class="cfrow">
      <label>Status<select id="caseStatus" class="sel">${opt('open')}${opt('ack')}${opt('closed')}</select></label>
      <label>Assignee<input id="caseAssignee" class="search" value="${esc(g.assignee || '')}" placeholder="analyst"></label>
      <label>Due<input type="date" id="caseDue" class="sel" value="${esc((g.due || '').slice(0, 10))}"></label>
    </div>
    <label class="cfnote">Note<textarea id="caseNote" class="search" rows="3">${esc(g.note || '')}</textarea></label>
    <div class="cfactions"><button class="btn pri" id="caseSave">Save</button><button class="btn" id="caseExport">Export JSON</button><span id="caseMsg" class="loginerr"></span></div>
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
    <div class="cfnote"><b>Related cases</b><div id="caseRelated">loading…</div></div>
    ${others.length ? `<div class="cfrow"><label>Merge into<select id="caseMergeTarget" class="sel">${mergeOptions}</select></label></div>
    <div class="cfactions"><button class="btn" id="caseMerge">Merge this case</button><span id="caseMergeMsg" class="loginerr"></span></div>` : ''}
  </div>`;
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
      title: g.title,
      host: g.host,
    };
    const r = await api.updateCase(g.id, payload);
    if (r) { g.status = r.status; g.assignee = r.assignee; g.note = r.note; g.due = r.due; f.hidden = true; load(); }
    else { const m = document.getElementById('caseMsg'); if (m) m.textContent = 'Not permitted or failed'; }
  });
}

function onClick(e) {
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
      const name = (rep.repo || 'report') + ' · ' + new Date().toLocaleString();
      const r = await api.saveReport(name, rep);
      if (r) { store.set({ reportId: r.id }); await loadReports(); }
      else alert('Save failed');
    })();
    return;
  }
  const reportLoad = e.target.closest('[data-report-load]');
  if (reportLoad) { loadReportById(parseInt(reportLoad.dataset.reportLoad, 10)); return; }
  const reportDel = e.target.closest('[data-report-del]');
  if (reportDel) {
    (async () => { await api.deleteReport(reportDel.dataset.reportDel); await loadReports(); })();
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
    a.page = 0; store.set({ alerts: { ...a } }); loadAlerts(); return;
  }
  const alertSearch = e.target.closest('[data-alert-search]');
  if (alertSearch) {
    const a = s().alerts || {}; const q = document.getElementById('alertQ');
    a.q = q ? q.value.trim() : ''; a.page = 0; store.set({ alerts: { ...a } }); loadAlerts(); return;
  }
  const alertClear = e.target.closest('[data-alert-clear]');
  if (alertClear) { store.set({ alerts: { ...(s().alerts || {}), q: '', severity: '', page: 0 } }); loadAlerts(); return; }
  const alertPg = e.target.closest('[data-alert-pg]');
  if (alertPg) {
    const a = s().alerts || {}; a.page = Math.max(0, (a.page || 0) + parseInt(alertPg.dataset.alertPg, 10));
    store.set({ alerts: { ...a } }); loadAlerts(); return;
  }
  const alertSig = e.target.closest('[data-alert-sig]');
  if (alertSig) { location.hash = '#/hunting?type=alert&q=' + encodeURIComponent(alertSig.dataset.alertSig); return; }
  const eventType = e.target.closest('[data-event-type]');
  if (eventType) {
    const ev = s().events || {};
    ev.eventType = ev.eventType === eventType.dataset.eventType ? '' : eventType.dataset.eventType;
    ev.page = 0; store.set({ events: { ...ev } }); loadEvents(); return;
  }
  const eventSearch = e.target.closest('[data-event-search]');
  if (eventSearch) {
    const ev = s().events || {}; const q = document.getElementById('eventQ');
    ev.q = q ? q.value.trim() : ''; ev.page = 0; store.set({ events: { ...ev } }); loadEvents(); return;
  }
  const eventClear = e.target.closest('[data-event-clear]');
  if (eventClear) { store.set({ events: { ...(s().events || {}), q: '', eventType: '', page: 0 } }); loadEvents(); return; }
  const eventPg = e.target.closest('[data-event-pg]');
  if (eventPg) {
    const ev = s().events || {}; ev.page = Math.max(0, (ev.page || 0) + parseInt(eventPg.dataset.eventPg, 10));
    store.set({ events: { ...ev } }); loadEvents(); return;
  }
  const erow = e.target.closest('#app tbody tr[data-eidx]');
  if (erow) {
    const i = parseInt(erow.dataset.eidx, 10);
    const ev = s().events && s().events.data && s().events.data.hits && s().events.data.hits[i];
    if (ev) {
      const f = document.getElementById('flyout');
      document.getElementById('flyTitle').textContent = (ev.event_type || '') + ' · ' + (ev.source || '');
      document.getElementById('flyBody').textContent = JSON.stringify(ev, null, 2);
      f.hidden = false;
    }
    return;
  }
  const huntSave = e.target.closest('[data-hunt-save]');
  if (huntSave) {
    (async () => {
      const h = readHuntForm();
      const name = prompt('Save hunt as:', (h.q || 'hunt') + (h.eventType ? ' · ' + h.eventType : ''));
      if (!name) return;
      const payload = { q: h.q || '', eventType: h.eventType || '', filters: h.filters || [], range: s().range, pageSize: h.pageSize || 25 };
      const r = await api.createObject('hunt', name, payload);
      if (r) { h.saved = await api.listObjects('hunt'); store.set({ hunt: { ...h } }); }
      else alert('Save failed');
    })();
    return;
  }
  const huntLoad = e.target.closest('[data-hunt-load]');
  if (huntLoad) {
    (async () => {
      const o = await api.getObject(huntLoad.dataset.huntLoad); if (!o) return;
      const p = o.payload || {};
      store.set({ range: p.range || 'all', sec: 'hunting', view: 'hunting',
        hunt: { ...(s().hunt || {}), q: p.q || '', eventType: p.eventType || '', filters: p.filters || [], page: 0, data: null } });
      loadHunting();
    })();
    return;
  }
  const huntDel = e.target.closest('[data-hunt-del]');
  if (huntDel) {
    (async () => {
      await api.deleteObject(huntDel.dataset.huntDel);
      const h = s().hunt || {}; h.saved = await api.listObjects('hunt'); store.set({ hunt: { ...h } });
    })();
    return;
  }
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
  const row = e.target.closest('#app tbody tr[data-idx]'); if (row) { const i = parseInt(row.dataset.idx, 10); const ev = s().data && s().data.hits && s().data.hits[i]; if (ev) { const f = document.getElementById('flyout'); document.getElementById('flyTitle').textContent = (ev.event_type || '') + ' · ' + (ev.source || ''); document.getElementById('flyBody').textContent = JSON.stringify(ev, null, 2); f.hidden = false; } return; }
  const hrow = e.target.closest('#app tbody tr[data-hidx]'); if (hrow) { const i = parseInt(hrow.dataset.hidx, 10); const ev = s().hunt && s().hunt.data && s().hunt.data.hits && s().hunt.data.hits[i]; if (ev) { const f = document.getElementById('flyout'); document.getElementById('flyTitle').textContent = (ev.event_type || '') + ' · ' + (ev.source || ''); document.getElementById('flyBody').textContent = JSON.stringify(ev, null, 2); f.hidden = false; } return; }
  const loadReport = e.target.closest('[data-act="load-report"]'); if (loadReport) { const f = document.getElementById('file'); if (f) f.click(); return; }
  const nav = e.target.closest('.nav[data-sec]'); if (nav) { router.go(nav.dataset.sec); return; }
  const tab = e.target.closest('.tab[data-view]'); if (tab) { router.go(tab.dataset.view === 'sc' ? 'sc-overview' : 'overview'); return; }
  const pill = e.target.closest('.pill[data-type]'); if (pill) { store.set({ eventType: s().eventType === pill.dataset.type ? '' : pill.dataset.type, page: 0 }); load(); return; }
  const pg = e.target.closest('.pg[data-pg]'); if (pg) { store.set({ page: Math.max(0, s().page + parseInt(pg.dataset.pg)) }); load(); return; }
  const th = e.target.closest('th[data-k]'); if (th) { const k = th.dataset.k; store.set({ sort: s().sort.key === k ? { key: k, dir: -s().sort.dir } : { key: k, dir: 1 }, page: 0 }); load(); return; }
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
      window.GossamerWeb.load({ findings, repo: (Array.isArray(o) ? 'merged' : o.repo), timestamp: (Array.isArray(o) ? null : o.timestamp) });
    }).catch((err) => alert('Bad report: ' + err.message));
}

async function exportCsv() {
  let rows;
  if (s().view === 'sc') {
    const f = (s().report && s().report.findings) || [];
    rows = [['severity', 'id', 'category', 'title', 'location']].concat(f.map((x) => [x.severity, x.id, x.category || '', x.title, x.location || '']));
  } else {
    // Export the whole current result set (capped), not just the visible page.
    let h = (s().data && s().data.hits) || [];
    try {
      const q = Object.assign(query(), { size: 5000, offset: 0, aggs: [] });
      h = (await api.search(q)).hits || h;
    } catch (_) { /* fall back to the current page */ }
    rows = [['timestamp', 'event_type', 'source', 'host', 'data']].concat(
      h.map((e) => [e.timestamp || '', e.event_type, e.source || '', e.host || '', JSON.stringify(e.data || {})]),
    );
  }
  // Quote cells and neutralise spreadsheet formulas (=, +, -, @) so an
  // attacker-controlled log field cannot execute when the CSV is opened.
  const csvCell = (c) => {
    let s = String(c);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  };
  const csv = rows.map((r) => r.map(csvCell).join(',')).join('\n');
  const u = URL.createObjectURL(new Blob([csv], { type: 'text/csv' })); const a = document.createElement('a'); a.href = u; a.download = 'ocelli-export.csv'; a.click(); URL.revokeObjectURL(u);
}

// embedding API for other suite tools
window.GossamerWeb = {
  load: (o) => { store.set({ report: norm(o), reportId: null, diff: null, view: 'sc' }); router.go('findings'); },
  show: (v) => router.go(v === 'sc' ? 'findings' : 'overview'),
};

function showLogin(msg) {
  const box = document.getElementById('login');
  if (!box) return;
  box.hidden = false;
  const err = document.getElementById('loginErr');
  if (err && msg) err.textContent = msg;
  const u = document.getElementById('loginUser');
  if (u) u.focus();
}

function onUnauthorized() {
  currentUser = null;
  showLogin('');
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
  window.addEventListener('ocelli:unauthorized', onUnauthorized);
  currentUser = await api.me();
  renderUser();
  const probe = await api.tabsProbe();
  const hasSiem = probe.tabs.some((t) => t && (t.view === 'siem' || t.id === 'ocelli'));
  // Do not notify subscribers yet: a render before applyHash() would
  // syncHash() the still-default SIEM state over a deep link.
  store.state.siemAvailable = hasSiem;
  store.state.standalone = !hasSiem;
  if (!hasSiem && (!location.hash || location.hash === '#/overview')) {
    history.replaceState(null, '', '#/sc-overview');
  }
  if (!currentUser) showLogin('');
  const authCfg = hasSiem ? await api.authConfig() : null;
  const loginForm = document.getElementById('loginForm');
  if (loginForm && authCfg) {
    const providers = [
      ['oidc', '/auth/oidc/start'],
      ['saml', '/auth/saml/start'],
    ];
    const err = document.getElementById('loginErr');
    providers.forEach(([key, href]) => {
      const p = authCfg[key];
      if (!p || !p.enabled) return;
      const sso = document.createElement('a');
      sso.className = 'btn pri';
      sso.style.cssText = 'display:block;text-align:center;margin:8px 0;text-decoration:none';
      sso.textContent = 'SIGN IN';
      sso.href = href + '?next=' + encodeURIComponent('/');
      loginForm.insertBefore(sso, err);
    });
  }
  const otpToggle = document.getElementById('otpToggle');
  const otpField = document.getElementById('otpField');
  const otpInput = document.getElementById('loginOtp');
  if (loginForm && authCfg && authCfg.local === false) {
    ['loginUser', 'loginPass', 'loginOtp'].forEach((id) => {
      const el = document.getElementById(id); if (el) el.parentElement.hidden = true;
    });
    if (otpToggle) otpToggle.parentElement.hidden = true;
    const submit = loginForm.querySelector('button[type="submit"]');
    if (submit) submit.hidden = true;
  }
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
    if (err) err.textContent = '';
    const otpEl = document.getElementById('loginOtp');
    const otpValue = otpEl ? (otpEl.dataset.raw ?? otpEl.value ?? '') : '';
    const res = await api.login(
      document.getElementById('loginUser').value.trim(),
      document.getElementById('loginPass').value,
      String(otpValue).trim(),
    );
    if (res.ok) { location.reload(); return; }
    if (res.error === 'mfa_required') {
      if (err) err.textContent = 'Enter your authenticator or recovery code';
      if (otpField && otpToggle) {
        otpField.hidden = false;
        otpToggle.setAttribute('aria-expanded', 'true');
      }
      if (otpInput) otpInput.focus();
      return;
    }
    if (err) err.textContent = 'Invalid username, password, or code';
  });
  const avatar = document.getElementById('avatar');
  const umenu = document.getElementById('userMenu');
  if (avatar && umenu) avatar.addEventListener('click', () => {
    umenu.hidden = !umenu.hidden;
    if (umenu.hidden) return;
    if (!currentUser) { showLogin(''); umenu.hidden = true; return; }
    umenu.innerHTML = `<div class="umhead">${esc(currentUser.username)} · ${esc(currentUser.role)} · tenant ${esc(currentUser.tenant || 'default')}</div>` +
      '<button class="btn" data-logout style="margin:4px 10px 8px">Sign out</button>';
    const out = umenu.querySelector('[data-logout]');
    if (out) out.addEventListener('click', async () => { await api.logout(); location.reload(); });
  });
  if (!location.hash || !/^#\//.test(location.hash)) history.replaceState(null, '', '#/overview');
  applyHash();
  $('#search').addEventListener('input', debounce((e) => { store.set({ q: e.target.value.trim(), page: 0 }); load(); }, 300));
  $('#range').addEventListener('change', (e) => { store.set({ range: e.target.value, page: 0 }); load(); });
  document.addEventListener('change', (e) => {
    if (e.target && e.target.id === 'caseWindow') {
      store.set({ caseWindow: parseInt(e.target.value, 10) || 0 });
      load();
    }
  });
  $('#loadBtn').addEventListener('click', () => $('#file').click());
  $('#file').addEventListener('change', onFile);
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
    if (!flyout.hidden) {
      flyReturn = document.activeElement;
      const close = document.getElementById('flyClose');
      if (close) close.focus();
    } else if (flyReturn) {
      flyReturn.focus();
      flyReturn = null;
    }
  }).observe(flyout, { attributes: true, attributeFilter: ['hidden'] });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !flyout.hidden) flyout.hidden = true;
  });
  document.getElementById('reportBtn').addEventListener('click', () => {
    const p = new URLSearchParams({ format: 'html' });
    if (s().q) p.set('q', s().q);
    const since = sinceISO(s().range); if (since) p.set('since', since);
    if (s().eventType) p.set('event_type', s().eventType);
    window.open('/api/report?' + p.toString(), '_blank');
  });
  document.getElementById('toolsBtn').addEventListener('click', () => {
    const t = document.getElementById('toolbar');
    t.hidden = !t.hidden;
    document.getElementById('toolsBtn').setAttribute(
      'aria-expanded', t.hidden ? 'false' : 'true');
  });
  document.getElementById('flyClose').addEventListener('click', () => { document.getElementById('flyout').hidden = true; });
  if (s().siemAvailable !== false) {
    api.stream((ev) => { scheduleReload(); if (ev && ev.event_type === 'alert') scheduleAlertReload(); }, (ok) => store.set({ live: ok }));
  }
  setInterval(() => {
    if (document.hidden) return;
    if (s().siemAvailable === false) return;
    if (s().view === 'siem') load();
  }, 20000);

  // saved objects (dashboards/searches)
  const menu = document.getElementById('savedMenu');
  document.getElementById('saveBtn').addEventListener('click', async () => {
    const name = prompt('Save current view as:', s().sec + ' — ' + (s().q || 'all'));
    if (!name) return;
    const payload = { sec: s().sec, q: s().q, range: s().range, eventType: s().eventType, sort: s().sort, page: s().page, groupField: s().groupField, geoField: s().geoField };
    const r = await api.createObject('dashboard', name, payload);
    alert(r ? 'Saved.' : 'Save failed');
  });
  document.getElementById('savedBtn').addEventListener('click', async () => {
    menu.hidden = !menu.hidden;
    if (menu.hidden) return;
    const objs = (await api.listObjects('dashboard')).concat(await api.listObjects('search'));
    menu.innerHTML = objs.length ? objs.map((o) => `<div class="savedrow"><span class="sn">${esc(o.name)}</span><span class="st">${esc(o.type)}</span><button class="btn" data-load="${o.id}">Load</button><button class="btn" data-del="${o.id}">✕</button></div>`).join('') : '<div class="empty">none saved</div>';
    menu.querySelectorAll('[data-load]').forEach((b) => b.addEventListener('click', async () => {
      const o = await api.getObject(b.dataset.load); if (!o) return;
      const p = o.payload || {};
      store.set({ sec: p.sec || 'overview', q: p.q || '', range: p.range || 'all', eventType: p.eventType || '', page: p.page || 0, sort: p.sort || s().sort, groupField: p.groupField || 'data.src_ip', geoField: p.geoField || 'data.geoip.src_ip.iso' });
      menu.hidden = true;
      syncHash();
      syncControls();
      load();
    }));
    menu.querySelectorAll('[data-del]').forEach((b) => b.addEventListener('click', async () => { await api.deleteObject(b.dataset.del); b.closest('.savedrow').remove(); }));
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
}

boot();
