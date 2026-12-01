// main.js — app bootstrap: router + store + api(aggregations) + views
import * as api from './api.js';
import * as store from './store.js';
import * as router from './router.js';
import { renderSiem } from './views/siem.js';
import { renderSupply } from './views/supply.js';

const $ = (s) => document.querySelector(s);
let mapScale = 1, reloadTimer = null;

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
    { name: 'over_time', type: 'date_histogram', interval: q.interval },
    { name: 'types', type: 'terms', field: 'event_type', size: 10 },
    { name: 'sources', type: 'terms', field: 'data.src_ip', size: 10 },
    { name: 'src_card', type: 'cardinality', field: 'data.src_ip' },
    { name: 'hosts_card', type: 'cardinality', field: 'host' },
    { name: 'countries', type: 'terms', field: 'data.geoip.src_ip.iso', size: 60 },
  ];
  return q;
}

async function load() {
  if (s().view !== 'siem') { store.set({}); return; }
  try { const res = await api.search(query()); store.set({ data: res, error: null }); }
  catch (e) { store.set({ error: e.message }); }
}

function render() {
  document.querySelectorAll('.nav[data-sec]').forEach((n) => n.classList.toggle('on', n.dataset.sec === s().sec));
  document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('on', t.dataset.view === (s().view === 'sc' ? 'sc' : 'siem')));
  $('#liveTxt').textContent = s().error ? 'Offline' : 'Live';
  $('#live').className = 'live' + (s().error ? ' bad' : '');
  const app = $('#app');
  app.innerHTML = s().view === 'siem' ? renderSiem(s(), s().data, s().geo) : renderSupply(s());
  const sv = document.getElementById('mapsvg'); if (sv && mapScale !== 1) sv.style.transform = 'scale(' + mapScale + ')';
}

function scheduleReload() { if (reloadTimer) return; reloadTimer = setTimeout(() => { reloadTimer = null; if (s().view === 'siem') load(); }, 800); }
function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }

function onClick(e) {
  const nav = e.target.closest('.nav[data-sec]'); if (nav) { router.go(nav.dataset.sec); return; }
  const tab = e.target.closest('.tab[data-view]'); if (tab) { router.go(tab.dataset.view === 'sc' ? 'findings' : 'overview'); return; }
  const pill = e.target.closest('.pill[data-type]'); if (pill) { store.set({ eventType: s().eventType === pill.dataset.type ? '' : pill.dataset.type, page: 0 }); load(); return; }
  const pg = e.target.closest('.pg[data-pg]'); if (pg) { store.set({ page: Math.max(0, s().page + parseInt(pg.dataset.pg)) }); load(); return; }
  const th = e.target.closest('th[data-k]'); if (th) { const k = th.dataset.k; store.set({ sort: s().sort.key === k ? { key: k, dir: -s().sort.dir } : { key: k, dir: 1 }, page: 0 }); load(); return; }
  const mz = e.target.closest('.mz[data-z]'); if (mz) { const z = parseInt(mz.dataset.z); mapScale = z === 0 ? 1 : Math.min(4, Math.max(1, mapScale + z * 0.4)); const sv = document.getElementById('mapsvg'); if (sv) sv.style.transform = 'scale(' + mapScale + ')'; return; }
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

function exportCsv() {
  let rows;
  if (s().view === 'sc') { const f = (s().report && s().report.findings) || []; rows = [['severity', 'id', 'category', 'title', 'location']].concat(f.map((x) => [x.severity, x.id, x.category || '', x.title, x.location || ''])); }
  else { const h = (s().data && s().data.hits) || []; rows = [['timestamp', 'event_type', 'source', 'host']].concat(h.map((e) => [e.timestamp || '', e.event_type, e.source || '', e.host || ''])); }
  const csv = rows.map((r) => r.map((c) => '"' + String(c).replace(/"/g, '""') + '"').join(',')).join('\n');
  const u = URL.createObjectURL(new Blob([csv], { type: 'text/csv' })); const a = document.createElement('a'); a.href = u; a.download = 'web-export.csv'; a.click(); URL.revokeObjectURL(u);
}

// embedding API for other suite tools
window.GossamerWeb = {
  load: (o) => { store.set({ report: norm(o), view: 'sc' }); router.go('findings'); },
  show: (v) => router.go(v === 'sc' ? 'findings' : 'overview'),
};

async function boot() {
  store.set({ geo: await api.getWorld() });
  store.subscribe(render);
  router.start((sec) => {
    const v = (sec === 'findings' || sec === 'dependencies') ? 'sc' : 'siem';
    store.set({ sec, view: v, page: 0 });
    if (v === 'siem') load(); else render();
  });
  $('#search').addEventListener('input', debounce((e) => { store.set({ q: e.target.value.trim(), page: 0 }); load(); }, 300));
  $('#range').addEventListener('change', (e) => { store.set({ range: e.target.value, page: 0 }); load(); });
  $('#loadBtn').addEventListener('click', () => $('#file').click());
  $('#file').addEventListener('change', onFile);
  $('#exportBtn').addEventListener('click', exportCsv);
  $('#app').addEventListener('click', onClick);
  api.stream(() => scheduleReload(), () => {});
  setInterval(() => { if (s().view === 'siem') load(); }, 20000);
}

boot();
