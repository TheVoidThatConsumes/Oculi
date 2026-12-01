// main.js — app bootstrap: router + store + api(aggregations) + views
import * as api from './api.js';
import * as store from './store.js';
import * as router from './router.js';
import { renderSiem } from './views/siem.js';
import { renderSupply } from './views/supply.js';
import { renderCases } from './views/cases.js';

const $ = (s) => document.querySelector(s);
const esc = (x) => String(x ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
let mapView = { s: 1, cx: 380, cy: 180 }, reloadTimer = null;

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
  if (s().view === 'cases') { try { store.set({ cases: await api.cases() }); } catch (e) { store.set({ error: e.message }); } return; }
  if (s().view !== 'siem') { store.set({}); return; }
  try { const res = await api.search(query()); store.set({ data: res, error: null }); }
  catch (e) { store.set({ error: e.message }); }
}

function parseHash() {
  const h = location.hash || '#/overview';
  const mm = h.match(/^#\/([a-z]+)(?:\?(.*))?$/);
  const sec = mm ? mm[1] : 'overview';
  return { sec, params: new URLSearchParams((mm && mm[2]) || '') };
}
function applyHash() {
  const { sec, params } = parseHash();
  const v = sec === 'cases' ? 'cases' : ((sec === 'findings' || sec === 'dependencies') ? 'sc' : 'siem');
  store.set({
    sec, view: v,
    q: params.get('q') || '', range: params.get('range') || 'all',
    eventType: params.get('type') || '', page: parseInt(params.get('page') || '0', 10) || 0,
    groupField: params.get('g') || 'data.src_ip', geoField: params.get('m') || 'data.geoip.src_ip.iso',
  });
  if (v === 'siem' || v === 'cases') load(); else render();
}
function syncHash() {
  const p = new URLSearchParams();
  if (s().q) p.set('q', s().q);
  if (s().range && s().range !== 'all') p.set('range', s().range);
  if (s().eventType) p.set('type', s().eventType);
  if (s().page) p.set('page', String(s().page));
  if (s().groupField && s().groupField !== 'data.src_ip') p.set('g', s().groupField);
  if (s().geoField && s().geoField !== 'data.geoip.src_ip.iso') p.set('m', s().geoField);
  const qs = p.toString();
  const h = '#/' + s().sec + (qs ? ('?' + qs) : '');
  if (location.hash !== h) history.replaceState(null, '', h);
}
function render() {
  document.querySelectorAll('.nav[data-sec]').forEach((n) => n.classList.toggle('on', n.dataset.sec === s().sec));
  document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('on', t.dataset.view === (s().view === 'sc' ? 'sc' : 'siem')));
  $('#liveTxt').textContent = s().error ? 'Offline' : 'Live';
  $('#live').className = 'live' + (s().error ? ' bad' : '');
  const app = $('#app');
  app.innerHTML = s().view === 'cases' ? renderCases(s()) : (s().view === 'siem' ? renderSiem(s(), s().data, s().geo) : renderSupply(s()));
  applyMap(); wireMap(); syncHash();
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
function scheduleReload() { if (reloadTimer) return; reloadTimer = setTimeout(() => { reloadTimer = null; if (s().view === 'siem') load(); }, 800); }
function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }

function onClick(e) {
  const crow = e.target.closest('#app tbody tr[data-cidx]');
  if (crow) { const i = parseInt(crow.dataset.cidx, 10); const g = (s().cases || [])[i]; if (g) { const f = document.getElementById('flyout'); document.getElementById('flyTitle').textContent = g.title + ' · ' + g.host + ' (' + g.count + ')'; document.getElementById('flyBody').textContent = (g.members || []).map((m) => `${m.timestamp || ''}  ${m.signature}  ${m.src} -> ${m.dst} ${m.proto || ''}${m.rule ? '  [' + m.rule + ']' : ''}`).join('\n') || 'no members'; f.hidden = false; } return; }
  const row = e.target.closest('#app tbody tr[data-idx]'); if (row) { const i = parseInt(row.dataset.idx, 10); const ev = s().data && s().data.hits && s().data.hits[i]; if (ev) { const f = document.getElementById('flyout'); document.getElementById('flyTitle').textContent = (ev.event_type || '') + ' · ' + (ev.source || ''); document.getElementById('flyBody').textContent = JSON.stringify(ev, null, 2); f.hidden = false; } return; }
  const nav = e.target.closest('.nav[data-sec]'); if (nav) { router.go(nav.dataset.sec); return; }
  const tab = e.target.closest('.tab[data-view]'); if (tab) { router.go(tab.dataset.view === 'sc' ? 'findings' : 'overview'); return; }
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
  window.addEventListener('hashchange', applyHash);
  if (!location.hash || !/^#\//.test(location.hash)) history.replaceState(null, '', '#/overview');
  applyHash();
  $('#search').addEventListener('input', debounce((e) => { store.set({ q: e.target.value.trim(), page: 0 }); load(); }, 300));
  $('#range').addEventListener('change', (e) => { store.set({ range: e.target.value, page: 0 }); load(); });
  $('#loadBtn').addEventListener('click', () => $('#file').click());
  $('#file').addEventListener('change', onFile);
  $('#exportBtn').addEventListener('click', exportCsv);
  $('#app').addEventListener('click', onClick);
  document.getElementById('reportBtn').addEventListener('click', () => {
    const p = new URLSearchParams({ format: 'html' });
    if (s().q) p.set('q', s().q);
    const since = sinceISO(s().range); if (since) p.set('since', since);
    if (s().eventType) p.set('event_type', s().eventType);
    window.open('/api/report?' + p.toString(), '_blank');
  });
  document.getElementById('toolsBtn').addEventListener('click', () => { const t = document.getElementById('toolbar'); t.hidden = !t.hidden; });
  document.getElementById('flyClose').addEventListener('click', () => { document.getElementById('flyout').hidden = true; });
  api.stream(() => scheduleReload(), () => {});
  setInterval(() => { if (s().view === 'siem') load(); }, 20000);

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
      history.replaceState(null, '', '#/' + (p.sec || 'overview'));
      applyHash();
    }));
    menu.querySelectorAll('[data-del]').forEach((b) => b.addEventListener('click', async () => { await api.deleteObject(b.dataset.del); b.closest('.savedrow').remove(); }));
  });
  // data-view / field picker
  const fmenu = document.getElementById('fieldsMenu');
  document.getElementById('fieldsBtn').addEventListener('click', async () => {
    fmenu.hidden = !fmenu.hidden;
    if (fmenu.hidden) return;
    const fl = await api.fields();
    const opts = (sel) => fl.map((f) => `<option value="${f.name}" ${f.name === sel ? 'selected' : ''}>${f.name}</option>`).join('');
    fmenu.innerHTML = `<div class="fldhead">Aggregate fields</div>
      <label class="fldrow">Group by<select id="grpSel" class="sel">${opts(s().groupField)}</select></label>
      <label class="fldrow">Map by<select id="geoSel" class="sel">${opts(s().geoField)}</select></label>
      <div class="fldhead" style="margin-top:8px">Available fields (${fl.length})</div>
      <div class="fldlist">${fl.map((f) => `<span class="fldtag">${esc(f.name)}</span>`).join('')}</div>`;
    const g = fmenu.querySelector('#grpSel'); if (g) g.addEventListener('change', (e) => { store.set({ groupField: e.target.value, page: 0 }); load(); });
    const gm = fmenu.querySelector('#geoSel'); if (gm) gm.addEventListener('change', (e) => { store.set({ geoField: e.target.value }); load(); });
  });
}

boot();
