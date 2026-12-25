// components.js — shared render primitives (EUI-inspired)
import { clipMiddle, fmtBytes, fmtDuration } from './lib/format.js';
import { icon } from './icons.js';
export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
export const SEV = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
export const SEVC = { CRITICAL: 'var(--crit)', HIGH: 'var(--high)', MEDIUM: 'var(--med)', LOW: 'var(--low)', INFO: 'var(--info)' };
export const SEVERITY = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

const PAL = ['var(--chart-0)', 'var(--chart-1)', 'var(--chart-2)',
  'var(--chart-3)', 'var(--chart-4)', 'var(--chart-5)'];

export function stat(label, value, opts = {}) {
  const cls = opts.cls || '';
  // Values are usually numbers, but they can also come from URL state
  // (e.g. the hunting event type). Escape them like every other sink.
  const spark = Array.isArray(opts.spark) && opts.spark.length
    ? `<div class="spark">${sparkline(opts.spark, opts.sparkColor)}</div>` : '';
  const tag = opts.href ? 'a' : 'div';
  const href = opts.href ? ` href="${esc(opts.href)}"` : '';
  // Big numbers get thousands separators; labels like '10,000+' stay as-is.
  const shown = (typeof value === 'number'
    || (typeof value === 'string' && value.trim() !== '' && Number.isFinite(Number(value))))
    ? fmtCount(value) : value;
  const d = opts.delta;
  // Colour follows meaning (more alerts is bad), never direction alone, and
  // the arrow plus sign carries it without colour.
  const deltaCls = !d || !d.reliable ? ''
    : d.tone === 'bad-up' ? (d.direction === 'up' ? 'bad' : d.direction === 'down' ? 'good' : '')
      : d.tone === 'bad-down' ? (d.direction === 'down' ? 'bad' : d.direction === 'up' ? 'good' : '')
        : '';
  const delta = d && d.text
    ? `<div class="dlt ${deltaCls}">${d.direction === 'up' ? '\u25b2' : d.direction === 'down' ? '\u25bc' : '\u25a0'} ${esc(d.text)}</div>` : '';
  return `<${tag} class="kpi ${cls}"${href}><div class="l">${esc(label)}</div><div class="v ${opts.accent ? 'a' : ''}">${esc(shown)}</div><div class="s">${esc(opts.sub || '')}</div>${delta}${spark}</${tag}>`;
}

export function sparkline(values, color = 'var(--primary)') {
  const nums = (values || []).map((v) => Number(v) || 0);
  // A couple of points is not a trend; the guidance is to omit below five.
  if (nums.length < 5) return '';
  const max = Math.max(1, ...nums), min = Math.min(...nums);
  const W = 120, H = 30, P = 2, span = Math.max(1, nums.length - 1);
  const xy = nums.map((v, i) => [
    P + (i / span) * (W - P * 2),
    H - P - ((v - min) / Math.max(1, max - min)) * (H - P * 2 - 4),
  ]);
  const line = xy.map(([x, y], i) => `${i ? 'L' : 'M'}${x.toFixed(1)} ${y.toFixed(1)}`).join('');
  const area = `${line}L${W - P} ${H - P}L${P} ${H - P}Z`;
  return `<svg class="sparkline" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" aria-hidden="true"><path d="${area}" fill="${color}" opacity=".10"/><path d="${line}" fill="none" stroke="${color}" stroke-width="1.5" vector-effect="non-scaling-stroke"/></svg>`;
}

export function severityBar(items) {
  const total = items.reduce((a, b) => a + b.count, 0) || 1;
  const bar = items.map((i) => `<span class="sevseg sev-${esc(i.key)}" style="width:${(i.count / total) * 100}%" title="${esc(i.key)}: ${i.count}" data-tip="${esc(i.key)}: ${i.count}"><i></i></span>`).join('');
  const legend = items.map((i) => `<span class="sevlg"><b class="sev-${esc(i.key)}">${i.count}</b> ${esc(i.key)}</span>`).join('');
  const label = 'Severity distribution: ' + items.map((i) => `${i.key} ${i.count}`).join(', ');
  return `<div class="sevbar" role="img" aria-label="${esc(label)}">${bar}</div><div class="sevlegend">${legend}</div>`;
}

export function panel(title, body, extra = '', action = '') {
  return `<section class="panel" ${extra}><div class="panel-head"><h2>${esc(title)}</h2><div class="panel-controls">${action ? `<div class="panel-action">${action}</div>` : ''}</div></div>${body}</section>`;
}

export function pagehead(eyebrow, title, sub = '', actions = '') {
  return `<div class="pagehead"><div><div class="eyebrow">${esc(eyebrow)}</div><h1>${esc(title)}</h1>${sub ? `<div class="pagesub">${esc(sub)}</div>` : ''}</div>${actions ? `<div class="pageactions">${actions}</div>` : ''}</div>`;
}

export function empty(msg) { return `<div class="empty">${esc(msg || '—')}</div>`; }

// One vocabulary for presenting values: counts get separators, durations and
// bytes get units, booleans become labelled state pills, and missing data is
// named instead of rendered as a blank or a misleading zero.
export function fmtCount(value) {
  const n = Number(value);
  return Number.isFinite(n) ? n.toLocaleString(undefined) : String(value ?? '');
}

export function metric(value, opts = {}) {
  if (value === null || value === undefined || value === '') {
    return `<span class="dim">${esc(opts.missing || 'not reported')}</span>`;
  }
  if (typeof value === 'boolean') {
    return statusPill(value ? 'yes' : 'no',
      value ? (opts.yes || 'yes') : (opts.no || 'no'));
  }
  const n = Number(value);
  if (Number.isFinite(n)) {
    const unit = opts.unit || '';
    if (unit === 's') return esc(fmtDuration(n));
    if (unit === '%') return `${esc(String(Math.round(n * 10) / 10))}%`;
    if (unit === 'B') return esc(fmtBytes(n));
    return esc(fmtCount(n) + (unit ? ` ${unit}` : ''));
  }
  return opts.state ? statusPill(String(value)) : esc(String(value));
}

export function kvRows(entries) {
  return (entries || []).map(([label, value, opts = {}]) =>
    `<div><span>${esc(label)}</span><b>${opts.html ? value : metric(value, opts)}</b></div>`).join('');
}

// buckets: [{key,count}]
export function bars(items, color) {
  if (!items || !items.length) return empty('no data');
  const total = items.reduce((a, b) => a + (Number(b.count) || 0), 0) || 1;
  const max = Math.max(1, ...items.map((i) => Number(i.count) || 0));
  return items.map((i) => {
    const c = typeof color === 'function' ? color(i) : (color || 'var(--sc-accent)');
    const count = Number(i.count) || 0;
    const share = Math.round((count / total) * 100);
    return `<div class="bar" title="${esc(i.key)}: ${esc(fmtCount(count))} (${share}%)"><span class="nm">${esc(clipMiddle(i.key))}</span><span class="tk"><span class="fl" style="width:${Math.round((count / max) * 100)}%;background:${c}"></span></span><span class="vl">${esc(fmtCount(count))}</span></div>`;
  }).join('');
}

// A ranked value that is also an action: one row, one target, keyboard
// operable, with the same shape as a static bar so only real actions move.
export function pivotBars(items, field, opts = {}) {
  if (!items || !items.length) return empty(opts.empty || 'no data');
  const max = Math.max(1, ...items.map((i) => Number(i.count) || 0));
  return items.map((i) => `<div class="bar pivot" role="button" tabindex="0"
    data-pivot-field="${esc(field)}" data-pivot-value="${esc(i.key)}"
    title="Hunt ${esc(field)} = ${esc(i.key)}">
    <span class="nm">${esc(clipMiddle(i.key))}</span>
    <span class="tk"><span class="fl" style="width:${Math.round(((Number(i.count) || 0) / max) * 100)}%"></span></span>
    <span class="vl">${esc(fmtCount(i.count))}</span>
  </div>`).join('');
}

export function donut(items) {
  const total = items.reduce((s, i) => s + i.count, 0) || 1;
  const R = 56, r = 36, cx = 66, cy = 66; let a = -Math.PI / 2, arcs = '';
  const shown = items.slice(0, 6);
  const rest = items.slice(6).reduce((sum, i) => sum + i.count, 0);
  shown.forEach((it, i) => {
    const frac = it.count / total, a1 = a + frac * 2 * Math.PI, large = frac > 0.5 ? 1 : 0;
    const x0 = cx + R * Math.cos(a), y0 = cy + R * Math.sin(a), x1 = cx + R * Math.cos(a1), y1 = cy + R * Math.sin(a1);
    const xi0 = cx + r * Math.cos(a1), yi0 = cy + r * Math.sin(a1), xi1 = cx + r * Math.cos(a), yi1 = cy + r * Math.sin(a);
    arcs += `<path d="M${x0.toFixed(1)} ${y0.toFixed(1)} A ${R} ${R} 0 ${large} 1 ${x1.toFixed(1)} ${y1.toFixed(1)} L ${xi0.toFixed(1)} ${yi0.toFixed(1)} A ${r} ${r} 0 ${large} 0 ${xi1.toFixed(1)} ${yi1.toFixed(1)} Z" fill="${PAL[i % PAL.length]}" data-tip="${esc(it.key)}: ${it.count}"><title>${esc(it.key)}: ${it.count}</title></path>`;
    a = a1;
  });
  if (rest) {
    const frac = rest / total, a1 = a + frac * 2 * Math.PI, large = frac > 0.5 ? 1 : 0;
    const x0 = cx + R * Math.cos(a), y0 = cy + R * Math.sin(a), x1 = cx + R * Math.cos(a1), y1 = cy + R * Math.sin(a1);
    const xi0 = cx + r * Math.cos(a1), yi0 = cy + r * Math.sin(a1), xi1 = cx + r * Math.cos(a), yi1 = cy + r * Math.sin(a);
    arcs += `<path d="M${x0.toFixed(1)} ${y0.toFixed(1)} A ${R} ${R} 0 ${large} 1 ${x1.toFixed(1)} ${y1.toFixed(1)} L ${xi0.toFixed(1)} ${yi0.toFixed(1)} A ${r} ${r} 0 ${large} 0 ${xi1.toFixed(1)} ${yi1.toFixed(1)} Z" fill="var(--faint)" data-tip="other: ${rest}"><title>other: ${rest}</title></path>`;
  }
  const legend = shown.map((it, i) => `<div class="lg"><span class="sw" style="background:${PAL[i % PAL.length]}"></span>${esc(it.key)} <b style="color:var(--text)">${it.count}</b></div>`).join('')
    + (rest ? `<div class="lg"><span class="sw" style="background:var(--faint)"></span>other <b style="color:var(--text)">${rest}</b></div>` : '');
  const label = 'Distribution: ' + (shown.map((it) => `${it.key} ${it.count}`).join(', ') || 'no data')
    + (rest ? `, other ${rest}` : '');
  return `<div class="donut"><svg width="132" height="132" viewBox="0 0 132 132" role="img" aria-label="${esc(label)}">${arcs}<text x="66" y="66" text-anchor="middle" dy="5" fill="var(--text)" font-size="18" font-weight="700">${total}</text></svg><div class="legend">${legend || '—'}</div></div>`;
}

export function radial(items) {
  const n = items.length || 1, max = Math.max(1, ...items.map((i) => i.count));
  const cx = 66, cy = 66; let out = '';
  items.slice(0, 14).forEach((it, i) => {
    const ang = (i / n) * 2 * Math.PI - Math.PI / 2, len = 10 + (it.count / max) * 54;
    const x0 = cx + 10 * Math.cos(ang), y0 = cy + 10 * Math.sin(ang), x1 = cx + len * Math.cos(ang), y1 = cy + len * Math.sin(ang);
    out += `<line x1="${x0.toFixed(1)}" y1="${y0.toFixed(1)}" x2="${x1.toFixed(1)}" y2="${y1.toFixed(1)}" stroke="${PAL[i % PAL.length]}" stroke-width="5" stroke-linecap="round" data-tip="${esc(it.key)}: ${it.count}"><title>${esc(it.key)}: ${it.count}</title></line>`;
  });
  const legend = items.slice(0, 8).map((it, i) => `<div class="lg"><span class="sw" style="background:${PAL[i % PAL.length]}"></span>${esc(it.key)} <b style="color:var(--text)">${it.count}</b></div>`).join('');
  const label = 'Radial summary: ' + (items.slice(0, 8).map((it) => `${it.key} ${it.count}`).join(', ') || 'no data');
  return `<div class="donut"><svg width="132" height="132" viewBox="0 0 132 132" role="img" aria-label="${esc(label)}">${out}</svg><div class="legend">${legend || '—'}</div></div>`;
}

export function histStacked(buckets) {
  if (!buckets || !buckets.length) return empty('no events');
  const totals = Object.create(null);
  buckets.forEach((b) => { const s = b.series || { events: b.count }; for (const k in s) totals[k] = (totals[k] || 0) + s[k]; });
  const allSeries = Object.keys(totals).sort((a, b) => totals[b] - totals[a]);
  const series = allSeries.slice(0, 6);
  if (allSeries.length > series.length) series.push('other');
  const W = 560, H = 150, PL = 30, PB = 16, PT = 6, PR = 6, plotW = W - PL - PR, plotH = H - PT - PB;
  const max = Math.max(1, ...buckets.map((b) => b.count));
  const bw = plotW / buckets.length;
  const multiDay = (() => { const a = new Date(buckets[0].key), b = new Date(buckets[buckets.length - 1].key); return !isNaN(a) && !isNaN(b) && a.toDateString() !== b.toDateString(); })();
  const fmt = (t) => { const d = new Date(t); if (isNaN(d)) return t; return multiDay ? d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }); };
  let bars = '';
  buckets.forEach((b, i) => {
    const s = b.series || { events: b.count }; let y = PT + plotH;
    series.forEach((k, si) => {
      const v = k === 'other'
        ? allSeries.slice(6).reduce((sum, name) => sum + (s[name] || 0), 0)
        : (s[k] || 0);
      if (!v) return;
      const bh = (v / max) * plotH; y -= bh;
      const col = k === 'alert' ? 'var(--crit)' : k === 'other' ? 'var(--faint)' : PAL[si % PAL.length];
      const bucketEnd = (buckets[i + 1] || {}).key || '';
      bars += `<rect x="${(PL + i * bw + 1).toFixed(1)}" y="${y.toFixed(1)}" width="${Math.max(1, bw - 2).toFixed(1)}" height="${bh.toFixed(1)}" fill="${col}" data-bucket="${esc(b.key)}" data-bucket-end="${esc(bucketEnd)}" data-tip="${esc(k)} · ${v} at ${esc(fmt(b.key))}"><title>${esc(k)} ×${v}</title></rect>`;
    });
  });
  let grid = '';
  let lastTick = null;
  for (let g = 0; g <= 2; g++) {
    const y = PT + plotH - (g / 2) * plotH;
    const tick = Math.round((max * g) / 2);
    grid += `<line x1="${PL}" y1="${y.toFixed(1)}" x2="${W - PR}" y2="${y.toFixed(1)}" stroke="var(--border)" stroke-width="1"/>`;
    // A tiny max would otherwise print the same tick twice (0,1,1).
    if (tick !== lastTick) grid += `<text x="${PL - 5}" y="${(y + 3).toFixed(1)}" text-anchor="end" fill="var(--faint)" font-size="9">${fmtCount(tick)}</text>`;
    lastTick = tick;
  }
  grid += `<text x="${PL}" y="${H - 3}" fill="var(--faint)" font-size="9">${fmt(buckets[0].key)}</text>`;
  grid += `<text x="${W - PR}" y="${H - 3}" text-anchor="end" fill="var(--faint)" font-size="9">${fmt(buckets[buckets.length - 1].key)}</text>`;
  const legend = series.map((k, si) => `<span class="lg"><span class="sw" style="background:${k === 'alert' ? 'var(--crit)' : k === 'other' ? 'var(--faint)' : PAL[si % PAL.length]}"></span>${esc(k)}</span>`).join('');
  const label = `Stacked event volume: ${buckets.length} intervals, series ${series.join(', ') || 'events'}`;
  return `<svg class="trend" viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid meet" role="img" aria-label="${esc(label)}">${grid}${bars}</svg><div class="legend" style="display:flex;gap:12px;flex-wrap:wrap;margin-top:6px;font-size:11.5px">${legend}</div>`;
}
export function histBars(buckets) {
  if (!buckets || !buckets.length) return empty('no events');
  const W = 560, H = 150, PL = 30, PB = 16, PT = 6, PR = 6, plotW = W - PL - PR, plotH = H - PT - PB;
  const max = Math.max(1, ...buckets.map((b) => b.count));
  const bw = plotW / buckets.length; let bars = '', grid = '', lastTick = null;
  buckets.forEach((b, i) => {
    const bh = (b.count / max) * plotH;
    bars += `<rect x="${(PL + i * bw + 1).toFixed(1)}" y="${(PT + plotH - bh).toFixed(1)}" width="${Math.max(1, bw - 2).toFixed(1)}" height="${bh.toFixed(1)}" fill="var(--primary)" opacity="0.9" data-tip="${esc(b.key)}: ${b.count}"><title>${esc(b.key)}: ${b.count}</title></rect>`;
  });
  for (let g = 0; g <= 2; g++) {
    const y = PT + plotH - (g / 2) * plotH;
    const tick = Math.round((max * g) / 2);
    grid += `<line x1="${PL}" y1="${y.toFixed(1)}" x2="${W - PR}" y2="${y.toFixed(1)}" stroke="var(--border)" stroke-width="1"/>`;
    if (tick !== lastTick) grid += `<text x="${PL - 5}" y="${(y + 3).toFixed(1)}" text-anchor="end" fill="var(--faint)" font-size="9">${fmtCount(tick)}</text>`;
    lastTick = tick;
  }
  const multiDay = (() => { const a = new Date(buckets[0].key), b = new Date(buckets[buckets.length - 1].key); return !isNaN(a) && !isNaN(b) && a.toDateString() !== b.toDateString(); })();
  const fmt = (t) => { const d = new Date(t); if (isNaN(d)) return t; return multiDay ? d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }); };
  grid += `<text x="${PL}" y="${H - 3}" fill="var(--faint)" font-size="9">${fmt(buckets[0].key)}</text>`;
  grid += `<text x="${W - PR}" y="${H - 3}" text-anchor="end" fill="var(--faint)" font-size="9">${fmt(buckets[buckets.length - 1].key)}</text>`;
  const label = `Event volume: ${buckets.reduce((a, b) => a + (b.count || 0), 0)} events in ${buckets.length} intervals`;
  return `<svg class="trend" viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid meet" role="img" aria-label="${esc(label)}">${grid}${bars}</svg>`;
}

function shade(t) { t = Math.max(0.14, Math.min(1, t)); const a = [0, 212, 255], b = [255, 59, 141]; const m = a.map((v, i) => Math.round(v + (b[i] - v) * t)); return `rgb(${m[0]},${m[1]},${m[2]})`; }

export function worldMap(geo, src, dst) {
  // Equirectangular projection cropped above the Antarctic circle: the
  // geography is the bundled local worldgeo.json, never remote map tiles.
  const W = 760, LAT_TOP = 84, LAT_BOTTOM = -58;
  const H = Math.round(W * (LAT_TOP - LAT_BOTTOM) / 360);
  const P = (lon, lat) => [((lon + 180) / 360) * W,
    ((LAT_TOP - lat) / (LAT_TOP - LAT_BOTTOM)) * H];
  src = src || {}; dst = dst || {};
  const maxS = Math.max(1, ...Object.values(src)), maxD = Math.max(1, ...Object.values(dst));
  const rings = (c) => (typeof c.g[0][0][0] === 'number') ? c.g : c.g.flat();
  const has = Object.keys(src).length || Object.keys(dst).length;

  let grid = '';
  for (let lon = -150; lon < 180; lon += 30) {
    const [x] = P(lon, 0);
    grid += `<line x1="${x.toFixed(1)}" y1="0" x2="${x.toFixed(1)}" y2="${H}" stroke="var(--border-soft)" stroke-width="0.5"/>`;
  }
  for (let lat = -30; lat <= 60; lat += 30) {
    const [, y] = P(0, lat);
    grid += `<line x1="0" y1="${y.toFixed(1)}" x2="${W}" y2="${y.toFixed(1)}" stroke="var(--border-soft)" stroke-width="0.5"/>`;
  }
  const hatch = `<defs><pattern id="destHatch" width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="5" stroke="var(--accent)" stroke-width="1" opacity="0.55"/></pattern></defs>`;
  const conts = [['NORTH AMERICA', -100, 45], ['SOUTH AMERICA', -60, -15], ['EUROPE', 18, 52], ['AFRICA', 20, 3], ['ASIA', 95, 45], ['OCEANIA', 140, -25]];
  const clabels = conts.map(([t, lon, lat]) => { const [x, y] = P(lon, lat); return `<text class="mapcontinent" x="${x.toFixed(0)}" y="${y.toFixed(0)}" fill="var(--faint)" font-size="7.5" font-weight="700" letter-spacing="1.6" text-anchor="middle" pointer-events="none">${t}</text>`; }).join('');
  const byIso = Object.create(null);
  geo.forEach((c) => { if (c.iso) byIso[c.iso] = c; });

  const land = [], active = [];
  geo.forEach((c) => {
    let d = '';
    rings(c).forEach((ring) => { ring.forEach((pt, i) => { const [x, y] = P(pt[0], pt[1]); d += (i ? 'L' : 'M') + x.toFixed(1) + ' ' + y.toFixed(1); }); d += 'Z'; });
    const n = Number(src[c.iso] || 0), m = Number(dst[c.iso] || 0);
    if (!n && !m) {
      land.push(`<path class="mapland" d="${d}"/>`);
      return;
    }
    const t = Math.max(n / maxS, m / maxD);
    const source = n > 0;
    const fill = source ? 'var(--primary)' : 'var(--accent)';
    const opacity = source ? (0.20 + t * 0.55).toFixed(2) : '0.18';
    active.push(`<path class="mapcountry" d="${d}" data-map-country="${esc(c.iso)}" data-map-name="${esc(c.name)}" data-map-src="${n}" data-map-dst="${m}" fill="${fill}" fill-opacity="${opacity}" stroke="${fill}" stroke-width="${(0.7 + t * 1.1).toFixed(1)}" vector-effect="non-scaling-stroke"><title>${esc(c.name)}: source x${n}, destination x${m}</title></path>`);
    if (m) active.push(`<path d="${d}" fill="url(#destHatch)" stroke="none" pointer-events="none"/>`);
  });

  let labels = '';
  const topSrc = Object.entries(src).sort((a, b) => b[1] - a[1]).slice(0, 6);
  topSrc.forEach(([iso, n]) => {
    const c = byIso[iso]; if (!c) return;
    const [x, y] = P(c.c[0], c.c[1]);
    labels += `<g class="maplabel"><circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="7" fill="var(--primary)" opacity=".16"/><circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="2.8" fill="var(--primary)"/><text x="${(x + 7).toFixed(1)}" y="${(y + 3).toFixed(1)}" fill="var(--primary)" font-size="8.5" font-weight="700" paint-order="stroke" stroke="var(--surface)" stroke-width="2.4" stroke-linejoin="round">${esc(iso)} ${n}</text></g>`;
  });
  const topDst = Object.entries(dst).sort((a, b) => b[1] - a[1]).slice(0, 6);
  topDst.forEach(([iso, n]) => {
    const c = byIso[iso]; if (!c) return;
    const [x, y] = P(c.c[0], c.c[1]);
    labels += `<g class="maplabel"><rect x="${(x - 3).toFixed(1)}" y="${(y - 3).toFixed(1)}" width="6" height="6" fill="var(--surface)" stroke="var(--accent)" stroke-width="1.4" transform="rotate(45 ${x.toFixed(1)} ${y.toFixed(1)})"/><text x="${(x + 7).toFixed(1)}" y="${(y + 3).toFixed(1)}" fill="var(--accent)" font-size="8.5" font-weight="700" paint-order="stroke" stroke="var(--surface)" stroke-width="2.4" stroke-linejoin="round">${esc(iso)} ${n}</text></g>`;
  });

  const legend = has ? `<div class="maplegend"><div class="lg"><span class="sw dot"></span>source</div><div class="lg"><span class="sw diamond"></span>destination</div></div>` : '';
  const tools = has ? `<div class="maptools"><button class="mz" data-z="1" title="Zoom in" aria-label="Zoom in">+</button><button class="mz" data-z="-1" title="Zoom out" aria-label="Zoom out">−</button><button class="mz mz-text" data-z="0" title="Reset map" aria-label="Reset map">Reset</button></div>` : '';
  const overlay = has ? '' : `<div class="mapempty"><span class="mapempty-mark" aria-hidden="true"></span><b>No public geolocation data in this window</b><span>Widen the time range or enable GeoIP enrichment.</span></div>`;
  return `<div class="mapbox${has ? '' : ' is-empty'}">${tools}<svg id="mapsvg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid meet" role="img" tabindex="0" aria-label="World map of source and destination countries. Arrow keys pan, plus and minus zoom." style="cursor:grab">${hatch}${grid}${land.join('')}${active.join('')}${clabels}${labels}</svg>${legend}${has ? '<div class="mapdetail" hidden></div>' : ''}${overlay}</div>`;
}

export function severityBadge(sev) { return `<span class="badge s-${esc(sev)}"><span class="d"></span>${esc(sev)}</span>`; }

/* ===== control-surface primitives =====
   The admin/settings pages deliberately share these so capability states,
   dialogs, danger confirmations, and job progress cannot drift apart. */

const STATE_CLASS = {
  yes: 'ok', ok: 'ok', success: 'ok', available: 'ok', complete: 'ok',
  no: 'off', off: 'off', disabled: 'off',
  warn: 'warn', warning: 'warn', limited: 'warn', degraded: 'warn',
  bad: 'bad', error: 'bad', failed: 'bad', critical: 'bad',
  unknown: 'unknown', pending: 'unknown', loading: 'unknown',
  // Domain states share the same vocabulary across panels.
  active: 'ok', up: 'ok', connected: 'ok', healthy: 'ok', listening: 'ok',
  fresh: 'ok', clear: 'ok', live: 'ok',
  down: 'bad', blocked: 'bad', dead: 'bad',
  stale: 'warn', expired: 'warn', configured: 'warn', unverified: 'warn',
};

export function stateClass(state) { return STATE_CLASS[String(state || 'unknown').toLowerCase()] || 'unknown'; }

export function statusPill(state, label) {
  const cls = stateClass(state);
  return `<span class="cap-badge ${cls}"><span class="d" aria-hidden="true"></span>${esc(label ?? state ?? 'unknown')}</span>`;
}

export function capabilityBadge(state, label) {
  return statusPill(state, label ?? ({ yes: 'available', no: 'not available', unknown: 'not reported' }[state] || state));
}

export function capabilityRow(label, state, detail = '', stateLabel = undefined) {
  return `<div class="cap-row"><span class="cap-label">${esc(label)}</span><span class="cap-value">${capabilityBadge(state, stateLabel)}${detail ? `<span class="cap-detail">${esc(detail)}</span>` : ''}</span></div>`;
}

export function callout(kind, title, body = '', actions = '') {
  const cls = stateClass(kind);
  const role = cls === 'bad' ? 'alert' : 'status';
  const glyph = { ok: 'check', warn: 'alert', bad: 'stop', off: 'off' }[cls] || 'info';
  return `<div class="callout ${cls}" role="${role}"><div class="callout-body">${title ? `<div class="callout-title">${icon(glyph, { cls: 'callout-ic' })}<span>${esc(title)}</span></div>` : ''}${body ? `<div class="callout-text">${body}</div>` : ''}</div>${actions ? `<div class="callout-actions">${actions}</div>` : ''}</div>`;
}

export function emptyState(title, body = '', action = '', opts = {}) {
  // A surface can name its own mark (Wyrmwood pages use the Wyrmwood glyph);
  // everything else keeps the Oculi face.
  const mark = opts.mark ? ` style="--mark:url('${esc(opts.mark)}')"` : '';
  const mask = opts.mask ? ' mask' : '';
  return `<div class="empty-state"><div class="empty-mark${mask}" aria-hidden="true"${mark}></div><h2>${esc(title)}</h2>${body ? `<p>${body}</p>` : ''}${action ? `<div class="empty-action">${action}</div>` : ''}</div>`;
}

export function loading(label = 'Loading…') {
  return `<div class="loading" role="status" aria-live="polite"><span class="spin" aria-hidden="true"></span>${esc(label)}</div>`;
}

export function field(opts = {}) {
  const id = opts.id || '';
  const label = opts.label || id;
  const type = opts.type || 'text';
  const value = opts.value === undefined || opts.value === null ? '' : String(opts.value);
  const help = opts.help || '';
  const error = opts.error || '';
  const required = !!opts.required;
  const disabled = !!opts.disabled;
  const attrs = [];
  if (id) attrs.push(`id="${esc(id)}"`, `name="${esc(opts.name || id)}"`);
  if (type !== 'checkbox' && type !== 'select' && type !== 'textarea') attrs.push(`type="${esc(type)}"`);
  if (opts.placeholder) attrs.push(`placeholder="${esc(opts.placeholder)}"`);
  if (opts.autocomplete) attrs.push(`autocomplete="${esc(opts.autocomplete)}"`);
  if (opts.inputmode) attrs.push(`inputmode="${esc(opts.inputmode)}"`);
  if (opts.min !== undefined) attrs.push(`min="${esc(opts.min)}"`);
  if (opts.max !== undefined) attrs.push(`max="${esc(opts.max)}"`);
  if (opts.step !== undefined) attrs.push(`step="${esc(opts.step)}"`);
  if (opts.maxlength !== undefined) attrs.push(`maxlength="${esc(opts.maxlength)}"`);
  if (opts.spellcheck === false) attrs.push('spellcheck="false"');
  if (required) attrs.push('required', 'aria-required="true"');
  if (disabled) attrs.push('disabled');
  if (opts.readOnly) attrs.push('readonly');
  if (opts.rows) attrs.push(`rows="${esc(opts.rows)}"`);
  const described = [help ? `${id}-help` : '', error ? `${id}-error` : ''].filter(Boolean).join(' ');
  if (described) attrs.push(`aria-describedby="${esc(described)}"`);
  if (error) attrs.push('aria-invalid="true"');

  let control = '';
  if (type === 'select') {
    const options = (opts.options || []).map((o) => {
      const ov = typeof o === 'object' ? o.value : o;
      const ol = typeof o === 'object' ? (o.label ?? o.value) : o;
      return `<option value="${esc(ov)}"${String(ov) === value ? ' selected' : ''}>${esc(ol)}</option>`;
    }).join('');
    control = `<select class="search" ${attrs.join(' ')}>${options}</select>`;
  } else if (type === 'textarea') {
    control = `<textarea class="search" ${attrs.join(' ')}>${esc(value)}</textarea>`;
  } else if (type === 'checkbox') {
    return `<div class="field field-check${disabled ? ' is-disabled' : ''}${error ? ' field-error' : ''}">
      <label class="checkline" for="${esc(id)}"><input type="checkbox" ${attrs.join(' ')}${opts.checked ? ' checked' : ''}><span>${esc(label)}</span></label>
      ${help ? `<div class="field-help" id="${esc(id)}-help">${esc(help)}</div>` : ''}
      ${error ? `<div class="field-error-text" id="${esc(id)}-error" role="alert">${esc(error)}</div>` : ''}
    </div>`;
  } else {
    const input = `<input class="search" ${attrs.join(' ')} value="${esc(value)}">`;
    control = type === 'password'
      ? `<div class="field-secret">${input}<button type="button" class="field-reveal" data-reveal-password aria-label="Show password" aria-pressed="false" title="Show password"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/></svg></button></div>`
      : input;
  }
  return `<div class="field${disabled ? ' is-disabled' : ''}${error ? ' field-error' : ''}">
    <label class="field-label" for="${esc(id)}">${esc(label)}${required ? ' <span class="req" aria-hidden="true">*</span>' : ''}${opts.optional ? ' <span class="field-optional">optional</span>' : ''}</label>
    ${control}
    ${help ? `<div class="field-help" id="${esc(id)}-help">${esc(help)}</div>` : ''}
    ${error ? `<div class="field-error-text" id="${esc(id)}-error" role="alert">${esc(error)}</div>` : ''}
  </div>`;
}

export function choiceCards(name, options, value, opts = {}) {
  const disabled = !!opts.disabled;
  return `<div class="choice-cards" role="radiogroup"${opts.label ? ` aria-label="${esc(opts.label)}"` : ''}>${(options || []).map((o) => {
    const checked = String(o.value) === String(value);
    return `<label class="choice${checked ? ' on' : ''}${disabled ? ' is-disabled' : ''}">
      <input type="radio" name="${esc(name)}" value="${esc(o.value)}"${checked ? ' checked' : ''}${disabled ? ' disabled' : ''}>
      <span class="choice-title">${esc(o.label ?? o.value)}</span>${o.help ? `<span class="choice-help">${esc(o.help)}</span>` : ''}
    </label>`;
  }).join('')}</div>`;
}

export function stepper(steps, current, opts = {}) {
  const list = (steps || []).map((step, i) => {
    const state = i < current ? 'done' : i === current ? 'current' : 'upcoming';
    const body = `<span class="step-index" aria-hidden="true">${i < current ? '✓' : i + 1}</span>
      <span class="step-copy"><span class="step-label">${esc(step.label || step.id || `Step ${i + 1}`)}</span>${step.optional ? '<span class="step-optional">optional</span>' : ''}</span>`;
    const aria = state === 'current' ? ' aria-current="step"' : '';
    const status = `<span class="sr-only">${state === 'done' ? 'completed' : state === 'current' ? 'current step' : 'not started'}</span>`;
    if (opts.clickable) {
      return `<li class="step ${state}"><button type="button" class="step-btn" data-step-go="${i}"${aria}${state === 'upcoming' ? ' disabled' : ''}>${body}${status}</button></li>`;
    }
    return `<li class="step ${state}"${aria}>${body}${status}</li>`;
  }).join('');
  return `<ol class="stepper" aria-label="${esc(opts.label || 'Progress')}">${list}</ol>`;
}

export function dialog(opts = {}) {
  const id = opts.id || 'dialog';
  return `<dialog id="${esc(id)}" class="dialog${opts.wide ? ' dialog-wide' : ''}" aria-labelledby="${esc(id)}-title"${opts.labelledby ? ` aria-describedby="${esc(opts.labelledby)}"` : ''}>
    <div class="dialog-head">
      <div>${opts.eyebrow ? `<div class="eyebrow">${esc(opts.eyebrow)}</div>` : ''}<h2 id="${esc(id)}-title">${esc(opts.title || 'Confirm')}</h2></div>
      <button type="button" class="btn dialog-x" data-dialog-close aria-label="Close dialog">${icon('close')}</button>
    </div>
    <div class="dialog-body">${opts.body || ''}</div>
    ${opts.actions ? `<div class="dialog-actions">${opts.actions}</div>` : ''}
  </dialog>`;
}

export function openDialog(id) {
  const d = document.getElementById(id);
  if (!d) return null;
  if (!d.open) {
    d._returnFocus = document.activeElement;
    if (typeof d.showModal === 'function') d.showModal();
    else d.setAttribute('open', '');
  }
  wireDialogs(document);
  const focus = d.querySelector('[data-autofocus]')
    || d.querySelector('.dialog-body input:not([type="hidden"]), .dialog-body select, .dialog-body textarea')
    || d.querySelector('.dialog-body button')
    || d.querySelector('.dialog-x');
  if (focus) setTimeout(() => focus.focus(), 0);
  return d;
}

export function closeDialog(id) {
  const d = document.getElementById(id);
  if (!d) return;
  if (typeof d.close === 'function' && d.open) d.close();
  else d.removeAttribute('open');
}

export function wireDialogs(root = document) {
  root.querySelectorAll('dialog.dialog').forEach((d) => {
    if (d._wired) return;
    d._wired = true;
    d.addEventListener('click', (e) => {
      if (e.target === d) closeDialog(d.id);
    });
    d.addEventListener('close', () => {
      if (d._returnFocus && typeof d._returnFocus.focus === 'function') d._returnFocus.focus();
      d._returnFocus = null;
    });
    d.querySelectorAll('[data-dialog-close]').forEach((b) => {
      b.addEventListener('click', () => closeDialog(d.id));
    });
  });
}

export function toast(message, kind = 'info', timeout = 6000) {
  let region = document.getElementById('toastRegion');
  if (!region) {
    region = document.createElement('div');
    region.id = 'toastRegion';
    region.className = 'toasts';
    region.setAttribute('aria-live', 'polite');
    document.body.appendChild(region);
  }
  const el = document.createElement('div');
  el.className = `toast ${stateClass(kind)}`;
  el.setAttribute('role', stateClass(kind) === 'bad' ? 'alert' : 'status');
  const text = document.createElement('div');
  text.className = 'toast-msg';
  text.textContent = String(message ?? '');
  const close = document.createElement('button');
  close.type = 'button';
  close.className = 'toast-x';
  close.setAttribute('aria-label', 'Dismiss notification');
  close.innerHTML = icon('close');
  const remove = () => { if (el.parentNode) el.parentNode.removeChild(el); };
  close.addEventListener('click', remove);
  el.appendChild(text);
  el.appendChild(close);
  region.appendChild(el);
  if (timeout > 0) setTimeout(remove, timeout);
  return el;
}

export function dangerZone(opts = {}) {
  const id = opts.id || 'danger-zone';
  const disabled = !!opts.disabled;
  const level = Number(opts.level) === 2 ? 2 : 3;
  return `<section class="danger-zone" aria-labelledby="${esc(id)}-title">
    <div class="dz-head"><div><div class="eyebrow">Destructive action</div><h${level} id="${esc(id)}-title">${esc(opts.title || 'Danger zone')}</h${level}></div><span class="danger-tag">Caution</span></div>
    ${opts.body ? `<div class="dz-body">${opts.body}</div>` : ''}
    ${disabled ? `<div class="dz-disabled"><span class="cap-badge off"><span class="d" aria-hidden="true"></span>unavailable</span><span>${esc(opts.reason || 'This control plane does not advertise this operation.')}</span></div>` : ''}
    ${opts.actions ? `<div class="dz-actions">${opts.actions}</div>` : ''}
  </section>`;
}

export function jobProgress(job) {
  if (!job) return '';
  const raw = Number(job.progress);
  const pct = Number.isFinite(raw) ? Math.max(0, Math.min(100, raw <= 1 && raw > 0 ? raw * 100 : raw)) : null;
  const state = String(job.state || job.status || 'unknown').toLowerCase();
  const cls = stateClass(state === 'succeeded' ? 'ok' : state === 'failed' ? 'bad' : state === 'running' ? 'warn' : 'unknown');
  const determinate = pct !== null && state !== 'queued';
  return `<div class="job ${cls}" data-job-id="${esc(job.id || job.job_id || '')}" aria-live="polite">
    <div class="job-head"><span class="job-state">${esc(state)}</span><span class="job-pct">${determinate ? `${Math.round(pct)}%` : '—'}</span></div>
    <div class="job-track" role="progressbar" aria-label="Job progress" aria-valuemin="0" aria-valuemax="100"${determinate ? ` aria-valuenow="${Math.round(pct)}"` : ''}><span style="width:${determinate ? Math.round(pct) : 4}%"></span></div>
    <div class="job-msg">${esc(job.message || '')}</div>
    ${job.id || job.job_id ? `<div class="job-id mono">job ${esc(job.id || job.job_id)}</div>` : ''}
  </div>`;
}

export function srOnly(text) { return `<span class="sr-only">${esc(text)}</span>`; }

// Visible disclosure when the server bounded an aggregation scan.
export function sampleNote(aggs) {
  const values = Object.values(aggs || {}).filter((a) => a && a.sampled);
  if (!values.length) return '';
  const size = Math.max(...values.map((a) => Number(a.sample_size) || 0));
  const label = size
    ? `the newest ${size.toLocaleString()} matching events` : 'a bounded window';
  return `<div class="mnote sample-note" role="note">Breakdowns and charts are sampled from ${label}.</div>`;
}

export { icon };
