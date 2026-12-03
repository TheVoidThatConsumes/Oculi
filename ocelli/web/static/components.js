// components.js — shared render primitives (EUI-inspired)
export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
export const SEV = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
export const SEVC = { CRITICAL: 'var(--crit)', HIGH: 'var(--high)', MEDIUM: 'var(--med)', LOW: 'var(--low)', INFO: 'var(--info)' };
export const SEVERITY = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

const PAL = ['var(--v1)', 'var(--v0)', 'var(--v9)', 'var(--v5)', 'var(--v2)', 'var(--v3)'];

export function stat(label, value, opts = {}) {
  const cls = opts.cls || '';
  // Values are usually numbers, but they can also come from URL state
  // (e.g. the hunting event type). Escape them like every other sink.
  const spark = Array.isArray(opts.spark) && opts.spark.length
    ? `<div class="spark">${sparkline(opts.spark, opts.sparkColor)}</div>` : '';
  return `<div class="kpi ${cls}"><div class="l">${esc(label)}</div><div class="v ${opts.accent ? 'a' : ''}">${esc(value)}</div><div class="s">${esc(opts.sub || '')}</div>${spark}</div>`;
}

export function sparkline(values, color = 'var(--primary)') {
  const nums = values.map((v) => Number(v) || 0);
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
  const bar = items.map((i) => `<span class="sevseg sev-${esc(i.key)}" style="width:${(i.count / total) * 100}%"><i></i></span>`).join('');
  const legend = items.map((i) => `<span class="sevlg"><b class="sev-${esc(i.key)}">${i.count}</b> ${esc(i.key)}</span>`).join('');
  return `<div class="sevbar">${bar}</div><div class="sevlegend">${legend}</div>`;
}

export function panel(title, body, extra = '') {
  return `<div class="panel" ${extra}><h3>${esc(title)}</h3>${body}</div>`;
}

export function pagehead(eyebrow, title, sub = '', actions = '') {
  return `<div class="pagehead"><div><div class="eyebrow">${esc(eyebrow)}</div><h1>${esc(title)}</h1>${sub ? `<div class="pagesub">${esc(sub)}</div>` : ''}</div>${actions ? `<div class="pageactions">${actions}</div>` : ''}</div>`;
}

export function empty(msg) { return `<div class="empty">${esc(msg || '—')}</div>`; }

// buckets: [{key,count}]
export function bars(items, color) {
  if (!items || !items.length) return empty('no data');
  const max = Math.max(1, ...items.map((i) => i.count));
  return items.map((i) => { const c = typeof color === 'function' ? color(i) : (color || 'var(--sc-accent)'); return `<div class="bar"><span class="nm">${esc(i.key)}</span><span class="tk"><span class="fl" style="width:${Math.round((i.count / max) * 100)}%;background:${c}"></span></span><span class="vl">${i.count}</span></div>`; }).join('');
}

export function donut(items) {
  const total = items.reduce((s, i) => s + i.count, 0) || 1;
  const R = 56, r = 36, cx = 66, cy = 66; let a = -Math.PI / 2, arcs = '';
  items.slice(0, 6).forEach((it, i) => {
    const frac = it.count / total, a1 = a + frac * 2 * Math.PI, large = frac > 0.5 ? 1 : 0;
    const x0 = cx + R * Math.cos(a), y0 = cy + R * Math.sin(a), x1 = cx + R * Math.cos(a1), y1 = cy + R * Math.sin(a1);
    const xi0 = cx + r * Math.cos(a1), yi0 = cy + r * Math.sin(a1), xi1 = cx + r * Math.cos(a), yi1 = cy + r * Math.sin(a);
    arcs += `<path d="M${x0.toFixed(1)} ${y0.toFixed(1)} A ${R} ${R} 0 ${large} 1 ${x1.toFixed(1)} ${y1.toFixed(1)} L ${xi0.toFixed(1)} ${yi0.toFixed(1)} A ${r} ${r} 0 ${large} 0 ${xi1.toFixed(1)} ${yi1.toFixed(1)} Z" fill="${PAL[i % PAL.length]}"/>`;
    a = a1;
  });
  const legend = items.slice(0, 6).map((it, i) => `<div class="lg"><span class="sw" style="background:${PAL[i % PAL.length]}"></span>${esc(it.key)} <b style="color:var(--text)">${it.count}</b></div>`).join('');
  return `<div class="donut"><svg width="132" height="132" viewBox="0 0 132 132">${arcs}<text x="66" y="66" text-anchor="middle" dy="5" fill="var(--text)" font-size="18" font-weight="700">${total}</text></svg><div class="legend">${legend || '—'}</div></div>`;
}

export function radial(items) {
  const n = items.length || 1, max = Math.max(1, ...items.map((i) => i.count));
  const cx = 66, cy = 66; let out = '';
  items.slice(0, 14).forEach((it, i) => {
    const ang = (i / n) * 2 * Math.PI - Math.PI / 2, len = 10 + (it.count / max) * 54;
    const x0 = cx + 10 * Math.cos(ang), y0 = cy + 10 * Math.sin(ang), x1 = cx + len * Math.cos(ang), y1 = cy + len * Math.sin(ang);
    out += `<line x1="${x0.toFixed(1)}" y1="${y0.toFixed(1)}" x2="${x1.toFixed(1)}" y2="${y1.toFixed(1)}" stroke="${PAL[i % PAL.length]}" stroke-width="5" stroke-linecap="round"/>`;
  });
  const legend = items.slice(0, 8).map((it, i) => `<div class="lg"><span class="sw" style="background:${PAL[i % PAL.length]}"></span>${esc(it.key)} <b style="color:var(--text)">${it.count}</b></div>`).join('');
  return `<div class="donut"><svg width="132" height="132" viewBox="0 0 132 132">${out}</svg><div class="legend">${legend || '—'}</div></div>`;
}

export function histStacked(buckets) {
  if (!buckets || !buckets.length) return empty('no events');
  const totals = {};
  buckets.forEach((b) => { const s = b.series || { events: b.count }; for (const k in s) totals[k] = (totals[k] || 0) + s[k]; });
  const series = Object.keys(totals).sort((a, b) => totals[b] - totals[a]).slice(0, 7);
  const W = 560, H = 150, PL = 30, PB = 16, PT = 6, PR = 6, plotW = W - PL - PR, plotH = H - PT - PB;
  const max = Math.max(1, ...buckets.map((b) => b.count));
  const bw = plotW / buckets.length;
  let bars = '';
  buckets.forEach((b, i) => {
    const s = b.series || { events: b.count }; let y = PT + plotH;
    series.forEach((k, si) => {
      const v = s[k] || 0; if (!v) return;
      const bh = (v / max) * plotH; y -= bh;
      const col = k === 'alert' ? 'var(--crit)' : PAL[si % PAL.length];
      bars += `<rect x="${(PL + i * bw + 1).toFixed(1)}" y="${y.toFixed(1)}" width="${Math.max(1, bw - 2).toFixed(1)}" height="${bh.toFixed(1)}" fill="${col}"><title>${esc(k)} ×${v}</title></rect>`;
    });
  });
  let grid = '';
  for (let g = 0; g <= 2; g++) {
    const y = PT + plotH - (g / 2) * plotH;
    grid += `<line x1="${PL}" y1="${y.toFixed(1)}" x2="${W - PR}" y2="${y.toFixed(1)}" stroke="var(--border)" stroke-width="1"/>`;
    grid += `<text x="${PL - 5}" y="${(y + 3).toFixed(1)}" text-anchor="end" fill="var(--faint)" font-size="9">${Math.round((max * g) / 2)}</text>`;
  }
  const multiDay = (() => { const a = new Date(buckets[0].key), b = new Date(buckets[buckets.length - 1].key); return !isNaN(a) && !isNaN(b) && a.toDateString() !== b.toDateString(); })();
  const fmt = (t) => { const d = new Date(t); if (isNaN(d)) return t; return multiDay ? d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }); };
  grid += `<text x="${PL}" y="${H - 3}" fill="var(--faint)" font-size="9">${fmt(buckets[0].key)}</text>`;
  grid += `<text x="${W - PR}" y="${H - 3}" text-anchor="end" fill="var(--faint)" font-size="9">${fmt(buckets[buckets.length - 1].key)}</text>`;
  const legend = series.map((k, si) => `<span class="lg"><span class="sw" style="background:${k === 'alert' ? 'var(--crit)' : PAL[si % PAL.length]}"></span>${esc(k)}</span>`).join('');
  return `<svg class="trend" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">${grid}${bars}</svg><div class="legend" style="display:flex;gap:12px;flex-wrap:wrap;margin-top:6px;font-size:11.5px">${legend}</div>`;
}
export function histBars(buckets) {
  if (!buckets || !buckets.length) return empty('no events');
  const W = 560, H = 150, PL = 30, PB = 16, PT = 6, PR = 6, plotW = W - PL - PR, plotH = H - PT - PB;
  const max = Math.max(1, ...buckets.map((b) => b.count));
  const bw = plotW / buckets.length; let bars = '', grid = '';
  buckets.forEach((b, i) => {
    const bh = (b.count / max) * plotH;
    bars += `<rect x="${(PL + i * bw + 1).toFixed(1)}" y="${(PT + plotH - bh).toFixed(1)}" width="${Math.max(1, bw - 2).toFixed(1)}" height="${bh.toFixed(1)}" fill="var(--primary)" opacity="0.9"><title>${esc(b.key)}: ${b.count}</title></rect>`;
  });
  for (let g = 0; g <= 2; g++) {
    const y = PT + plotH - (g / 2) * plotH;
    grid += `<line x1="${PL}" y1="${y.toFixed(1)}" x2="${W - PR}" y2="${y.toFixed(1)}" stroke="var(--border)" stroke-width="1"/>`;
    grid += `<text x="${PL - 5}" y="${(y + 3).toFixed(1)}" text-anchor="end" fill="var(--faint)" font-size="9">${Math.round((max * g) / 2)}</text>`;
  }
  const multiDay = (() => { const a = new Date(buckets[0].key), b = new Date(buckets[buckets.length - 1].key); return !isNaN(a) && !isNaN(b) && a.toDateString() !== b.toDateString(); })();
  const fmt = (t) => { const d = new Date(t); if (isNaN(d)) return t; return multiDay ? d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }); };
  grid += `<text x="${PL}" y="${H - 3}" fill="var(--faint)" font-size="9">${fmt(buckets[0].key)}</text>`;
  grid += `<text x="${W - PR}" y="${H - 3}" text-anchor="end" fill="var(--faint)" font-size="9">${fmt(buckets[buckets.length - 1].key)}</text>`;
  return `<svg class="trend" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">${grid}${bars}</svg>`;
}

function shade(t) { t = Math.max(0.14, Math.min(1, t)); const a = [0, 212, 255], b = [255, 59, 141]; const m = a.map((v, i) => Math.round(v + (b[i] - v) * t)); return `rgb(${m[0]},${m[1]},${m[2]})`; }

export function worldMap(geo, src, dst) {
  const W = 760, H = 360, P = (lon, lat) => [((lon + 180) / 360) * W, ((90 - lat) / 180) * H];
  src = src || {}; dst = dst || {};
  const maxS = Math.max(1, ...Object.values(src)), maxD = Math.max(1, ...Object.values(dst));
  const rings = (c) => (typeof c.g[0][0][0] === 'number') ? c.g : c.g.flat();
  let grid = '';
  for (let x = 0; x <= W; x += 38) grid += `<line x1="${x}" y1="0" x2="${x}" y2="${H}" stroke="#0a1520" stroke-width="0.6"/>`;
  for (let y = 0; y <= H; y += 38) grid += `<line x1="0" y1="${y}" x2="${W}" y2="${y}" stroke="#0a1520" stroke-width="0.6"/>`;
  const frame = `<g fill="none" stroke="#1d5d78" stroke-width="1.2"><path d="M10 28V10h18M${W - 28} 10h18v18M${W - 10} ${H - 28}v18h-18M28 ${H - 10}H10v-18"/></g>`;
  const axes = `<g stroke="#0e3a4d" stroke-width="0.8" opacity="0.7"><line x1="${W / 2}" y1="12" x2="${W / 2}" y2="${H - 12}" stroke-dasharray="3 8"/><line x1="12" y1="${H / 2}" x2="${W - 12}" y2="${H / 2}" stroke-dasharray="3 8"/></g>`;
  const hatch = `<defs><pattern id="destHatch" width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="5" stroke="#f990c0" stroke-width="1" opacity="0.55"/></pattern></defs>`;
  const conts = [['NORTH AMERICA', -100, 45], ['SOUTH AMERICA', -60, -15], ['EUROPE', 18, 52], ['AFRICA', 20, 3], ['ASIA', 95, 45], ['OCEANIA', 140, -25]];
  const clabels = conts.map(([t, lon, lat]) => { const [x, y] = P(lon, lat); return `<text x="${x.toFixed(0)}" y="${y.toFixed(0)}" fill="#38627a" font-size="8" font-weight="800" letter-spacing="2" text-anchor="middle" pointer-events="none">${t}</text>`; }).join('');
  const byIso = {};
  geo.forEach((c) => { if (c.iso) byIso[c.iso] = c; });
  let countries = '';
  geo.forEach((c) => {
    let d = '';
    rings(c).forEach((ring) => { ring.forEach((pt, i) => { const [x, y] = P(pt[0], pt[1]); d += (i ? 'L' : 'M') + x.toFixed(1) + ' ' + y.toFixed(1); }); d += 'Z'; });
    const n = Number(src[c.iso] || 0), m = Number(dst[c.iso] || 0);
    if (!n && !m) {
      countries += `<path d="${d}" fill="#030508" stroke="#101c28" stroke-width="0.55"/>`;
      return;
    }
    const t = Math.max(n / maxS, m / maxD);
    const source = n > 0;
    const fill = source ? `rgba(27,169,245,${(0.14 + t * 0.58).toFixed(2)})` : 'rgba(249,144,192,0.14)';
    const stroke = source ? '#4fc3ff' : '#f990c0';
    const pivot = source ? 'src_ip' : 'dest_ip';
    countries += `<path class="mapcountry" d="${d}" data-pivot-field="data.geoip.${pivot}.iso" data-pivot-value="${esc(c.iso)}" fill="${fill}" stroke="${stroke}" stroke-width="${(0.7 + t * 0.8).toFixed(1)}"><title>${esc(c.name)} — source ×${n} · destination ×${m} (click to hunt)</title></path>`;
    if (m) countries += `<path d="${d}" fill="url(#destHatch)" stroke="none" pointer-events="none"/>`;
  });
  let labels = '';
  const topSrc = Object.entries(src).sort((a, b) => b[1] - a[1]).slice(0, 6);
  topSrc.forEach(([iso, n]) => {
    const c = byIso[iso]; if (!c) return;
    const [x, y] = P(c.c[0], c.c[1]);
    labels += `<g class="maplabel"><path d="M${x.toFixed(1)} ${(y - 4).toFixed(1)}l-4 8h8z" fill="#1ba9f5"/><text x="${(x + 7).toFixed(1)}" y="${(y + 1).toFixed(1)}" fill="#8fd8ff" font-size="8" font-weight="800">${esc(iso)} ${n}</text></g>`;
  });
  const topDst = Object.entries(dst).sort((a, b) => b[1] - a[1]).slice(0, 6);
  topDst.forEach(([iso, n]) => {
    const c = byIso[iso]; if (!c) return;
    const [x, y] = P(c.c[0], c.c[1]);
    labels += `<g class="maplabel"><rect x="${(x - 3).toFixed(1)}" y="${(y + 4).toFixed(1)}" width="6" height="6" fill="none" stroke="#f990c0" stroke-width="1.2" transform="rotate(45 ${x.toFixed(1)} ${(y + 7).toFixed(1)})"/><text x="${(x + 7).toFixed(1)}" y="${(y + 10).toFixed(1)}" fill="#ffb4d6" font-size="8" font-weight="800">${esc(iso)} ${n}</text></g>`;
  });
  const has = Object.keys(src).length || Object.keys(dst).length;
  const legend = `<div class="maplegend"><div class="lg"><span class="sw" style="background:var(--primary)"></span>source</div><div class="lg"><span class="sw" style="background:repeating-linear-gradient(45deg,#f990c0 0 1px,transparent 1px 3px);border:1px solid #f990c0"></span>destination</div></div>`;
  const tools = `<div class="maptools"><button class="mz" data-z="1" title="Zoom in">+</button><button class="mz" data-z="-1" title="Zoom out">−</button><button class="mz" data-z="0" title="Reset">⌂</button></div>`;
  const overlay = has ? '' : '<div class="mapempty">GeoIP not configured · run <span class="mono">ocelli geoip fetch</span></div>';
  return `<div class="mapbox">${tools}<svg id="mapsvg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid meet" style="cursor:grab">${hatch}${grid}${axes}${frame}${countries}${clabels}${labels}</svg>${legend}${overlay}</div>`;
}

export function severityBadge(sev) { return `<span class="badge s-${esc(sev)}"><span class="d"></span>${esc(sev)}</span>`; }
