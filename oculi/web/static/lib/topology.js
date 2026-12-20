import { esc } from '../components.js';

// lib/topology.js - flow topology layout and edge drawing.
// DOM-only: no app state, no event wiring, so it can be exercised in a
// static harness as well as from the console.

export function drawTopology(panel) {
  const body = panel.querySelector('.flow-body');
  const svg = panel.querySelector('.flow-edges');
  if (!body || !svg) return;
  const br = body.getBoundingClientRect();
  if (!br.width || !br.height) return;
  const nodes = new Map();
  panel.querySelectorAll('[data-flow-node]').forEach((n) => nodes.set(n.dataset.flowKey, n));
  // Address boxes inside the host are the real edge endpoints.
  panel.querySelectorAll('[data-member]').forEach((m) => nodes.set(`s:${m.dataset.member}`, m));
  const bundled = [...panel.querySelectorAll('[data-flow-edge]')];
  const rows = bundled.length ? bundled : [...panel.querySelectorAll('[data-flow-pair]')];
  if (!rows.length) { svg.innerHTML = ''; return; }
  // Bipartite topology: sources left, services right. A radial ring
  // crossed every edge through the hub; two ordered columns keep the
  // graph connected and readable.
  const srcNodes = [...panel.querySelectorAll('.flow-src [data-flow-node]')];
  const dstNodes = [...panel.querySelectorAll('.flow-dst [data-flow-node]')];
  const links = rows.map((r) => ({
    s: r.dataset.flowSrcKey, d: r.dataset.flowDstKey,
    n: parseInt(r.dataset.flowCount || '1', 10) || 1,
  })).filter((l) => l.s && l.d);
  const degree = new Map();
  links.forEach((l) => {
    degree.set(l.s, (degree.get(l.s) || 0) + l.n);
    degree.set(l.d, (degree.get(l.d) || 0) + l.n);
  });
  let srcOrder = [...srcNodes].sort((a, b) =>
    (degree.get(b.dataset.flowKey) || 0) - (degree.get(a.dataset.flowKey) || 0));
  let dstOrder = [...dstNodes].sort((a, b) =>
    (degree.get(b.dataset.flowKey) || 0) - (degree.get(a.dataset.flowKey) || 0));
  // Barycenter passes: each node moves toward the average position of the
  // nodes it connects to, which removes most crossings.
  const barycenter = (nodes, hits, rank) => new Map(nodes.map((node) => {
    const key = node.dataset.flowKey;
    const mine = hits.filter((l) => l.side === key);
    const weight = mine.reduce((sum, l) => sum + l.n, 0) || 1;
    const pos = mine.reduce((sum, l) => sum + l.n * (rank.get(l.other) ?? 0), 0);
    return [key, pos / weight];
  }));
  for (let pass = 0; pass < 2; pass += 1) {
    const dstRank = new Map(dstOrder.map((n, i) => [n.dataset.flowKey, i]));
    const sBary = barycenter(srcOrder, links.map((l) => ({ side: l.s, other: l.d, n: l.n })), dstRank);
    srcOrder.sort((a, b) => (sBary.get(a.dataset.flowKey) ?? 0) - (sBary.get(b.dataset.flowKey) ?? 0));
    const srcRank = new Map(srcOrder.map((n, i) => [n.dataset.flowKey, i]));
    const dBary = barycenter(dstOrder, links.map((l) => ({ side: l.d, other: l.s, n: l.n })), srcRank);
    dstOrder.sort((a, b) => (dBary.get(a.dataset.flowKey) ?? 0) - (dBary.get(b.dataset.flowKey) ?? 0));
  }
  // Left to right, as sketched: the workstation on the left, its edges
  // fanning right into the service icons.
  const place = (items, align) => {
    if (!items.length) return;
    const heights = items.map((n) => n.getBoundingClientRect().height || 54);
    const used = heights.reduce((a, h) => a + h, 0);
    // Shrink the gaps before letting the column spill past the panel.
    const gap = items.length > 1
      ? Math.max(0, Math.min(10, (br.height - used - 16) / (items.length - 1))) : 0;
    const total = used + gap * (items.length - 1);
    let y = Math.max(8, (br.height - total) / 2);
    items.forEach((node, i) => {
      const w = node.getBoundingClientRect().width;
      node.style.position = 'absolute';
      node.style.left = align === 'left' ? '20px'
        : `${Math.max(20, br.width - w - 20)}px`;
      node.style.top = `${y}px`;
      y += heights[i] + gap;
    });
  };
  const hostBox = panel.querySelector('.flow-host');
  const srcItems = [...(hostBox ? [hostBox] : []), ...srcOrder];
  place(srcItems, 'left');

  // Services follow their lines instead of a rigid column: each icon sits at
  // the weighted centre of the address blocks that talk to it.
  const blockY = new Map();
  panel.querySelectorAll('[data-member]').forEach((m) => {
    const r = m.getBoundingClientRect();
    blockY.set(`s:${m.dataset.member}`, r.top + r.height / 2 - br.top);
  });
  srcOrder.forEach((node) => {
    const r = node.getBoundingClientRect();
    blockY.set(node.dataset.flowKey, r.top + r.height / 2 - br.top);
  });
  const pull = new Map();
  rows.forEach((row) => {
    const y = blockY.get(row.dataset.flowSrcKey);
    if (y === undefined) return;
    const n = parseInt(row.dataset.flowCount || '1', 10) || 1;
    const entry = pull.get(row.dataset.flowDstKey) || { sum: 0, n: 0 };
    entry.sum += y * n; entry.n += n;
    pull.set(row.dataset.flowDstKey, entry);
  });
  const previous = panel._flowPos || new Map();
  const wanted = dstOrder.map((node) => {
    const entry = pull.get(node.dataset.flowKey);
    const target = entry ? entry.sum / entry.n : br.height / 2;
    const prev = previous.get(node.dataset.flowKey);
    // Hysteresis: follow the data, but don't jump on every refresh.
    return { node, y: prev === undefined ? target : prev + (target - prev) * 0.35 };
  }).sort((a, b) => a.y - b.y);
  const gap = 22;
  let cursor = 8;
  wanted.forEach((item) => {
    const h = item.node.getBoundingClientRect().height || 30;
    item.h = h;
    item.top = Math.max(cursor, item.y - h / 2);
    cursor = item.top + h + gap;
  });
  const overflow = Math.max(0, cursor - gap - (br.height - 8));
  const hostRect = hostBox ? hostBox.getBoundingClientRect() : null;
  const hostMid = hostRect ? hostRect.top + hostRect.height / 2 - br.top : br.height / 2;
  const maxDy = Math.max(1, ...wanted.map((i) => Math.abs(i.top + i.h / 2 - hostMid)));
  const nextPos = new Map();
  wanted.forEach((item) => {
    const node = item.node;
    const w = node.getBoundingClientRect().width;
    const dy = Math.abs(item.top + item.h / 2 - hostMid);
    // A fan, not a column: the further a service sits from the host's
    // midline, the closer it lands, so the arrows end unevenly.
    const inset = (dy / maxDy) * Math.min(90, br.width * 0.09);
    node.style.position = 'absolute';
    node.style.left = `${Math.max(20, br.width - w - 20 - inset)}px`;
    node.style.top = `${Math.max(8, item.top - overflow)}px`;
    nextPos.set(node.dataset.flowKey, Math.max(8, item.top - overflow) + item.h / 2);
  });
  panel._flowPos = nextPos;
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
    const bothInternal = row.dataset.flowInternal === '1';
    const raw = String(row.dataset.flowApp || 'flow');
    const kind = attack ? 'attack' : (colors[raw] ? raw : 'flow');
    const width = (1.2 + (count / max) * 3.2).toFixed(2);
    const title = row.getAttribute('title') || '';
    paths.push(`<path class="flow-edge ${kind}${bothInternal ? ' internal' : ''}" d="${d}" style="stroke-width:${width}" marker-end="url(#flowArrow-${kind})" data-src-key="${esc(row.dataset.flowSrcKey || '')}" data-dst-key="${esc(row.dataset.flowDstKey || '')}"/>`);
    paths.push(`<path class="flow-edge-hit" d="${d}" data-src-key="${esc(row.dataset.flowSrcKey || '')}" data-dst-key="${esc(row.dataset.flowDstKey || '')}"><title>${esc(title)}</title></path>`);
  });
  svg.setAttribute('viewBox', `0 0 ${br.width.toFixed(1)} ${br.height.toFixed(1)}`);
  svg.innerHTML = `<defs>${defs}</defs>${paths.join('')}`;
}
