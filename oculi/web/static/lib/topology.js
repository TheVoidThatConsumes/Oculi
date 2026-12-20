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
  // The host is the hub: centre the workstation and let the services
  // radiate around it, each at its own distance so arrow lengths vary.
  const hostBox = panel.querySelector('.flow-host');
  const cx = br.width / 2;
  const cy = br.height / 2;
  if (hostBox) {
    const hw = hostBox.getBoundingClientRect().width;
    hostBox.style.position = 'absolute';
    hostBox.style.left = `${cx - hw / 2}px`;
    hostBox.style.top = `${cy - hostBox.getBoundingClientRect().height / 2}px`;
  }
  srcOrder.forEach((node, i) => {
    node.style.position = 'absolute';
    node.style.left = '20px';
    node.style.top = `${22 + i * 62}px`;
  });
  const hostSize = hostBox
    ? hostBox.getBoundingClientRect()
    : { width: 180, height: 110 };
  // The ring clears the chassis by an icon's own size.
  const rx = Math.max(hostSize.width / 2 + 110, br.width / 2 - 120);
  const ry = Math.max(hostSize.height / 2 + 100, br.height / 2 - 130);
  const maxCount = Math.max(1, ...dstOrder.map((n) => Number(n.dataset.netCount || 0)));
  dstOrder.forEach((node, i) => {
    const angle = -Math.PI / 2 + (i * 2 * Math.PI) / Math.max(1, dstOrder.length);
    const w = node.getBoundingClientRect().width;
    const h = node.getBoundingClientRect().height;
    // Busier services sit further out; never closer than the base ring.
    const depth = 0.95 + 0.2 * (Number(node.dataset.netCount || 0) / maxCount);
    node.style.position = 'absolute';
    node.style.left = `${Math.min(br.width - w - 16, Math.max(16, cx + rx * depth * Math.cos(angle) - w / 2))}px`;
    node.style.top = `${Math.min(br.height - h - 16, Math.max(44, cy + 10 + ry * depth * Math.sin(angle) - h / 2))}px`;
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
