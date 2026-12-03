// views/network.js — network overview + click-to-pivot facets
import * as C from '../components.js';

const B = (a) => (a && a.buckets) || [];
const V = (a) => (a && a.value) || 0;
const NET_TYPES = ['flow', 'dns', 'http', 'tls', 'ssh'];

function linkBars(items, type) {
  if (!items || !items.length) return C.empty('no data');
  const max = Math.max(1, ...items.map((i) => i.count));
  return items.map((i) => `<div class="bar npivot" data-net-link="${C.esc(i.key)}" data-net-type="${type}" title="Hunt ${C.esc(i.key)}">
    <span class="nm">${C.esc(i.key)}</span><span class="tk"><span class="fl" style="width:${Math.round((i.count / max) * 100)}%"></span></span><span class="vl">${i.count}</span></div>`).join('');
}

function connectedSystems(items, total) {
  if (!items || !items.length) return C.empty('no connected systems in this window');
  const max = Math.max(1, ...items.map((i) => i.count));
  return `<div class="sysgrid">${items.map((i) => {
    const share = total ? Math.round((i.count / total) * 100) : 0;
    return `<div class="syscard">
      <div class="syshead"><span class="sysdot"></span><b title="${C.esc(i.key)}">${C.esc(i.key)}</b><span class="syscount">${i.count}</span></div>
      <div class="sysbar"><span style="width:${Math.max(2, Math.round((i.count / max) * 100))}%"></span></div>
      <div class="sysmeta"><span>connected</span><span>${share}% of net</span></div>
    </div>`;
  }).join('')}</div>`;
}

export function renderNetwork(state) {
  const res = state.network && state.network.data;
  const agg = (res && res.aggregations) || {};
  const total = (res && res.total) || 0;
  const types = B(agg.types);
  const src = B(agg.src), dst = B(agg.dst), ports = B(agg.ports), dns = B(agg.dns), sni = B(agg.sni);
  const hosts = B(agg.hosts);
  const srcCard = V(agg.src_card), dstCard = V(agg.dst_card);
  const hostCard = V(agg.host_card);

  return `
    <div class="kpis">
      ${C.stat('Network events', total, { accent: true })}
      ${C.stat('Connected systems', hostCard, { sub: 'host' })}
      ${C.stat('Unique sources', srcCard, { sub: 'src_ip' })}
      ${C.stat('Unique destinations', dstCard, { sub: 'dest_ip' })}
    </div>
    ${C.panel('Connected systems — hosts reporting in this window',
      connectedSystems(hosts, total), 'style="margin-bottom:14px"')}
    <div class="grid">
      ${C.panel('Network events over time', C.histStacked(B(agg.over_time)))}
      ${C.panel('Event mix', C.donut(types))}
    </div>
    <div class="grid">
      ${C.panel('Top source IPs', linkBars(src, 'flow'))}
      ${C.panel('Top destination IPs', linkBars(dst, 'flow'))}
    </div>
    <div class="grid">
      ${C.panel('Top destination ports', linkBars(ports, 'flow'))}
      ${C.panel('Top DNS queries', linkBars(dns, 'dns'))}
    </div>
    <div class="grid">
      ${C.panel('Top TLS SNI', linkBars(sni, 'tls'))}
      ${C.panel('How to read this', '<p class="dim">Connected systems are hosts reporting network telemetry in the selected window. Every bar is a pivot: click a source, destination, port, DNS name or SNI to open it in Hunting with the matching event type.</p>')}
    </div>`;
}
