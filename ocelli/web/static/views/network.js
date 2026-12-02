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

export function renderNetwork(state) {
  const res = state.network && state.network.data;
  const agg = (res && res.aggregations) || {};
  const total = (res && res.total) || 0;
  const types = B(agg.types);
  const dnsCount = (types.find((t) => t.key === 'dns') || {}).count || 0;
  const src = B(agg.src), dst = B(agg.dst), ports = B(agg.ports), dns = B(agg.dns), sni = B(agg.sni);
  const srcCard = V(agg.src_card), dstCard = V(agg.dst_card);

  return `
    <div class="kpis">
      ${C.stat('Network events', total, { accent: true })}
      ${C.stat('Unique sources', srcCard, { sub: 'src_ip' })}
      ${C.stat('Unique destinations', dstCard, { sub: 'dest_ip' })}
      ${C.stat('DNS queries', dnsCount)}
    </div>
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
      ${C.panel('How to read this', '<p class="dim">Every bar is a pivot: click a source, destination, port, DNS name or SNI to open it in Hunting with the matching event type. Data is limited to the selected time range.</p>')}
    </div>`;
}
