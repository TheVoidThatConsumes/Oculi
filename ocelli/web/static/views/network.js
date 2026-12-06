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
    return `<a class="syscard syscard-link" href="#/events?host=${encodeURIComponent(i.key)}" title="Show events for ${C.esc(i.key)}">
      <div class="syshead"><span class="sysdot"></span><b>${C.esc(i.key)}</b><span class="syscount">${i.count}</span></div>
      <div class="sysbar"><span style="width:${Math.max(2, Math.round((i.count / max) * 100))}%"></span></div>
      <div class="sysmeta"><span>events for host</span><span>${share}% of net</span></div>
    </a>`;
  }).join('')}</div>`;
}

export function renderNetwork(state) {
  const pageHead = () => C.pagehead(
    'Monitor',
    'Network',
    'Flow, DNS, HTTP, TLS, and SSH telemetry. Host cards open events; bar pivots are explicit.',
    '<a class="btn" href="#/events">Open event explorer</a>',
  );
  const res = state.network && state.network.data;
  if (!res) {
    return pageHead() + (state.network && state.network.error
      ? C.callout('bad', 'Network telemetry could not be loaded', C.esc(state.network.error))
      : C.loading('Loading network telemetry…'));
  }
  const agg = (res && res.aggregations) || {};
  const total = (res && res.total) || 0;
  const types = B(agg.types);
  const src = B(agg.src), dst = B(agg.dst), ports = B(agg.ports), dns = B(agg.dns), sni = B(agg.sni);
  const hosts = B(agg.hosts);
  const srcCard = V(agg.src_card), dstCard = V(agg.dst_card);
  const hostCard = V(agg.host_card);

  return `
    ${pageHead()}
    <div class="kpis">
      ${C.stat('Network events', total, { accent: true, href: '#/events' })}
      ${C.stat('Connected systems', hostCard, { sub: 'hosts in window' })}
      ${C.stat('Unique sources', srcCard, { sub: 'source IPs' })}
      ${C.stat('Unique destinations', dstCard, { sub: 'destination IPs' })}
    </div>
    ${C.panel('Connected systems — hosts reporting in this window',
      connectedSystems(hosts, total), 'style="margin-bottom:16px"', '<span class="table-hint">Click a host to open its event stream</span>')}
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
