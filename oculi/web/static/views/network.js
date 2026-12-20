// views/network.js — observed flow topology and network operations
import * as C from '../components.js';

const B = (a) => (a && a.buckets) || [];
const V = (a) => (a && a.value) || 0;
const PRIVATE = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|fe80|fc|fd)/i;
const NON_UNICAST = /^(224\.|239\.|255\.|0\.0\.0\.0$|ff0[0-9]:|01:00:5e|33:33)/i;
const internal = (value) => PRIVATE.test(String(value || ''));
const clip = (v, n) => {
  const s = String(v ?? '');
  return s.length > n ? s.slice(0, n - 1) + '…' : s;
};

const SERVICE_PORTS = {
  22: 'SSH', 25: 'SMTP', 53: 'DNS', 67: 'DHCP', 68: 'DHCP', 80: 'HTTP',
  123: 'NTP', 389: 'LDAP', 443: 'TLS', 445: 'SMB', 587: 'SMTP', 636: 'LDAPS',
  993: 'IMAPS', 995: 'POP3S', 3306: 'MySQL', 3389: 'RDP', 5353: 'mDNS',
  5432: 'Postgres', 6379: 'Redis', 8080: 'HTTP', 8443: 'TLS',
};

function serviceName(port, fallback = '') {
  return SERVICE_PORTS[Number(port)] || fallback || 'flow';
}

function canonical(ev) {
  const d = ev.data || {};
  let src = d.src_ip || '';
  let dst = d.dest_ip || '';
  const type = String(ev.event_type || d.event_type || 'flow').toLowerCase();
  let port = d.dest_port;
  let proto = d.proto || '';
  let app = d.app_proto || '';
  let detail = '';
  let attack = false;

  if (type === 'dns' || (d.dns && typeof d.dns === 'object')) {
    const dns = d.dns || {};
    // DNS responses are observed server -> client. Normalize the flow back to
    // the query direction so every arrow means "who asked for this".
    if (dns.qr === true || String(dns.flags || '').startsWith('8')) {
      const t = src; src = dst; dst = t;
    }
    port = 53;
    proto = proto || 'UDP';
    app = 'dns';
    const q = dns.query || (Array.isArray(dns.queries) && dns.queries[0] && dns.queries[0].rrname) || '';
    detail = String(q || '');
  } else if (type === 'tls') {
    app = 'tls';
    detail = String((d.tls && d.tls.sni) || '');
  } else if (type === 'http') {
    app = 'http';
    detail = String((d.http && (d.http.hostname || d.http.host)) || '');
  } else if (type === 'ssh') {
    app = 'ssh';
  } else if (d.alert) {
    attack = true;
  }

  return {
    src, dst, port, proto, app: String(app || type), type,
    detail, attack, ts: ev.timestamp, host: String(ev.host || ''),
  };
}

function buildFlowModel(hits, alertHits) {
  const pairs = new Map();
  const sources = new Map();
  const dests = new Map();
  const attackPairs = new Set();

  (alertHits || []).forEach((ev) => {
    const f = canonical(ev);
    if (f.src && f.dst) {
      attackPairs.add(`${f.src}\u0000${f.dst}`);
      attackPairs.add(`${f.dst}\u0000${f.src}`);
    }
  });

  hits.forEach((ev) => {
    const f = canonical(ev);
    if (!f.src || !f.dst || f.src === f.dst) return;
    if (NON_UNICAST.test(f.src) || NON_UNICAST.test(f.dst)) return;
    const s = sources.get(f.src) || { key: f.src, count: 0, hosts: new Map() };
    s.count += 1;
    if (f.host) s.hosts.set(f.host, (s.hosts.get(f.host) || 0) + 1);
    sources.set(f.src, s);
    const d = dests.get(f.dst) || { key: f.dst, count: 0, ports: new Map(), apps: new Map(), details: new Map() };
    d.count += 1;
    d.ports.set(f.port, (d.ports.get(f.port) || 0) + 1);
    d.apps.set(f.app, (d.apps.get(f.app) || 0) + 1);
    if (f.detail) d.details.set(f.detail, (d.details.get(f.detail) || 0) + 1);
    dests.set(f.dst, d);

    const key = `${f.src}\u0000${f.dst}`;
    const p = pairs.get(key) || {
      src: f.src, dst: f.dst, count: 0, ports: new Map(), apps: new Map(), details: new Map(),
      attack: attackPairs.has(key), last: f.ts || '',
    };
    p.count += 1;
    if (f.ts && String(f.ts) > String(p.last)) p.last = f.ts;
    p.ports.set(f.port, (p.ports.get(f.port) || 0) + 1);
    p.apps.set(f.app, (p.apps.get(f.app) || 0) + 1);
    if (f.detail) p.details.set(f.detail, (p.details.get(f.detail) || 0) + 1);
    pairs.set(key, p);
  });

  const top = (map, n) => [...map.values()].sort((a, b) => b.count - a.count).slice(0, n);
  const allPairs = [...pairs.values()].sort((a, b) => b.count - a.count);
  const topPairs = allPairs.slice(0, 10);
  const srcTop = top(sources, 6);
  const dstTop = top(dests, 8);
  const srcKeys = new Set(srcTop.map((x) => x.key));
  const dstKeys = new Set(dstTop.map((x) => x.key));
  const shownPairs = topPairs.filter((p) => srcKeys.has(p.src) && dstKeys.has(p.dst));

  const displayed = shownPairs.slice(0, 8);
  const usedSources = new Set(displayed.map((p) => p.src));
  const usedDests = new Set(displayed.map((p) => p.dst));
  // The topology answers "which services?" while the table keeps pair
  // detail: group destinations by service and bundle their edges.
  const serviceDests = new Map();
  const bundles = new Map();
  displayed.forEach((p) => {
    const svc = pairService(p);
    const key = `svc:${svc.app || 'flow'}:${svc.port || ''}`;
    const g = serviceDests.get(key) || {
      key, label: svc.text, app: svc.app, count: 0, hosts: new Set(),
      attack: false,
    };
    g.count += p.count;
    g.hosts.add(p.dst);
    g.attack = g.attack || p.attack;
    serviceDests.set(key, g);
    const bkey = `${p.src}\u0000${key}`;
    const b = bundles.get(bkey) || {
      src: p.src, dst: key, label: svc.text, app: svc.app, count: 0,
      attack: false, internal: false,
    };
    b.count += p.count;
    b.attack = b.attack || p.attack;
    // Both ends inside the LAN reads differently from traffic leaving it.
    b.internal = b.internal || (internal(p.src) && internal(p.dst));
    bundles.set(bkey, b);
  });
  return {
    destServices: [...serviceDests.values()]
      .map((g) => ({ ...g, sub: `${g.hosts.size} destination${g.hosts.size === 1 ? '' : 's'}${g.attack ? ' · alert flow' : ''}` }))
      .sort((a, b) => b.count - a.count).slice(0, 8),
    bundles: [...bundles.values()],
    sources: srcTop.filter((s) => usedSources.has(s.key)),
    dests: dstTop.filter((d) => usedDests.has(d.key)),
    pairs: displayed,
    tablePairs: displayed,
    allPairs,
    omittedPairs: Math.max(0, allPairs.length - shownPairs.length),
    totalPairs: allPairs.length,
    sampled: hits.length,
  };
}

function pairService(p) {
  const port = [...p.ports.entries()].sort((a, b) => b[1] - a[1])[0];
  const app = [...p.apps.entries()].sort((a, b) => b[1] - a[1])[0];
  const detail = [...p.details.entries()].sort((a, b) => b[1] - a[1])[0];
  const portNo = port ? port[0] : '';
  const appName = app ? app[0] : '';
  const label = serviceName(portNo, appName || 'flow');
  return {
    port: portNo,
    app: appName,
    label,
    text: `${label}${portNo ? ` · ${portNo}` : ''}`,
    detail: detail ? detail[0] : '',
  };
}

function destSub(d) {
  const app = [...d.apps.entries()].sort((a, b) => b[1] - a[1])[0];
  const port = [...d.ports.entries()].sort((a, b) => b[1] - a[1])[0];
  const label = serviceName(port && port[0], app && app[0]);
  return `${internal(d.key) ? 'internal' : 'external'} · ${label}${port ? '/' + port[0] : ''}`;
}

function flowNode(n, side) {
  const kind = side === 'src' ? 'source' : 'dest';
  const key = `${side === 'src' ? 's' : 'd'}:${n.key}`;
  const display = {
    label: n.key,
    sub: side === 'src'
      ? `${internal(n.key) ? 'internal' : 'external'} · source`
      : destSub(n),
  };
  return `<button type="button" class="flow-node ${kind}"
    data-flow-node data-flow-key="${C.esc(key)}"
    data-net-node="1" data-net-kind="${side === 'src' ? 'endpoint' : 'service'}"
    data-net-value="${C.esc(n.key)}" data-net-label="${C.esc(display.label)}"
    data-net-count="${C.esc(n.count)}" data-net-sub="${C.esc(display.sub)}"
    aria-label="${C.esc(display.label)}, ${C.esc(n.count)} events">
    <span class="flow-node-art">${kind === 'source' ? C.icon(internal(n.key) ? 'host' : 'globe', { size: 17 }) : C.icon(SERVICE_ICON[String(n.app || '').toLowerCase()] || 'globe', { size: 17 })}</span>
    <span class="flow-node-copy"><b title="${C.esc(display.label)}">${C.esc(clip(display.label, 26))}</b><span>${C.esc(display.sub)}</span></span>
    <span class="flow-node-count">${C.esc(n.count)}</span>
  </button>`;
}

const SERVICE_ICON = { dns: 'dns', http: 'globe', tls: 'lock', ssh: 'terminal', ntp: 'clock', smb: 'database', flow: 'globe' };
// When the detector only says "flow", the port still says what the service is.
const PORT_ICON = { 22: 'terminal', 53: 'dns', 80: 'globe', 123: 'clock', 443: 'lock', 445: 'database', 5432: 'database', 8443: 'lock' };
const serviceGlyph = (app, port) => {
  const key = String(app || '').toLowerCase();
  return (key && key !== 'flow' && SERVICE_ICON[key]) || PORT_ICON[String(port || '')] || 'globe';
};

function serviceNode(n) {
  const key = `d:${n.key}`;
  return `<button type="button" class="flow-node dest icon-node"
    data-flow-node data-flow-key="${C.esc(key)}"
    data-net-node="1" data-net-kind="service"
    data-net-value="${C.esc(n.key)}" data-net-label="${C.esc(n.label)}"
    data-net-count="${C.esc(n.count)}" data-net-sub="${C.esc(n.sub)}"
    aria-label="${C.esc(n.label)}, ${C.esc(n.count)} events" title="${C.esc(n.label)} · ${C.esc(n.sub)}">
    <span class="flow-node-art">${C.icon(serviceGlyph(n.app, String(n.label || '').split(' · ')[1]), { size: 20 })}<i class="flow-node-count" title="${C.esc(n.sub)}">${C.esc(n.count)}</i></span>
    <span class="flow-node-caption">${C.esc(String(n.label || '').split(' · ')[0])}</span>
  </button>`;
}

function pairRows(model, total) {
  if (!model.pairs.length) return '<tr><td colspan="7" class="empty">No paired flows in the latest sample.</td></tr>';
  return model.pairs.map((p) => {
    const svc = pairService(p);
    const share = total ? Math.round((p.count / total) * 100) : 0;
    const attack = p.attack ? ' attack' : '';
    return `<tr class="flow-row${attack}" data-flow-pair data-flow-src-key="s:${C.esc(p.src)}" data-flow-dst-key="d:${C.esc(p.dst)}"
      data-flow-count="${p.count}" data-flow-attack="${p.attack ? '1' : '0'}" data-flow-app="${C.esc(svc.app)}"
      data-pair-src="${C.esc(p.src)}" data-pair-dst="${C.esc(p.dst)}" data-pair-count="${p.count}"
      data-pair-share="${share}" data-pair-service="${C.esc(svc.text)}"
      data-pair-app="${C.esc(svc.app)}" data-pair-detail="${C.esc(svc.detail)}" data-pair-last="${C.esc(p.last || '')}"
      title="${C.esc(p.src)} to ${C.esc(p.dst)} · ${C.esc(svc.text)}${svc.detail ? ' · ' + C.esc(svc.detail) : ''}">
      <td class="flow-src-cell"><span class="flow-dot"></span><span class="cell-truncate">${C.esc(p.src)}</span></td>
      <td class="flow-arrow-cell" aria-hidden="true">→</td>
      <td class="flow-dst-cell"><span class="cell-truncate">${C.esc(p.dst)}</span></td>
      <td><span class="flow-svc"><i class="flow-proto ${C.esc(/^(dns|tls|http|ssh)$/.test(svc.app) ? svc.app : 'flow')}"></i>${C.esc(svc.text)}</span>${svc.detail ? `<span class="flow-detail">${C.esc(clip(svc.detail, 30))}</span>` : ''}</td>
      <td class="num">${C.esc(p.count)}</td>
      <td class="num flow-share-cell"><span class="flow-share"><span class="flow-share-bar"><i style="width:${Math.max(1, share)}%"></i></span><b>${share}%</b></span></td>
      <td class="flow-action-cell"><button type="button" class="flow-open" data-net-pair aria-label="Inspect flow from ${C.esc(p.src)} to ${C.esc(p.dst)}">Open</button></td>
    </tr>`;
  }).join('');
}

function liveSignals(alerts) {
  const hits = (alerts && alerts.hits) || [];
  if (!hits.length) return C.empty('No network alerts in this window.');
  return hits.slice(0, 8).map((ev, i) => {
    const d = ev.data || {};
    const a = d.alert || {};
    const label = a.severity_label || 'INFO';
    const when = ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }) : '';
    return `<div class="net-signal" data-net-alert="${i}" tabindex="0" role="button" title="Open alert detail">
      <div class="net-signal-top">${C.severityBadge(label)}<span class="net-signal-time">${C.esc(when)}</span></div>
      <div class="net-signal-title">${C.esc(clip(a.signature || 'Network alert', 54))}</div>
      <div class="net-signal-path">${C.esc([d.src_ip, d.dest_ip].filter(Boolean).join(' → ') || ev.host || '')}</div>
    </div>`;
  }).join('');
}

export function renderNetwork(state) {
  const pageHead = () => C.pagehead(
    'Monitor',
    'Network',
    'Direction is source → destination; DNS responses are normalized to the query direction.',
    '<a class="btn" href="#/events">Open event explorer</a><a class="btn" href="#/hunting?type=flow">Hunt flows</a>',
  );
  const res = state.network && state.network.data;
  if (!res) {
    return pageHead() + (state.network && state.network.error
      ? C.callout('bad', 'Network telemetry could not be loaded', C.esc(state.network.error))
      : C.loading('Loading network topology…'));
  }

  const agg = res.aggregations || {};
  const total = res.total || 0;
  const hits = res.flowHits || res.hits || [];
  const alerts = (state.network && state.network.alerts) || { hits: [], total: 0, aggregations: {} };
  const alertTotal = alerts.total || 0;
  const types = B(agg.types);
  const model = buildFlowModel(hits, alerts.hits || []);
  const sampled = model.sampled;
  const srcCard = model.sources.length;
  const hostCard = V(agg.host_card) || new Set(hits.map((ev) => ev.host).filter(Boolean)).size;
  const destCard = model.dests.length;
  const alertSev = (alerts.aggregations && alerts.aggregations.severity && alerts.aggregations.severity.buckets) || [];

  const sampleTop = (pick, size = 12) => {
    const counts = new Map();
    hits.forEach((ev) => {
      const raw = pick(ev);
      const value = Array.isArray(raw) ? raw[0] : raw;
      if (value === undefined || value === null || value === '') return;
      counts.set(value, (counts.get(value) || 0) + 1);
    });
    return [...counts.entries()].map(([key, count]) => ({ key, count }))
      .sort((a, b) => b.count - a.count).slice(0, size);
  };
  const dns = sampleTop((ev) => ev.data && ev.data.dns && (ev.data.dns.query || (ev.data.dns.queries && ev.data.dns.queries[0] && ev.data.dns.queries[0].rrname)), 10);
  const sni = sampleTop((ev) => ev.data && ev.data.tls && ev.data.tls.sni, 10);
  const ports = sampleTop((ev) => ev.data && ev.data.dest_port, 10);

  const internalSrcs = model.sources.filter((x) => internal(x.key));
  const externalSrcs = model.sources.filter((x) => !internal(x.key));
  const hostNames = new Set();
  internalSrcs.forEach((x) => [...((x.hosts) || new Map()).keys()]
    .forEach((name) => hostNames.add(name)));
  const hostLabel = hostNames.size === 1 ? [...hostNames][0] : 'Internal';
  const hostBox = internalSrcs.length ? `<div class="flow-host" role="group" aria-label="Internal source host">
      <div class="flow-host-head"><b title="${C.esc(hostLabel)}">${C.esc(hostLabel)}</b><span class="flow-node-count">${C.esc(C.fmtCount(internalSrcs.reduce((sum, x) => sum + x.count, 0)))}</span></div>
      <div class="flow-host-blocks">${internalSrcs.map((x) => `<span class="host-block" data-member="${C.esc(x.key)}" data-net-node="1" data-net-kind="endpoint" data-net-value="${C.esc(x.key)}" data-net-label="${C.esc(x.key)}" data-net-count="${C.esc(x.count)}" data-net-sub="internal source" title="${C.esc(x.key)} · ${C.esc(C.fmtCount(x.count))} events · tap for details">${C.esc(x.key)}</span>`).join('')}</div>
    </div>` : '';
  const sourceNodes = hostBox + externalSrcs.map((x) => flowNode(x, 'src')).join('');
  const destNodes = (model.destServices || []).map(serviceNode).join('');
  const bundleData = (model.bundles || []).map((b) => `<span data-flow-edge data-flow-src-key="s:${C.esc(b.src)}" data-flow-dst-key="d:${C.esc(b.dst)}" data-flow-count="${b.count}" data-flow-attack="${b.attack ? '1' : '0'}" data-flow-internal="${b.internal ? '1' : '0'}" data-flow-app="${C.esc(b.app)}" title="${C.esc(b.src)} ${C.esc(b.label)} · ${b.count} events"></span>`).join('');
  const rows = pairRows({ pairs: model.tablePairs || model.pairs }, sampled || 1);

  const alertPair = model.pairs.find((p) => p.attack) || model.allPairs.find((p) => p.attack);
  const alertHit = alertPair ? {
    src: alertPair.src, dst: alertPair.dst,
    signature: ((alerts.hits || []).find((ev) => {
      const f = canonical(ev);
      return (f.src === alertPair.src && f.dst === alertPair.dst) || (f.src === alertPair.dst && f.dst === alertPair.src);
    }) || {}).data?.alert?.signature || 'Network alert',
  } : null;

  const talkers = model.sources.length ? model.sources : model.allPairs.slice(0, 8).map((p) => ({ key: p.src, count: p.count }));
  const talkerRows = talkers.map((x, i) => {
    const share = sampled ? Math.round((x.count / sampled) * 100) : 0;
    return `<tr data-net-node="1" data-net-kind="endpoint" data-net-value="${C.esc(x.key)}" data-net-label="${C.esc(x.key)}" data-net-count="${C.esc(x.count)}" data-net-sub="${C.esc(`${share}% of sampled events`)}" tabindex="0" title="Open network entity">
      <td class="dim">${String(i + 1).padStart(2, '0')}</td>
      <td class="ti mono"><span class="cell-truncate">${C.esc(x.key)}</span></td>
      <td class="num">${x.count}</td>
      <td class="num">${share}%</td>
      <td><span class="badge ${internal(x.key) ? 's-LOW' : 's-INFO'}">${internal(x.key) ? 'internal' : 'external'}</span></td>
    </tr>`;
  }).join('') || '<tr><td colspan="5" class="empty">no source traffic in this window</td></tr>';

  const serviceBars = model.dests.length
    ? model.dests.map((d) => {
      const app = [...d.apps.entries()].sort((a, b) => b[1] - a[1])[0];
      const port = [...d.ports.entries()].sort((a, b) => b[1] - a[1])[0];
      const label = serviceName(port && port[0], app && app[0]);
      return { key: `${d.key} · ${label}${port ? '/' + port[0] : ''}`, count: d.count };
    })
    : ports;
  const dnsBars = dns.length ? dns : ports;
  const tlsBars = sni.length ? sni : ports;

  return `${pageHead()}
    ${state.network && state.network.searching ? '<div class="searching" role="status"><span class="spin"></span>Searching…</div>' : ''}
    ${state.network && state.network.error ? C.callout('bad', 'Search failed', C.esc(state.network.error)) : ''}
    <div class="kpis">
      ${C.stat('Network events', total, { accent: true, href: '#/events', sub: 'flow · DNS · HTTP · TLS · SSH' })}
      ${C.stat('Connected systems', hostCard, { sub: 'hosts in window' })}
      ${C.stat('Observed sources', srcCard, { sub: 'sampled across protocols' })}
      ${C.stat('Network alerts', alertTotal, { cls: alertTotal ? 'crit' : '', href: '#/alerts', sub: alertSev.length ? 'in selected window' : 'none in window' })}
    </div>

    <section class="panel topo-panel flow-panel">
      <div class="panel-head">
        <h2>Observed flow topology</h2>
        <div class="net-legend flow-legend" aria-label="Flow legend">
          <span><i class="net-key dns"></i>DNS</span>
          <span><i class="net-key tls"></i>TLS / SSH</span>
          <span><i class="net-key web"></i>HTTP</span>
          <span><i class="net-key flow"></i>flow</span>
          <span><i class="net-key alert"></i>alert flow</span>
          <span class="flow-direction">source <b>→</b> destination</span>
        </div>
        <button class="btn topology-expand" type="button" data-expand-topology aria-expanded="false">Expand</button>
      </div>
      <div class="flowmap" data-flowmap style="--flow-rows:${Math.max(1, model.dests.length)}">
        <div class="flowmap-head"><span>Host</span><span>${sampled} events · protocol-balanced sample</span><span>Services</span></div>
        <div data-flow-edge-data hidden>${bundleData}</div>
        <div class="flow-body">
          <svg class="flow-edges" aria-hidden="true"></svg>
          <div class="flow-col flow-src">${sourceNodes || '<span class="empty">No source IPs in sample</span>'}</div>
          <div class="flow-mid" aria-hidden="true"></div>
          <div class="flow-col flow-dst">${destNodes || '<span class="empty">No destination IPs in sample</span>'}</div>
        </div>
      </div>
      <div class="flow-table-wrap">
        <div class="flow-table-head">
          <h3>Observed connections</h3>
          <span>${model.tablePairs.length} pairs · map shows ${model.pairs.length} · top by event count</span>
        </div>
        <div class="flow-table-scroll">
          <table class="flow-table">
            <thead><tr><th>Source</th><th></th><th>Destination</th><th>Service</th><th class="num">Events</th><th class="num">Share</th><th></th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      </div>
      <div class="topology-foot">
        <span>Every line is an observed source to destination pair; DNS responses are mapped back to the query direction.</span>
        <span>${sampled} events · ${destCard} destinations · ${model.totalPairs} pairs</span>
      </div>
    </section>

    <aside class="panel net-feed">
      <div class="panel-head"><h2>Live network signals</h2><div class="panel-action"><a href="#/alerts">All alerts</a></div></div>
      ${alertHit ? `<div class="net-attack-callout"><span class="net-attack-kicker">Observed alert flow</span><b>${C.esc(clip(alertHit.signature, 54))}</b><span>${C.esc(alertHit.src)} → ${C.esc(alertHit.dst)}</span></div>` : ''}
      <div class="net-signals">${liveSignals(alerts)}</div>
    </aside>

    <div class="grid">
      ${C.panel('Top sources', `<table><thead><tr><th>#</th><th>Endpoint</th><th>Events</th><th>Share</th><th>Class</th></tr></thead><tbody>${talkerRows}</tbody></table>`, '', '<span class="table-hint">Latest sample · click a row</span>')}
      ${C.panel('Services and destinations', serviceBars.length ? C.bars(serviceBars, (i) => i.key && /^port /.test(i.key) ? 'var(--v2)' : 'var(--sc-accent)') : C.empty('no service labels'), '', '<a href="#/hunting?type=tls">Hunt services</a>')}
    </div>
    <div class="grid">
      ${C.panel('DNS queries', C.bars(dnsBars, 'var(--primary)'), '', '<a href="#/hunting?type=dns">Hunt DNS</a>')}
      ${C.panel('TLS SNI', C.bars(tlsBars, 'var(--sc-accent)'), '', '<a href="#/hunting?type=tls">Hunt TLS</a>')}
      ${C.panel('Traffic mix', C.donut(types))}
    </div>`;
}

export function dest_count(n) {
  return n || 0;
}
