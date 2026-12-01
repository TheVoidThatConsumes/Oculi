// store.js — tiny observable state (Kibana/Redux-style single source of truth)
const listeners = new Set();

export const state = {
  sec: 'overview',
  view: 'siem',
  q: '',
  range: 'all',       // all | 1h | 24h | 7d | 30d
  page: 0,
  pageSize: 25,
  sort: { key: 'timestamp', dir: -1 },
  report: null,       // supply-chain report (GossamerWeb.load)
  geo: [],
  groupField: 'data.src_ip',
  geoField: 'data.geoip.src_ip.iso',
  data: null,         // last /api/search response
  live: false,
  error: null,
};

export function set(patch) {
  Object.assign(state, patch);
  for (const l of listeners) l(state);
}

export function get() { return state; }

export function subscribe(fn) { listeners.add(fn); return () => listeners.delete(fn); }
