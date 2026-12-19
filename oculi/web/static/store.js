// store.js — tiny observable state (Kibana/Redux-style single source of truth)
const listeners = new Set();

export const state = {
  sec: 'overview',
  view: 'siem',
  settingsSub: '',
  q: '',
  range: 'today',     // today | 1h | 24h | 7d | 30d | all
  page: 0,
  pageSize: 25,
  sort: { key: 'timestamp', dir: -1 },
  report: null,       // supply-chain report (GossamerWeb.load)
  geo: [],
  groupField: 'data.src_ip',
  geoField: 'data.geoip.src_ip.iso',
  data: null,         // last /api/search response
  hunt: { q: '', eventType: '', filters: [], page: 0, pageSize: 25, data: null, fields: [], typeNames: [] },
  alerts: { q: '', severity: '', page: 0, pageSize: 10, summary: null, data: null, fresh: false },
  events: { q: '', eventType: '', page: 0, pageSize: 50, data: null },
  network: null,
  reports: [],
  reportId: null,
  diff: null,
  mitre: null,
  status: null,
  statusAt: 0,
  capabilities: { status: 'unknown', http: 0, data: null, error: '', at: 0 },
  identity: { status: 'idle', users: [], error: '', http: 0 },
  protection: { status: 'idle', http: 0, data: null, error: '', at: 0 },
  vpn: { status: 'idle', http: 0, profiles: [], error: '', at: 0 },
  vpnLive: null,            // last verified tunnel snapshot
  deviceLabels: {},         // operator labels keyed by MAC
  content: { status: 'idle', http: 0, data: null, error: '', at: 0 },
  setup: { status: 'idle', http: 0, data: null, error: '', at: 0 },
  setupDraft: { status: 'idle', http: 0, data: null, error: '', at: 0 },
  setupStep: null,
  headless: { status: 'idle', http: 0, health: null, setup: null, capabilities: null, error: '', at: 0 },
  standalone: false,
  audit: [],
  caseWindow: 86400,
  caseQ: '',
  caseStatus: '',
  casePage: 0,
  caseObjects: null,
  caseObjectsError: null,
  caseObjectQ: '',
  caseObjectStatus: '',
  caseObjectPage: 0,
  siemAvailable: true,
  live: null,
  error: null,
};

export function set(patch) {
  Object.assign(state, patch);
  for (const l of listeners) l(state);
}

export function get() { return state; }

export function subscribe(fn) { listeners.add(fn); return () => listeners.delete(fn); }
