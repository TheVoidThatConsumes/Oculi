// Runtime render-safety checks for the bundled Web views.
// Run with: node --experimental-default-type=module tests/web_render_checks.mjs
import assert from 'node:assert/strict';
import { esc, panel, sparkline, metric, kvRows, fmtCount, stat } from '../oculi/web/static/components.js';
import { icon, iconNames } from '../oculi/web/static/icons.js';
import { clipMiddle, fmtEndpoint } from '../oculi/web/static/lib/format.js';
import { chooseKpiColumns } from '../oculi/web/static/lib/grid.js';
import { errorText } from '../oculi/web/static/api.js';
import { renderDependencies } from '../oculi/web/static/views/dependencies.js';
import { renderSupply } from '../oculi/web/static/views/supply.js';
import { renderReports } from '../oculi/web/static/views/reports.js';
import { renderSiem, renderWyrmwood, wyrmGroupAlerts } from '../oculi/web/static/views/siem.js';
import { renderCases } from '../oculi/web/static/views/cases.js';
import { renderContentRegistry } from '../oculi/web/static/views/content.js';
import { renderAlerts } from '../oculi/web/static/views/alerts.js';
import { renderSettings } from '../oculi/web/static/views/settings.js';
import { renderProtection } from '../oculi/web/static/views/protection.js';
import { renderEvents } from '../oculi/web/static/views/events.js';
import { renderNetwork } from '../oculi/web/static/views/network.js';
import { renderHunting } from '../oculi/web/static/views/hunting.js';
import { renderMitre } from '../oculi/web/static/views/mitre.js';
import { renderStatus } from '../oculi/web/static/views/status.js';
import { renderSetup } from '../oculi/web/static/views/setup.js';
import { renderHeadless } from '../oculi/web/static/views/headless.js';
import { renderScOverview } from '../oculi/web/static/views/sc_overview.js';

const XSS = '<img src=x onerror="globalThis.__xss=1">';

// esc() covers the five HTML metacharacters used by every template sink.
assert.equal(
  esc(XSS),
  '&lt;img src=x onerror=&quot;globalThis.__xss=1&quot;&gt;',
  'esc() must encode < > "',
);
assert.equal(esc("a'b&c"), 'a&#39;b&amp;c');
assert.equal(esc(null), '');
assert.equal(esc(undefined), '');
assert.match(errorText(new Error('Failed to fetch')),
  /server is unreachable/i);
assert.match(errorText(new Error('The server took too long to respond.')),
  /took too long/i);
assert.equal(errorText(null, 'Fallback.'), 'Fallback.');

// Value presentation: one vocabulary for counts, units and states.
assert.equal(fmtCount(1234567), '1,234,567');
assert.ok(stat('Events', 195000).includes('195,000'),
  'a KPI number is not grouped');
assert.ok(stat('Type', 'any').includes('any'),
  'a non-numeric KPI value was rewritten');
assert.match(metric(true), /yes/, 'a boolean is not labelled');
assert.equal(metric(300, { unit: 's' }), '5m 0s', 'seconds are not presented as a duration');
assert.equal(fmtEndpoint('192.168.1.240', 37068), '192.168.1.240:37068');
assert.equal(fmtEndpoint('45.83.223.196', 443), '45.83.223.196:443 (https)');
assert.equal(fmtEndpoint('', 443), '', 'an empty endpoint is not empty');
assert.equal(clipMiddle('short', 22), 'short');
const longKey = '0000:0000:0000:0000:0000:ffff:c0a8:0140';
const clipped = clipMiddle(longKey, 22);
assert.ok(clipped.includes('\u2026') && clipped.startsWith('0000') && clipped.endsWith('0140'),
  'a long key lost one of its ends: ' + clipped);
assert.equal(metric(12.5, { unit: '%' }), '12.5%');
assert.match(metric(null), /not reported/, 'missing data is rendered as a blank');
assert.match(kvRows([['Disk free', 12.5, { unit: '%' }]]), /12\.5%/);
// One point is not a trend: no sparkline is drawn for it.
assert.equal(sparkline([7]), '', 'a single value was drawn as a trend');
assert.equal(sparkline([1, 3, 2]), '', 'a three-point sparkline was drawn');
assert.ok(sparkline([1, 3, 2, 4, 3]).includes('<svg'), 'a real series lost its sparkline');

// Icons are decorative by default, labelled only when they stand alone, and
// an unknown name renders nothing rather than a broken box.
assert.match(icon('search'), /aria-hidden="true"/);
assert.match(icon('search', { label: 'Search' }), /aria-label="Search"/);
assert.equal(icon('does-not-exist'), '');
for (const name of iconNames) {
  assert.ok(icon(name).includes('<svg'), `icon ${name} did not render`);
}

// Panel actions must be emitted inside .panel-action, not merged into the
// opening <section> tag. A misplaced action becomes a section-level handler.
const panelHtml = panel('VPN profiles', '<div>body</div>', '',
  '<button data-vpn-issue>Issue profile</button>');
assert.ok(panelHtml.includes('<div class="panel-action"><button data-vpn-issue>'),
  'panel action was not placed in .panel-action');
assert.ok(!panelHtml.includes('<section class="panel" <button'),
  'panel action leaked into the section start tag');

// Supply-chain findings from an uploaded report must never become raw HTML.
const supplyHtml = renderSupply({
  report: {
    repo: XSS,
    timestamp: '2026-12-01T00:00:00Z',
    findings: [{
      id: `SAFE-${XSS}`,
      title: XSS,
      category: XSS,
      location: XSS,
      severity: 'HIGH',
    }],
  },
  reports: [],
});
assert.ok(!supplyHtml.includes('<img'), 'renderSupply emitted a raw <img> tag');
assert.ok(supplyHtml.includes('&lt;img'), 'renderSupply did not escape the finding');

// Dependency/SBOM names are attacker-controlled. They must render escaped and
// must never mutate global prototypes.
const before = Object.getOwnPropertyNames(Object.prototype).sort();
const depHtml = renderDependencies({
  report: {
    repo: XSS,
    dependencies: [
      { name: XSS, version: XSS, purl: XSS, license: XSS, severity: 'HIGH' },
      { name: '__proto__', version: '1.0.0', severity: 'CRITICAL' },
      { name: 'constructor', version: '2.0.0' },
      { name: 'prototype', version: '3.0.0' },
    ],
    findings: [{
      package: XSS, title: XSS, location: XSS, severity: 'HIGH',
    }],
  },
  reports: [],
});
assert.ok(!depHtml.includes('<img'), 'renderDependencies emitted a raw <img> tag');
assert.ok(depHtml.includes('&lt;img'), 'renderDependencies did not escape the package name');

const after = Object.getOwnPropertyNames(Object.prototype).sort();
assert.deepEqual(after, before, 'rendering changed Object.prototype properties');
assert.equal({}.polluted, undefined, 'global prototype was polluted');
assert.equal(typeof {}.constructor, 'function', 'Object constructor was damaged');

// Stored report names are untrusted too.
const reportsHtml = renderReports({
  reports: [{ id: 1, name: XSS, repo: XSS, created: XSS }],
});
assert.ok(!reportsHtml.includes('<img'), 'renderReports emitted a raw <img> tag');
assert.ok(reportsHtml.includes('&lt;img'), 'renderReports did not escape the report name');

// Attribute-position sinks: stored report IDs and diff metadata are server
// data, so a quote must not be able to break out of the attribute.
const ATTR = '" onmouseover="globalThis.__xss=1';
const attrReportsHtml = renderReports({
  reports: [{ id: ATTR, name: 'r', findings: 1, dependencies: 2,
              created: '2026-12-01T00:00:00Z' }],
});
assert.ok(!attrReportsHtml.includes(`data-report-load="${ATTR}`),
  'renderReports did not attribute-escape the report id');
assert.ok(attrReportsHtml.includes('&quot; onmouseover=&quot;'),
  'renderReports did not encode the attribute-breaking quote');

const attrSupplyHtml = renderSupply({
  report: { repo: 'demo', findings: [], dependencies: [] },
  reports: [{ id: ATTR, name: 'r', findings: 1, dependencies: 2 }],
});
assert.ok(!attrSupplyHtml.includes(`data-report-load="${ATTR}`),
  'renderSupply did not attribute-escape the report id');

const attrScHtml = renderScOverview({
  reports: [{ id: ATTR, name: 'r', repo: 'demo', findings: 1,
              dependencies: 1 }],
});
assert.ok(!attrScHtml.includes(`data-report-load="${ATTR}`),
  'renderScOverview did not attribute-escape the report id');

const diffHtml = renderDependencies({
  report: { repo: 'demo', dependencies: [], findings: [] },
  reports: [{ id: 'other', name: 'other' }],
  reportId: 'current',
  diff: {
    base: { name: 'a' }, target: { name: 'b' },
    added: [], removed: [],
    changed: [{ name: 'pkg', from_version: '1', to_version: '2',
                direction: ATTR, from_severity: 'LOW', to_severity: 'HIGH' }],
    counts: { added: 0, removed: 0, changed: 1 },
  },
});
assert.ok(!diffHtml.includes(`<td>${ATTR}</td>`),
  'renderDependencies did not escape the diff direction');

// The overview keeps the geography map even when the selected window has no
// public GeoIP data, and Wyrmwood lives on its own tab instead of the top of
// the SIEM report.
const siemHtml = renderSiem({
  range: 'today', page: 0, pageSize: 50,
  sort: { key: 'timestamp', dir: -1 }, eventType: '', q: '',
  compare: { events: 50, alerts: 0, label: 'vs yesterday so far' },
}, { total: 0, hits: [], aggregations: {} }, []);
assert.ok(siemHtml.includes('vs yesterday so far'),
  'the KPI delta is missing');
assert.ok(/\u25bc|\u25b2|\u25a0/.test(siemHtml), 'the delta has no direction mark');
assert.ok(stat('Alerts', 10, { delta: { reliable: true, direction: 'up',
  text: '+50% vs yesterday so far', tone: 'bad-up' } }).includes('dlt bad'),
  'more alerts is not toned as bad');
assert.ok(siemHtml.includes('Attack origins: world map'));
assert.ok(siemHtml.includes('No public geolocation in this window'));
assert.ok(!siemHtml.includes('id="mapsvg"'),
  'an empty map frame was still rendered');
// With a country bucket and geometry, the real map comes back.
const geoHtml = renderSiem({
  range: 'today', page: 0, pageSize: 50,
  sort: { key: 'timestamp', dir: -1 }, eventType: '', q: '',
}, { total: 2, hits: [], aggregations: {
  countries: { buckets: [{ key: 'DE', count: 2 }] },
} }, [{ iso: 'DE', name: 'Germany', c: [10, 51],
  g: [[[8, 50], [12, 50], [12, 52], [8, 52]]] }]);
assert.ok(geoHtml.includes('id="mapsvg"'),
  'the map is missing when geolocation data exists');
assert.ok(geoHtml.includes('data-map-country="DE"'),
  'map country lost its identity');
assert.ok(!geoHtml.includes('data-pivot-field="data.geoip'),
  'a map click still navigates instead of selecting');
assert.ok(!siemHtml.includes('Wireless &amp; edge'), 'overview still embeds Wyrmwood');

const wyrmHtml = renderWyrmwood({
  range: 'today',
  deviceLabels: { 'aa:bb:cc:dd:ee:01': { label: 'router', allow: true } },
  vpn: { status: 'ok', profiles: [{
    id: 'a'.repeat(32), name: 'tablet', kind: 'ikev2-psk',
    created_at: '2026-12-15T10:00:00Z', expires_at: '2027-12-15T10:00:00Z',
    consumed_at: null, revoked: false }] },
  wyrm: {
    alerts: { total: 0, hits: [], aggregations: {} },
    status: { sources: [] }, health: null,
    devices: {
      hits: [{ event_type: 'inventory', source: 'wyrm-devices', host: 'h',
        timestamp: '2026-12-19T10:00:00Z',
        data: { device: { mac: 'aa:bb:cc:dd:ee:01', kind: 'ap', vendor: 'x',
          stable: true, ssid: 'net', last_seen: '2026-12-19T10:00:00Z' } } },
      { event_type: 'inventory', source: 'wyrm-devices', host: 'h',
        timestamp: '2026-12-19T10:05:00Z',
        data: { device: { mac: 'aa:bb:cc:dd:ee:02', kind: 'phone', vendor: 'y',
          stable: true, last_seen: '2026-12-19T10:05:00Z' } } }],
      aggregations: { unique: { value: 2 } },
    },
  },
});
assert.ok(wyrmHtml.includes('Edge operations'));
assert.ok(wyrmHtml.includes('Attention queue'));
assert.ok(wyrmHtml.includes('data-wyrm-tab="diagnostics"'));
assert.ok(wyrmHtml.includes('No health heartbeat'),
  'the diagnostics tab does not name missing telemetry');
assert.ok(wyrmHtml.includes('Network &amp; NSM'));
assert.ok(wyrmHtml.includes('wyrm-tab'));
assert.ok(wyrmHtml.includes('No Wyrmwood heartbeat received'));
assert.ok(!wyrmHtml.includes('wyrm-verdict ok'), 'missing heartbeat rendered healthy');
assert.ok(!wyrmHtml.includes('<vid/v>'), 'device inventory contains stray markup');
assert.equal((wyrmHtml.match(/<\/table>/g) || []).length,
  (wyrmHtml.match(/<table/g) || []).length, 'a table is left unclosed');

// Edge alert groups carry the server-side alert/case join into actions.
const edgeHit = {
  event_type: 'alert', source: 'wyrm-ids', host: 'sensor-a',
  timestamp: '2026-12-03T12:00:00Z', _eid: 42, ack_status: 'open',
  case_links: [{ id: '11111111-1111-4111-8111-111111111111',
    title: 'Edge case', status: 'open', severity: 'HIGH', role: 'primary' }],
  data: { alert: { signature: 'Edge scan', severity: 2, category: 'scan' },
    src_ip: '192.0.2.10' },
};
const edgeGroups = wyrmGroupAlerts([edgeHit]);
assert.equal(edgeGroups.length, 1);
assert.equal(edgeGroups[0].key, 'WIDS|Edge scan|192.0.2.10');
assert.deepEqual(edgeGroups[0].eids, [42]);
assert.deepEqual(edgeGroups[0].openEids, [42]);
assert.equal(edgeGroups[0].caseLinks[0].id,
  '11111111-1111-4111-8111-111111111111');

const edgeActionHtml = renderWyrmwood({
  range: 'today',
  wyrm: {
    alerts: { total: 1, hits: [edgeHit], aggregations: {} },
    status: { sources: [] }, health: null, devices: null,
  },
});
assert.ok(edgeActionHtml.includes('data-edge-ack'), 'edge group lacks Ack');
assert.ok(edgeActionHtml.includes('data-case-open'), 'linked case is not openable');
assert.ok(!edgeActionHtml.includes('data-edge-case'),
  'a linked group still offers duplicate case creation');

const unlinkedGroups = wyrmGroupAlerts([{ ...edgeHit, case_links: [] }]);
assert.equal(unlinkedGroups[0].caseLinks.length, 0);
assert.ok(renderWyrmwood({
  range: 'today',
  wyrm: {
    alerts: {
      total: 1,
      hits: [{ ...edgeHit, case_links: [] }],
      aggregations: {},
    },
    status: { sources: [] }, health: null, devices: null,
  },
}).includes('data-edge-case'));

// First-class case list and create flow render from the v1 shape.
const casesHtml = renderCases({
  caseWindow: 86400, caseQ: '', caseStatus: '', casePage: 0,
  caseObjectQ: '', caseObjectStatus: '', caseObjectPage: 0,
  caseObjects: [{
    id: '22222222-2222-4222-8222-222222222222',
    title: 'Credential theft', summary: XSS, status: 'acknowledged',
    severity: 'HIGH', assignee: 'alice', category: 'credential-access',
    alert_count: 2, observable_count: 1,
    sla_due_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
    alerts: [], observables: [], activity: [],
  }],
  cases: [{
    id: 'legacy-group', title: 'Edge scan', host: 'sensor-a', count: 3,
    status: 'open', severity: 'HIGH', last: '2026-12-03T12:00:00Z',
  }],
});
assert.ok(casesHtml.includes('data-case-new'), 'New case action is missing');
assert.ok(casesHtml.includes('data-v1cid'), 'first-class row is not clickable');
assert.ok(casesHtml.includes('Credential theft'));
assert.ok(casesHtml.includes('data-cidx'), 'grouped triage queue is missing');
assert.ok(!casesHtml.includes('<img'), 'case summary rendered as raw HTML');
assert.ok(casesHtml.includes('&lt;img'), 'case summary was not escaped');

// The content registry is read-only; pack and rule metadata are untrusted.
const contentHtml = renderContentRegistry({
  content: {
    status: 'ok',
    data: {
      active: {
        name: 'pack', version: '1.0.0', pack_id: XSS,
        pack_sha256: 'a'.repeat(64), installed_at: XSS,
        rules: [{
          title: XSS, rule_id: XSS, source: XSS, status: XSS,
          revision: XSS,
        }],
        correlations: [],
      },
      packs: [{ name: XSS, version: XSS, active: true,
        installed_by: XSS, installed_at: XSS, pack_sha256: XSS }],
      installs: [{ action: XSS, version: XSS, installed_by: XSS,
        installed_at: XSS }],
    },
  },
});
assert.ok(!contentHtml.includes('<img'), 'content registry emitted raw HTML');
assert.ok(contentHtml.includes('&lt;img'), 'content registry did not escape');
assert.ok(contentHtml.includes('Content registry'));

assert.equal(chooseKpiColumns(6, 1152), 6, 'six cards fit one row');
assert.equal(chooseKpiColumns(6, 1020), 3, 'balanced 3+3 when six do not fit');
assert.equal(chooseKpiColumns(5, 700), 3, 'balanced 3+2 for five cards');
assert.equal(chooseKpiColumns(4, 1440), 4, 'four cards in one row');
assert.equal(chooseKpiColumns(4, 400), 2, 'mobile falls back to two columns');
assert.equal(chooseKpiColumns(0, 400), 1, 'no cards still yields a valid track');

// Alert queue: queue-first layout, status filter, selection and bulk bar.
const alertHits = [0, 1].map((i) => ({
  _eid: 10 + i, timestamp: '2026-12-15T10:00:00Z', host: 'h',
  ack_status: i ? 'ack' : 'open',
  ack_reason: i ? 'duplicate' : null,
  entity_risk: i ? { entity: '192.168.1.20', kind: 'ip', score: 42, alerts: 3 } : null,
  data: { alert: { signature: i ? 'sig b' : 'sig' + XSS, severity_label: 'HIGH' },
    src_ip: '10.0.0.1', dest_ip: '10.0.0.2' },
}));
const alertsHtml = renderAlerts({
  alerts: {
    ackStatus: 'open', selected: [10], page: 0, pageSize: 25,
    summary: { total: 2, severity: { HIGH: 2 }, ack: { open: 1, ack: 1, closed: 0 },
      signatures: [{ signature: XSS, count: 2 }], sampled: 2 },
    reviewCandidates: [{ signature: 'ET SCAN', count: 4, last: '2026-12-15T09:00:00Z' }],
    data: { total: 2, hits: alertHits },
  },
});
assert.ok(!alertsHtml.includes('<img'), 'alert signature emitted raw HTML');
assert.ok(alertsHtml.includes('&lt;img'), 'alert signature did not escape');
assert.ok(alertsHtml.indexOf('Alert queue') < alertsHtml.indexOf('Top signatures'),
  'the queue should come before the summary panels');
assert.ok(!alertsHtml.includes('Severity distribution'),
  'the severity panel duplicates the KPI row and the filter pills');
assert.ok(alertsHtml.includes('data-alert-status="open"'), 'missing status filter');
assert.ok(/aria-pressed="true"[^>]*data-alert-status="open"/.test(alertsHtml),
  'the active status filter does not expose aria-pressed');
assert.ok(/data-alert-select="10"[^>]* checked/.test(alertsHtml), 'selected row not checked');
assert.ok(alertsHtml.includes('data-alert-select="11"'), 'missing row checkbox');
assert.ok(/data-bulkbar>/.test(alertsHtml), 'bulk bar should be visible with a selection');
assert.ok(alertsHtml.includes('<b data-bulk-count>1</b>'), 'bulk count is wrong');
assert.ok(alertsHtml.includes('data-bulk-assignee'), 'bulk bar lacks an assignee field');
assert.ok(alertsHtml.includes('data-bulk-note'), 'bulk bar lacks a note field');
assert.ok(alertsHtml.includes('data-requires="alert_ack"'),
  'write controls are not role-gated');
assert.ok(alertsHtml.includes('risk-chip'),
  'an alert with entity risk does not show it');
assert.ok(alertsHtml.includes('data-bulk-reason'), 'bulk bar lacks a close reason');
assert.ok(alertsHtml.includes('data-alert-view="mine"'),
  'saved views are missing from the queue');
assert.ok(alertsHtml.includes('Repeated false positives'),
  'the suppression review strip is missing');
assert.ok(!alertsHtml.includes('suppressET'), 'a suggestion looks like an action');
assert.ok(alertsHtml.includes('Duplicate'), 'a close reason is not shown on its row');
const emptySel = renderAlerts({
  alerts: { ...({}),
    summary: { total: 0, severity: {}, ack: {}, signatures: [] },
    data: { total: 0, hits: [] } },
});
assert.ok(/data-bulkbar hidden>/.test(emptySel), 'bulk bar should hide without a selection');
assert.ok(emptySel.includes('colspan="5"'), 'empty queue should span the new columns');
assert.ok(alertsHtml.includes('alert-sub'), 'alert entities are not shown under the signature');
assert.ok(alertsHtml.includes('192.0.2'.replace('192.0.2', '10.0.0.1')), 'missing path in the sub-line');


// Heading order: no page may jump from h1 to h3 or deeper.
const headingLevels = (html) => [...html.matchAll(/<h([1-6])[\s>]/g)].map((m) => Number(m[1]));
const assertHeadingOrder = (html, label, startAtH1 = true) => {
  const levels = headingLevels(html);
  if (startAtH1) assert.equal(levels[0], 1, `${label} should start at h1`);
  levels.slice(1).forEach((level, i) => {
    assert.ok(level <= levels[i] + 1, `${label} skips from h${levels[i]} to h${level}`);
  });
};
const settingsState = {
  siemAvailable: true, capabilities: { status: 'available', data: {} },
  identity: { status: 'ok', users: [{ username: 'admin', role: 'admin', enabled: true, mfa: true }] },
  protection: { status: 'available', data: { snapshots: [{
    id: 'abc123', time: '2026-12-15T10:00:00Z', hostname: 'h', size: 1, paths: ['/x'] }] } },
};
for (const sub of ['identity', 'data', 'sensors', 'system', 'danger']) {
  assertHeadingOrder(renderSettings({ ...settingsState, settingsSub: sub }), `settings/${sub}`);
}
assert.ok(wyrmHtml.includes('data-vpn-enroll='),
  'Wyrmwood console lacks the VPN device credentials action');
assert.ok(wyrmHtml.includes('vpn-table profiles'),
  'VPN panel lacks the consolidated profile table');
assert.ok(wyrmHtml.includes('Verify VPN now'),
  'VPN verification is not next to the profiles');
assert.ok(wyrmHtml.includes('router'), 'device label missing from the inventory');
assert.ok(wyrmHtml.includes('unlabelled'), 'unlabelled devices are not marked');
assert.ok(wyrmHtml.includes('data-device-export="clients"')
  && wyrmHtml.includes('data-device-export="infrastructure"'),
  'the two inventories do not export independently');
assert.ok(wyrmHtml.includes('data-device-panel="clients"')
  && wyrmHtml.includes('data-device-panel="infrastructure"'),
  'sensors are not split from client devices');
assert.ok(!renderSettings({ ...settingsState, settingsSub: 'sensors' })
  .includes('VPN profiles'), 'VPN profiles still sit under Settings');
const protectionHtml = renderProtection(settingsState);
assertHeadingOrder(protectionHtml, 'protection');
assert.ok(protectionHtml.includes('<th scope="col"><span class="sr-only">Actions</span></th>'),
  'restore-point table is missing its action header');


// Every route: heading order, labelled controls and real table headers.
const a11yHit = {
  _eid: 1, event_id: 'e1', timestamp: '2026-12-15T10:00:00Z', event_type: 'dns',
  source: 'suricata', host: 'sensor-1', ack_status: 'open',
  data: { src_ip: '192.168.1.42', dest_ip: '192.168.1.10', dest_port: 53,
    dns: { query: 'example.com' }, alert: { signature: 'ET SCAN', severity_label: 'HIGH' } },
};
const a11yAlert = { ...a11yHit, _eid: 2, event_type: 'alert' };
const allViews = {
  supply: supplyHtml, dependencies: depHtml, reports: reportsHtml, siem: siemHtml,
  wyrmwood: edgeActionHtml, cases: casesHtml, content: contentHtml, alerts: alertsHtml,
  protection: protectionHtml,
  events: renderEvents({ range: 'today', sort: { key: 'ts', dir: -1 },
    events: { q: '', eventType: '', page: 0, pageSize: 50, bucket: null,
      data: { hits: [a11yHit], total: 1, aggregations: {
        types: { buckets: [{ key: 'dns', count: 1 }] },
        over_time: { buckets: [{ key: '2026-12-15T10:00:00Z', count: 1, series: { dns: 1 } }] } } } } }),
  network: renderNetwork({ range: 'today', network: {
    data: { total: 1, hits: [a11yHit], aggregations: {} },
    alerts: { hits: [], total: 0, aggregations: {} } } }),
  hunting: renderHunting({ hunt: { data: { total: 1, hits: [a11yHit] },
    fields: ['data.src_ip', 'host'], filters: [], pageSize: 25 } }),
  mitre: renderMitre({ mitre: { tactics: [{ id: 'TA0001', name: 'Initial Access',
    count: 1, techniques: [{ id: 'T1190', name: 'Exploit', count: 1,
      signatures: [{ signature: 'ET SCAN' }] }] }], techniques: [],
    total_alerts: 1, mapped_alerts: 1, unmapped_alerts: 0 } }),
  status: renderStatus({ status: { config: {}, ingest: {}, counts: { dns: 1 },
    sources: [{ source: 'suricata', host: 'sensor-1', count: 1,
      last: '2026-12-15T10:00:00Z' }] }, audit: [], detections: { detections: [] } }),
  setup: renderSetup({ siemAvailable: true, setup: { status: 'ok',
    data: { complete: true } } }),
  headless: renderHeadless({ headless: { status: 'ok', health: { ok: true },
    setup: { ok: true, data: { complete: true } }, capabilities: { ok: true, data: {} } } }),
  'sc-overview': renderScOverview({ reports: [{ id: 1, name: 'r', repo: 'demo',
    findings: 2, dependencies: 3, critical: 1, high: 1, medium: 0 }] }),
};
// The content registry is a fragment embedded in Settings, so it starts at h2.
const headingFragments = new Set(['content']);
assert.ok(allViews.network.includes('data-flow-edge'), 'topology has no bundled edge data');
assert.ok(allViews.hunting.includes('data-requires="save_search"'),
  'saving a hunt is not role-gated');
assert.ok(allViews.hunting.includes('list="huntFieldList"'),
  'the hunt query has no observed-field autocomplete');
assert.ok(allViews.hunting.includes('<option value="data.src_ip">'),
  'observed fields are missing from the autocomplete list');
assert.ok(!siemHtml.includes('class="donut"'),
  'the overview still encodes event types as a donut');
assert.ok(allViews.network.includes('svc:'), 'topology destinations are not grouped by service');
assert.ok(allViews.mitre.includes('class="mtactic"'),
  'tactic names must be wrapped so long ones cannot push the header underline');
assert.ok(allViews.mitre.includes('title="Initial Access"'),
  'the full tactic name must stay available as a tooltip');
for (const [name, html] of Object.entries(allViews)) {
  assertHeadingOrder(html, name, !headingFragments.has(name));
  for (const m of html.matchAll(/<(input|select|textarea)\b([^>]*)>/g)) {
    const attrs = m[2];
    if (/type="hidden"/.test(attrs)) continue;
    const id = (attrs.match(/\bid="([^"]+)"/) || [])[1];
    const before = html.slice(0, m.index);
    const enclosed = before.lastIndexOf('<label') > before.lastIndexOf('</label>');
    const labelled = enclosed || /aria-label(?:ledby)?=/.test(attrs)
      || /\btitle="/.test(attrs)
      || (id && new RegExp(`<label[^>]*for="${id}"`).test(html));
    assert.ok(labelled, `${name}: unlabelled ${m[1]}${id ? '#' + id : ''}`);
  }
  for (const t of html.matchAll(/<table\b[^>]*>([\s\S]*?)<\/table>/g)) {
    assert.ok(/<th[\s>]/.test(t[1]), `${name}: table without a header cell`);
  }
}


// The draft endpoint always returns a document: only a configured one may
// offer apply/discard on the completion screen.
const setupBase = { siemAvailable: true, setupStep: 4, setup: { status: 'ok', data: { complete: true } } };
const defaultDraft = renderSetup({ ...setupBase, setupDraft: { status: 'ok',
  data: { version: 1, configured: false, tls: {}, data: {} } } });
assert.ok(!defaultDraft.includes('data-setup-draft-apply'),
  'a default draft document must not offer apply');
const savedDraft = renderSetup({ ...setupBase, setupDraft: { status: 'ok',
  data: { version: 1, configured: true, tls: { enabled: false }, data: { retention_days: 14 } } } });
assert.ok(savedDraft.includes('data-setup-draft-apply'),
  'a configured draft should offer apply');
assert.ok(savedDraft.includes('data-setup-draft-discard'),
  'a configured draft should offer discard');

console.log('web render safety checks passed');
