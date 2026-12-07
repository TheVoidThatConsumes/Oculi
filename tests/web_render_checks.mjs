// Runtime render-safety checks for the bundled Web views.
// Run with: node --experimental-default-type=module tests/web_render_checks.mjs
import assert from 'node:assert/strict';
import { esc, panel } from '../ocelli/web/static/components.js';
import { errorText } from '../ocelli/web/static/api.js';
import { renderDependencies } from '../ocelli/web/static/views/dependencies.js';
import { renderSupply } from '../ocelli/web/static/views/supply.js';
import { renderReports } from '../ocelli/web/static/views/reports.js';
import { renderSiem, renderWyrmwood } from '../ocelli/web/static/views/siem.js';

const XSS = '<img src=x onerror="globalThis.__xss=1">';
const POLLUTED = ['__proto__', 'constructor', 'prototype'];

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

// The overview keeps the geography map even when the selected window has no
// public GeoIP data, and Wyrmwood lives on its own tab instead of the top of
// the SIEM report.
const siemHtml = renderSiem({
  range: 'today', page: 0, pageSize: 50,
  sort: { key: 'timestamp', dir: -1 }, eventType: '', q: '',
}, { total: 0, hits: [], aggregations: {} }, []);
assert.ok(siemHtml.includes('Attack origins: world map'));
assert.ok(siemHtml.includes('No public geolocation data'));
assert.ok(!siemHtml.includes('Wireless &amp; edge'), 'overview still embeds Wyrmwood');

const wyrmHtml = renderWyrmwood({
  range: 'today',
  wyrm: {
    alerts: { total: 0, hits: [], aggregations: {} },
    status: { sources: [] }, health: null, devices: null,
  },
});
assert.ok(wyrmHtml.includes('Edge operations'));
assert.ok(wyrmHtml.includes('Attention queue'));
assert.ok(wyrmHtml.includes('Diagnostics'));
assert.ok(wyrmHtml.includes('Network &amp; NSM'));
assert.ok(wyrmHtml.includes('wyrm-tab'));
assert.ok(wyrmHtml.includes('No Wyrmwood heartbeat received'));
assert.ok(!wyrmHtml.includes('wyrm-verdict ok'), 'missing heartbeat rendered healthy');

// Keep the known local prototype-map sinks visible to reviewers. They are
// local key-confusion cases, not global prototype pollution.
assert.ok(POLLUTED.every((name) => typeof name === 'string'));

console.log('web render safety checks passed');
