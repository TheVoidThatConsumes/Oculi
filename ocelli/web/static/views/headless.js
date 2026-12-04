// views/headless.js — minimal status surface for Ocelli deployments that do
// not load the full Web dashboard. It calls only liveness/setup/capability
// endpoints; no SIEM search and no admin API is touched.
import * as C from '../components.js';
import * as api from '../api.js';
import * as store from '../store.js';
import { normalizeCapabilities } from '../lib/format.js';

let headlessPromise = null;

function pageHead() {
  return C.pagehead('Headless', 'Ocelli status',
    'A minimal setup and health view that does not require the full Web dashboard or any SIEM data.',
    '<button type="button" class="btn" data-headless-refresh>Refresh</button>');
}

export function renderHeadless(state) {
  const h = state.headless || {};
  if (h.status === 'idle' || h.status === 'loading') {
    return `${pageHead()}<div class="setup-shell">${C.loading('Checking Ocelli liveness…')}</div>`;
  }
  const health = h.health || {};
  const setup = h.setup || {};
  const caps = normalizeCapabilities((h.capabilities && h.capabilities.data) || {});
  const reachable = health.ok === true;
  const setupOk = setup.ok === true;
  const capsOk = h.capabilities && h.capabilities.ok === true;
  const setupData = (setup.data && typeof setup.data === 'object') ? setup.data : {};
  const complete = setupData.complete === true;
  const any = reachable || setupOk || capsOk;
  return `${pageHead()}
    <div class="setup-shell">
      ${!any ? C.callout('warn', 'No Ocelli endpoint answered',
        'This page is intentionally minimal and does not require the Web app. If Ocelli is installed, verify its listener is reachable from this browser. Supply Chain remains usable without Ocelli.',
        '<a class="btn pri" href="#/sc-overview">Open Supply Chain</a><a class="btn" href="#/setup">Setup guidance</a>') : ''}
      ${setupOk && !complete ? C.callout('warn', 'Setup is pending',
        'Ocelli reports that the bootstrap administrator is not configured yet. Open setup to finish it; no administrator operation was attempted from this page.',
        '<a class="btn pri" href="#/setup">Open setup</a>') : ''}
      ${setupOk && complete ? C.callout('ok', 'Setup complete',
        'The control plane reports an administrator. This headless page remains read-only.',
        '<a class="btn" href="#/settings">Open Settings</a>') : ''}
      <div class="kpis">
        ${C.stat('Service', reachable ? 'reachable' : 'unreachable', { cls: reachable ? '' : 'crit', sub: health.status ? `HTTP ${health.status}` : 'no health answer' })}
        ${C.stat('Setup', setupOk ? (complete ? 'complete' : 'pending') : 'unknown', { cls: setupOk && !complete ? 'med' : setupOk ? '' : 'med' })}
        ${C.stat('Control plane', capsOk ? 'available' : 'not reported', { cls: capsOk ? '' : 'med' })}
        ${C.stat('API version', caps.apiVersion || 'not reported', { sub: 'from capabilities' })}
      </div>
      <div class="grid2">
        ${C.panel('Headless operation', `
          <p class="dim">Ocelli can run without gossamer-web. This status page calls only
            <span class="mono">/health</span>, <span class="mono">/api/v1/system/setup</span>, and
            <span class="mono">/api/v1/system/capabilities</span>. It does not search events, load the SIEM tab,
            or call an admin mutation.</p>
          <div class="kv"><span>Health endpoint</span><b>${C.capabilityBadge(reachable ? 'yes' : 'warn', reachable ? 'reachable' : 'not reachable')}</b></div>
          <div class="kv"><span>Setup API</span><b>${C.capabilityBadge(setupOk ? 'yes' : 'warn', setupOk ? 'readable' : 'not readable')}</b></div>
          <div class="kv"><span>Capabilities</span><b>${C.capabilityBadge(capsOk ? 'yes' : 'warn', capsOk ? 'readable' : 'not readable')}</b></div>
          <div class="kv"><span>Checked</span><b>${C.esc(h.at ? new Date(h.at).toLocaleTimeString() : '—')}</b></div>`)}
        ${C.panel('Paths that do not need Web', `
          <ul class="setup-list">
            <li>Ocelli's health endpoint answers independently of the dashboard.</li>
            <li>The setup API can bootstrap the first administrator before Web is installed.</li>
            <li>Capabilities report protection, identity, storage, and offline state without exposing events.</li>
            <li>Supply Chain findings and uploaded reports run locally in Web and do not require SIEM data.</li>
          </ul>
          <div class="huntbar"><a class="btn" href="/health">Open health JSON</a><a class="btn" href="/api/v1/system/setup">Open setup JSON</a><a class="btn" href="#/setup">Setup guidance</a></div>`)}
      </div>
      ${capsOk ? `<div class="panel"><h3>Reported capabilities</h3>
        ${C.capabilityRow('Storage', caps.storage.state, caps.storage.backend || '')}
        ${C.capabilityRow('Backup / protection', caps.backup.state)}
        ${C.capabilityRow('Off-site backup', caps.backup.offsite === 'no' ? 'warn' : caps.backup.offsite, caps.backup.offsite === 'no' ? 'not configured' : '', caps.backup.offsite === 'no' ? 'absent' : undefined)}
        ${C.capabilityRow('Identity', caps.identity.state)}
        ${C.capabilityRow('TLS', caps.tls ? 'yes' : 'unknown', 'reported separately by the server listener')}
        ${C.capabilityRow('Offline-first', caps.offline)}
      </div>` : ''}
    </div>`;
}

export async function loadHeadless(force = false) {
  if (headlessPromise) return headlessPromise;
  const current = store.state.headless || {};
  if (!force && current.status === 'ok' && Date.now() - (current.at || 0) < 30000) return;
  store.set({ headless: { ...current, status: current.health ? current.status : 'loading', error: '' } });
  headlessPromise = (async () => {
    const [health, setup, capabilities] = await Promise.all([
      api.health(), api.setupState(), api.capabilities(),
    ]);
    const any = health.ok || setup.ok || capabilities.ok;
    store.set({
      headless: {
        status: any ? 'ok' : 'unavailable',
        http: health.status || setup.status || capabilities.status,
        health, setup, capabilities,
        error: any ? '' : (health.error || setup.error || capabilities.error || 'No Ocelli endpoint answered'),
        at: Date.now(),
      },
    });
  })().finally(() => { headlessPromise = null; });
  return headlessPromise;
}

export function wireHeadless() {
  document.querySelectorAll('[data-headless-refresh]').forEach((b) => {
    if (b._wired) return;
    b._wired = true;
    b.addEventListener('click', () => loadHeadless(true).then(() => C.toast('Headless status refreshed.', 'ok')));
  });
}
