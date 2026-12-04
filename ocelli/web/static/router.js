// router.js — URL hash routing (Wazuh router-search / Kibana URL state)
export const SECTIONS = ['overview', 'alerts', 'cases', 'events', 'network', 'hunting', 'mitre', 'settings', 'setup', 'headless', 'findings', 'dependencies', 'reports', 'sc-overview'];

export function current() {
  const m = (location.hash || '').match(/^#\/([a-z-]+)(?:\/([a-z-]+))?/);
  const s = m && m[1];
  return SECTIONS.includes(s) ? s : 'overview';
}

export function currentSub() {
  const m = (location.hash || '').match(/^#\/([a-z-]+)\/([a-z-]+)/);
  return m ? m[2] : '';
}

export function go(sec, sub) {
  const target = '#/' + sec + (sub ? '/' + sub : '');
  if (location.hash === target) return;
  location.hash = target;
}

export function start(cb) {
  window.addEventListener('hashchange', () => cb(current()));
  if (!location.hash || !/^#\//.test(location.hash)) {
    location.hash = '#/overview';   // triggers hashchange -> cb
  } else {
    cb(current());
  }
}
