// router.js — URL hash routing (Wazuh router-search / Kibana URL state)
export const SECTIONS = ['overview', 'alerts', 'cases', 'events', 'network', 'hunting', 'mitre', 'settings', 'findings', 'dependencies', 'reports', 'sc-overview'];

export function current() {
  const m = (location.hash || '').match(/^#\/([a-z-]+)/);
  const s = m && m[1];
  return SECTIONS.includes(s) ? s : 'overview';
}

export function go(sec) {
  if (location.hash === '#/' + sec) return;
  location.hash = '#/' + sec;
}

export function start(cb) {
  window.addEventListener('hashchange', () => cb(current()));
  if (!location.hash || !/^#\//.test(location.hash)) {
    location.hash = '#/overview';   // triggers hashchange -> cb
  } else {
    cb(current());
  }
}
