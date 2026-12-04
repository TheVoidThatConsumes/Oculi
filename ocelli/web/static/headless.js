// static/headless.js — optional progressive enhancement for headless.html.
// No imports, no framework, no admin calls.
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var set = function (id, text, cls) {
    var el = $(id); if (!el) return;
    el.textContent = text;
    el.className = cls || 'dim';
  };
  async function get(path) {
    try {
      var r = await fetch(path, { credentials: 'same-origin', cache: 'no-store', headers: { Accept: 'application/json' } });
      var data = await r.json().catch(function () { return null; });
      return { ok: r.ok, status: r.status, data: data };
    } catch (_) {
      return { ok: false, status: 0, data: null };
    }
  }
  async function boot() {
    var results = await Promise.all([get('/health'), get('/api/v1/system/setup'), get('/api/v1/system/capabilities')]);
    var health = results[0], setup = results[1], caps = results[2];
    set('health', health.ok ? 'reachable' : 'unreachable', health.ok ? 'ok' : 'bad');
    if (setup.ok && setup.data) {
      set('setup', setup.data.complete ? 'complete' : 'pending', setup.data.complete ? 'ok' : 'warn');
    } else {
      set('setup', setup.status ? 'HTTP ' + setup.status : 'not readable', 'warn');
    }
    if (caps.ok && caps.data) {
      var c = caps.data.capabilities || caps.data;
      set('caps', 'readable', 'ok');
      set('version', (c && (c.api_version || c.version)) || 'not reported', '');
    } else {
      set('caps', caps.status ? 'HTTP ' + caps.status : 'not readable', 'warn');
      set('version', 'not reported', 'dim');
    }
    var any = health.ok || setup.ok || caps.ok;
    var note = $('offlineNote');
    if (note) note.hidden = !!any;
  }
  boot();
}());
