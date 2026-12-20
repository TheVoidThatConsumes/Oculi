// Minimal service worker: makes the console installable without caching
// anything, so a deployed update is never served stale. Offline use comes
// from the local server on the LAN, not from a cache.
self.addEventListener('install', () => { self.skipWaiting(); });
self.addEventListener('activate', (event) => { event.waitUntil(self.clients.claim()); });
self.addEventListener('fetch', () => {});
