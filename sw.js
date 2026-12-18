const PREFIX = 'map-feasibility-';
const CACHE = PREFIX + 'v2';
const SHELL = ['./', './index.html', './style.css', './app.js', './vault.js', './manifest.webmanifest', './icon-192.png', './icon-512.png'];

self.addEventListener('install', (e) => e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting())));

self.addEventListener('activate', (e) => e.waitUntil((async () => {
  // Delete only this app's own old caches (finding 10).
  for (const k of await caches.keys()) if (k.startsWith(PREFIX) && k !== CACHE) await caches.delete(k);
  await self.clients.claim();
})()));

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== location.origin || url.pathname.endsWith('/ping')) return;
  e.respondWith(fetch(e.request).catch(async () => (await caches.match(e.request, { cacheName: CACHE })) ?? Response.error()));
});

self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  e.waitUntil(self.clients.matchAll({ type: 'window' }).then((l) => (l[0] ? l[0].focus() : self.clients.openWindow('./'))));
});
