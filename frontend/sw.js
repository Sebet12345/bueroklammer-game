const CACHE_NAME = 'bueroklammer-pwa-v7-cloudflare';
const CORE = ['/', '/index.html', '/config.js', '/manifest.json', '/icons/icon-192.png', '/icons/icon-512.png', '/icons/icon-512-maskable.png', '/icons/apple-touch-icon.png'];
self.addEventListener('install', event => {
  event.waitUntil(caches.open(CACHE_NAME).then(cache => cache.addAll(CORE.map(url => new Request(url, {cache: 'reload'})))).then(() => self.skipWaiting()));
});
self.addEventListener('activate', event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(key => key.startsWith('bueroklammer-pwa-') && key !== CACHE_NAME).map(key => caches.delete(key)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET' || url.origin !== self.location.origin) return;
  const fresh = event.request.mode === 'navigate' || url.pathname === '/config.js' || url.pathname === '/index.html';
  const fromNetwork = async () => {
    const response = await fetch(event.request);
    if (response.ok) {
      const cache = await caches.open(CACHE_NAME);
      await cache.put(event.request, response.clone());
    }
    return response;
  };
  const fallback = async () => {
    const cached = await caches.match(event.request);
    if (cached) return cached;
    if (event.request.mode === 'navigate') {
      const index = await caches.match('/index.html');
      if (index) return index;
    }
    return Response.error();
  };
  event.respondWith(fresh ? fromNetwork().catch(fallback) : caches.match(event.request).then(cached => cached || fromNetwork().catch(fallback)));
});
