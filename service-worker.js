const CACHE_NAME = "ncl-shop-billing-v25";
const APP_FILES = [
  "./",
  "./index.html",
  "./manifest.json",
  "./assets/ncl-logo.jpg",
  "./assets/app-icon.png",
  "./assets/app-icon-192.png",
  "./assets/ncl-dashboard-banner.jpg",
  "./service-worker.js"
];

self.addEventListener("install", (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE_NAME);
    await Promise.all(APP_FILES.map(async (file) => {
      const request = new Request(file, { cache: "reload" });
      const response = await fetch(request);
      if (!response.ok) throw new Error(`Could not cache ${file} for offline use.`);
      await cache.put(request, response);
    }));
    await self.skipWaiting();
  })());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  if (event.request.method !== "GET" || new URL(event.request.url).origin !== self.location.origin) return;
  event.respondWith(
    caches.match(event.request).then((cached) => cached || fetch(event.request).then((response) => {
      if (response.ok) {
        const copy = response.clone();
        caches.open(CACHE_NAME).then((cache) => cache.put(event.request, copy));
      }
      return response;
    }))
  );
});
