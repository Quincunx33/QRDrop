const CACHE = "qrdrop-shell-v2";
const PRECACHE_URLS = [
  "/",
  "/qrdrop/main.js?v=2",
  "/qrdrop/core-client.js",
  "/qrdrop/pipeline.js",
  "/qrdrop/storage.js",
  "/qrdrop/zip64.js",
  "/qrdrop/qr-render.js",
  "/qrdrop/worker.js?v=2",
  "/qrdrop/export.js",
  "/qrdrop/idb.js",
  "/qrdrop/receive.js",
  "/core/qrdrop.wasm",
  "/favicon.svg",
];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE).then((cache) => cache.addAll(PRECACHE_URLS)));
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) => Promise.all(keys.filter((key) => key !== CACHE).map((key) => caches.delete(key)))),
  );
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/@") || url.pathname.includes("__vite")) return;
  event.respondWith(
    (async () => {
      try {
        const res = await fetch(req);
        if (res.ok && (url.pathname === "/" || url.pathname.startsWith("/qrdrop/") || url.pathname.startsWith("/core/"))) {
          const cache = await caches.open(CACHE);
          cache.put(req, res.clone());
        }
        return res;
      } catch (err) {
        const cached = await caches.match(req);
        if (cached) return cached;
        if (req.mode === "navigate") {
          const home = await caches.match("/");
          if (home) return home;
        }
        throw err;
      }
    })(),
  );
});
