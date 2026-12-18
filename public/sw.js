const CACHE_NAME = "rakshacarelink-v14";
const SHELL = [
  "/",
  "/index.html",
  "/manifest.webmanifest",
  "/icons/icon-192.png",
  "/icons/icon-512.png",
  "/css/styles.css",
  "/js/api.js",
  "/js/qr_client.js",
  "/js/standalone_engine.js",
  "/js/graphics.js",
  "/js/voice.js",
  "/js/tour_guide.js",
  "/js/assistant_view.js",
  "/js/home_view.js",
  "/js/monitor_view.js",
  "/js/raksha_view.js",
  "/js/referral_view.js",
  "/js/recovery_view.js",
  "/js/emergency_view.js",
  "/js/vault_view.js",
  "/js/security_view.js",
  "/js/app.js",
  "/api/ice-qr.svg"
];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE_NAME).then((c) => c.addAll(SHELL)).catch(() => {}));
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
  );
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  const { request } = event;
  if (request.method !== "GET") return;
  const url = new URL(request.url);
  if (url.pathname === "/api/bundle" || url.pathname === "/api/ice-qr.svg") {
    event.respondWith(
      fetch(request)
        .then((resp) => {
          if (resp.ok) {
            const clone = resp.clone();
            caches.open(CACHE_NAME).then((c) => c.put(request, clone));
          }
          return resp;
        })
        .catch(() => caches.match(request))
    );
    return;
  }
  if (url.pathname.startsWith("/api/")) return;
  event.respondWith(
    caches.match(request).then((cached) => cached || fetch(request).catch(() => caches.match("/index.html")))
  );
});
