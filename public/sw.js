const CACHE = "messenger-shell-v2";
const SHELL = ["/", "/icon-192.png", "/icon-512.png", "/manifest.webmanifest", "/socket.io/socket.io.js"];

self.addEventListener("install", (e) => {
  e.waitUntil(
    caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

// Сначала берём свежую страницу из сети, если сети нет, то из памяти телефона
self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  const isSocketData = url.pathname.startsWith("/socket.io/") && url.pathname !== "/socket.io/socket.io.js";
  const isFile = url.pathname.startsWith("/file/") || url.pathname === "/upload";
  if (e.request.method !== "GET" || url.origin !== location.origin || isSocketData || isFile) return;
  e.respondWith(
    fetch(e.request)
      .then((res) => {
        if (res.ok) {
          const copy = res.clone();
          caches.open(CACHE).then((c) => c.put(e.request, copy));
        }
        return res;
      })
      .catch(() => caches.match(e.request).then((r) => r || caches.match("/")))
  );
});
