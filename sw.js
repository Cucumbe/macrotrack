// MacroTrack 2.16.36 service worker.
// Bump the shell cache suffix whenever the worker's caching behavior changes.
const CACHE_NAME = "macrotrack-shell-v3";

const SHELL_ASSETS = [
  "./",
  "./index.html",
  "./version.json",
  "https://cdn.tailwindcss.com",
  "https://cdn.jsdelivr.net/npm/tesseract.js@5/dist/tesseract.min.js"
];

self.addEventListener("install", event => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE_NAME);

    await Promise.all(SHELL_ASSETS.map(async asset => {
      try {
        const response = await fetch(asset, { cache: "reload" });
        if (response && response.ok) {
          await cache.put(asset, response.clone());
        }
      } catch {
        // Keep installation possible when an optional external asset is offline.
      }
    }));

    // Activate the new worker immediately. The page itself decides when it is
    // safe to reload, after shared sync, backup activity, and open dialogs finish.
    await self.skipWaiting();
  })());
});

self.addEventListener("activate", event => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(
      keys
        .filter(key => key.startsWith("macrotrack-shell-") && key !== CACHE_NAME)
        .map(key => caches.delete(key))
    );
    await self.clients.claim();
  })());
});

self.addEventListener("fetch", event => {
  const request = event.request;
  if (request.method !== "GET") return;

  const url = new URL(request.url);
  const isSameOrigin = url.origin === self.location.origin;
  const isOcrAsset = [
    "cdn.jsdelivr.net",
    "cdn.tailwindcss.com",
    "tessdata.projectnaptha.com"
  ].includes(url.hostname);

  if (isSameOrigin && request.mode === "navigate") {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE_NAME);
      try {
        // Bypass the HTTP cache so GitHub Pages deployments are seen promptly.
        const freshRequest = new Request(request, { cache: "no-store" });
        const response = await fetch(freshRequest);
        if (response && response.ok) await cache.put(request, response.clone());
        return response;
      } catch {
        return (
          await cache.match(request) ||
          await cache.match("./index.html") ||
          await cache.match("./") ||
          new Response(
            "MacroTrack is not available offline yet. Open it once while connected to the internet.",
            { status: 503, headers: { "Content-Type": "text/plain; charset=utf-8" } }
          )
        );
      }
    })());
    return;
  }

  if (isOcrAsset) {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE_NAME);
      const cached = await cache.match(request);
      if (cached) {
        event.waitUntil(
          fetch(request)
            .then(response => response && response.ok ? cache.put(request, response.clone()) : undefined)
            .catch(() => {})
        );
        return cached;
      }
      try {
        const response = await fetch(request);
        if (response && response.ok) await cache.put(request, response.clone());
        return response;
      } catch {
        return new Response(
          "OCR asset is not cached yet. Connect once and run a label scan before using offline mode.",
          { status: 503, headers: { "Content-Type": "text/plain; charset=utf-8" } }
        );
      }
    })());
  }
});
