
const CACHE_NAME = "macrotrack-shell-v1";

const SHELL_ASSETS = [
  "./",
  "./index.html",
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
      } catch {}
    }));

    await self.skipWaiting();
  })());
});

self.addEventListener("activate", event => {
  event.waitUntil((async () => {
    const keys = await caches.keys();

    await Promise.all(
      keys
        .filter(key =>
          key.startsWith("macrotrack-shell-") &&
          key !== CACHE_NAME
        )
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
        const response = await fetch(request);

        if (response && response.ok) {
          await cache.put(request, response.clone());
        }

        return response;
      } catch {
        return (
          await cache.match(request) ||
          await cache.match("./index.html") ||
          await cache.match("./") ||
          new Response(
            "MacroTrack is not available offline yet. Open it once while connected to the internet.",
            {
              status: 503,
              headers: {
                "Content-Type": "text/plain; charset=utf-8"
              }
            }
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
            .then(response => {
              if (response && response.ok) {
                return cache.put(request, response.clone());
              }
            })
            .catch(() => {})
        );

        return cached;
      }

      try {
        const response = await fetch(request);

        if (response && response.ok) {
          await cache.put(request, response.clone());
        }

        return response;
      } catch {
        return new Response(
          "OCR asset is not cached yet. Connect once and run a label scan before using offline mode.",
          {
            status: 503,
            headers: {
              "Content-Type": "text/plain; charset=utf-8"
            }
          }
        );
      }
    })());
  }
});
