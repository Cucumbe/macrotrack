const BUILD_VERSION = "2.17.90"
const CACHE_NAME = `macrotrack-shell-${BUILD_VERSION}`;
const ROOT_URL = new URL("./", self.registration.scope).href;
const INDEX_URL = new URL("./index.html", self.registration.scope).href;
const SW_URL = new URL("./sw.js", self.registration.scope).href;
const VERSION_URL = new URL("./version.json", self.registration.scope).href;
const APPLE_TOUCH_ICON_URL = new URL("./apple-touch-icon.png", self.registration.scope).href;
const FAVICON_URL = new URL("./favicon-32.png", self.registration.scope).href;
const PRESERVED_EXTERNAL_HOSTS = new Set([
  "cdn.tailwindcss.com",
  "cdn.jsdelivr.net",
  "tessdata.projectnaptha.com"
]);
function extractAppVersion(html) {
  const match = String(html || "").match(/\bAPP_VERSION\s*=\s*["']([^"']+)["']/);
  return match ? match[1] : "";
}

async function sha256Hex(buffer) {
  const digest = await crypto.subtle.digest("SHA-256", buffer);
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}

async function reportMacroTrackWorkerDiagnostic(event, message = "") {
  try {
    const clients = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const client of clients) {
      client.postMessage({
        type: "MACROTRACK_SW_DIAGNOSTIC",
        event: String(event || "service_worker_status").slice(0, 80),
        message: String(message || "").slice(0, 700),
        status: BUILD_VERSION
      });
    }
  } catch {}
}

async function fetchRequiredAsset(url, timeoutMs = 30000) {
  const mode = new URL(url).origin === self.location.origin ? "same-origin" : "no-cors";
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(new Request(url, { cache: "no-store", mode, signal: controller.signal }));
    if (!response || (!response.ok && response.type !== "opaque")) {
      throw new Error(`Required app asset failed to download: ${url} (${response?.status || "network error"})`);
    }
    return response;
  } catch (error) {
    if (controller.signal.aborted) throw new Error(`Timed out downloading required app asset: ${url}`);
    throw error;
  } finally {
    clearTimeout(timer);
  }
}


async function preserveCachedExternalAssets(newCache, oldCacheName) {
  const oldCache = await caches.open(oldCacheName);
  for (const request of await oldCache.keys()) {
    let host = "";
    try { host = new URL(request.url).hostname; } catch { continue; }
    if (!PRESERVED_EXTERNAL_HOSTS.has(host) || await newCache.match(request)) continue;
    const response = await oldCache.match(request);
    if (response) await newCache.put(request, response.clone());
  }
}

async function verifyStagedCache() {
  const cache = await caches.open(CACHE_NAME);
  const [indexResponse, versionResponse, swResponse, appleTouchIconResponse, faviconResponse] = await Promise.all([
    cache.match(INDEX_URL),
    cache.match(VERSION_URL),
    cache.match(SW_URL),
    cache.match(APPLE_TOUCH_ICON_URL),
    cache.match(FAVICON_URL)
  ]);
  if (!indexResponse || !versionResponse || !swResponse || !appleTouchIconResponse || !faviconResponse) {
    throw new Error("The staged app shell or icon assets are incomplete.");
  }
  const [html, manifest, indexHash, swHash, appleTouchIconHash, faviconHash] = await Promise.all([
    indexResponse.clone().text(),
    versionResponse.clone().json(),
    sha256Hex(await indexResponse.clone().arrayBuffer()),
    sha256Hex(await swResponse.clone().arrayBuffer()),
    sha256Hex(await appleTouchIconResponse.clone().arrayBuffer()),
    sha256Hex(await faviconResponse.clone().arrayBuffer())
  ]);
  if (manifest?.version !== BUILD_VERSION || extractAppVersion(html) !== BUILD_VERSION) {
    throw new Error("The staged app version does not match this service worker.");
  }
  if (!(html.includes("id=\"profileSwitchWrap\"") && html.includes("id=\"toast\"")) || !html.toLowerCase().includes("</html>")) {
    throw new Error("The staged app shell failed its structural integrity check.");
  }
  if (!/^[a-f0-9]{64}$/.test(String(manifest.indexSha256 || "")) || indexHash !== manifest.indexSha256) {
    throw new Error("The staged index.html SHA-256 check failed.");
  }
  if (!/^[a-f0-9]{64}$/.test(String(manifest.swSha256 || "")) || swHash !== manifest.swSha256) {
    throw new Error("The staged sw.js SHA-256 check failed.");
  }
  if (!/^[a-f0-9]{64}$/.test(String(manifest.appleTouchIconSha256 || "")) || appleTouchIconHash !== manifest.appleTouchIconSha256) {
    throw new Error("The staged Apple touch icon SHA-256 check failed.");
  }
  if (!/^[a-f0-9]{64}$/.test(String(manifest.faviconSha256 || "")) || faviconHash !== manifest.faviconSha256) {
    throw new Error("The staged favicon SHA-256 check failed.");
  }
  return { version: BUILD_VERSION, assets: ["index.html", "sw.js", "version.json", new URL(APPLE_TOUCH_ICON_URL).pathname.split("/").pop(), new URL(FAVICON_URL).pathname.split("/").pop()] };
}

self.addEventListener("install", event => {
  event.waitUntil((async () => {
    try {
      // Fetch the manifest and page from the same deployment and validate that
      // they belong to this exact worker release before caching either one.
      const [versionResponse, indexResponse, swResponse, appleTouchIconResponse, faviconResponse] = await Promise.all([
        fetchRequiredAsset(VERSION_URL),
        fetchRequiredAsset(INDEX_URL),
        fetchRequiredAsset(SW_URL),
        fetchRequiredAsset(APPLE_TOUCH_ICON_URL),
        fetchRequiredAsset(FAVICON_URL)
      ]);
      const [manifest, html] = await Promise.all([
        versionResponse.clone().json(),
        indexResponse.clone().text()
      ]);
      if (manifest?.version !== BUILD_VERSION) {
        throw new Error(`Release manifest version ${manifest?.version || "missing"} does not match worker ${BUILD_VERSION}.`);
      }
      if (extractAppVersion(html) !== BUILD_VERSION || !(html.includes("id=\"profileSwitchWrap\"") && html.includes("id=\"toast\"")) || !html.toLowerCase().includes("</html>")) {
        throw new Error("The downloaded application file does not match the release or failed its integrity check.");
      }
      const cache = await caches.open(CACHE_NAME);
      await Promise.all([
        cache.put(ROOT_URL, indexResponse.clone()),
        cache.put(INDEX_URL, indexResponse.clone()),
        cache.put(SW_URL, swResponse.clone()),
        cache.put(VERSION_URL, versionResponse.clone()),
        cache.put(APPLE_TOUCH_ICON_URL, appleTouchIconResponse.clone()),
        cache.put(FAVICON_URL, faviconResponse.clone())
      ]);
      // Do not block release installation on optional third-party CDN warmups.
      // OCR/CSS assets are cached by the fetch handler when used, and prior copies
      // are preserved during activation. The verified first-party shell is sufficient.
      const staged = await verifyStagedCache();
      // On first install the worker activates automatically. On updates it remains
      // waiting until the current app confirms that synchronization and editing are safe.
      if (!self.registration.active) await self.skipWaiting();
      console.info("MacroTrack staged release", staged.version);
      await reportMacroTrackWorkerDiagnostic("service_worker_install_verified", "All required first-party release assets passed verification.");
    } catch (error) {
      await reportMacroTrackWorkerDiagnostic("service_worker_install_failed", error?.message || String(error));
      await caches.delete(CACHE_NAME).catch(() => {});
      console.error("MacroTrack update staging failed", error);
      throw error;
    }
  })());
});

self.addEventListener("activate", event => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    const oldKeys = keys.filter(key => key.startsWith("macrotrack-shell-") && key !== CACHE_NAME);
    const newCache = await caches.open(CACHE_NAME);
    await Promise.all(oldKeys.map(key => preserveCachedExternalAssets(newCache, key).catch(() => {})));
    await Promise.all(oldKeys.map(key => caches.delete(key)));
    await self.clients.claim();
    await reportMacroTrackWorkerDiagnostic("service_worker_activated", "The verified release claimed its app clients.");
  })());
});

self.addEventListener("message", event => {
  const data = event.data || {};
  const port = event.ports && event.ports[0];
  if (data.type === "MACROTRACK_GET_STAGED_RELEASE_INFO") {
    event.waitUntil((async () => {
      try {
        const info = await verifyStagedCache();
        if (port) port.postMessage({ ok: true, ...info });
      } catch (error) {
        if (port) port.postMessage({ ok: false, error: error?.message || "Staged release verification failed." });
      }
    })());
    return;
  }
  if (data.type === "MACROTRACK_ACTIVATE_STAGED_RELEASE") {
    event.waitUntil((async () => {
      try {
        if (data.version !== BUILD_VERSION) throw new Error("The activation request refers to a different release.");
        await verifyStagedCache();
        await self.skipWaiting();
        if (port) port.postMessage({ ok: true, version: BUILD_VERSION });
      } catch (error) {
        if (port) port.postMessage({ ok: false, error: error?.message || "Activation failed." });
      }
    })());
  }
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
      // The activated worker serves only the app shell that passed staging checks.
      // A future GitHub release is discovered through the uncached version.json poll,
      // then staged by a new waiting worker before it can replace this shell.
      const cache = await caches.open(CACHE_NAME);
      const staged = await cache.match(INDEX_URL) || await cache.match(ROOT_URL);
      if (staged) return staged;
      try {
        const response = await fetch(request);
        if (response && response.ok) return response;
      } catch {}
      return new Response("MacroTrack is unavailable because its verified app shell is missing. Reconnect and reload.", {
        status: 503,
        headers: { "Content-Type": "text/plain; charset=utf-8" }
      });
    })());
    return;
  }

  if (isSameOrigin && (url.href === APPLE_TOUCH_ICON_URL || url.href === FAVICON_URL)) {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE_NAME);
      const cached = await cache.match(request);
      if (cached) return cached;
      return fetch(request);
    })());
    return;
  }

  if (isOcrAsset) {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE_NAME);
      const cached = await cache.match(request);
      if (cached) return cached;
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
