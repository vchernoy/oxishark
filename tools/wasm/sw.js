// stamp.py prepends the cache version and an exact list of static assets.
// No capture, storage path or user-supplied URL is ever added to Cache Storage.
const prefix = "oxishark:" + self.registration.scope + ":";
const nameForBuild = prefix + version;
const index = new URL("index.html", self.registration.scope).href;
const cachedAssets = new Set(assets.map(path => new URL(path, self.registration.scope).href));
// Only canonical built-in question links may fall back to the cached page.
const exerciseLinks = new Set(exerciseIds.flatMap(id =>
  [self.registration.scope, index].map(page => page + "?exercise=" + id)));

self.addEventListener("install", (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(nameForBuild);
    await cache.addAll(assets.map((path) => new Request(path, { cache: "reload" })));
    // The cache is complete, and the page, styles, script (with the Wasm module, worker and examples
    // inside it), manifest and icon all belong to this build. Take over at once instead of letting
    // an old version run for as long as any tab or home-screen app stays open.
    await self.skipWaiting();
  })());
});

// Delete the other builds only now: every asset of a page comes from one cache, so a page that is
// still open keeps working from the network and never mixes two builds.
self.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    for (const name of await caches.keys()) {
      if (name.startsWith(prefix) && name !== nameForBuild) await caches.delete(name);
    }
    await self.clients.claim();
  })());
});

self.addEventListener("fetch", (event) => {
  if (event.request.method !== "GET") return;
  // Change only the cache key. Revalidate the original URL when online.
  const url = event.request.url;
  const exercise = event.request.mode === "navigate" && exerciseLinks.has(url);
  const key = url === self.registration.scope || exercise ? index : url;
  if (!cachedAssets.has(key)) return;
  event.respondWith((async () => {
    const cache = await caches.open(nameForBuild);
    if (event.request.mode === "navigate") {
      // Online, the page always comes from the network, revalidated, so a returning visitor gets the
      // newest build (and its versioned assets). The cache is only the offline fallback.
      try { return await fetch(new Request(event.request, { cache: "no-cache" })); } catch { /* offline */ }
    }
    return await cache.match(key) ?? fetch(event.request);
  })());
});
