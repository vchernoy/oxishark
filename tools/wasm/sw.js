// stamp.py prepends the cache version and an exact list of static assets.
// No capture, storage path or user-supplied URL is ever added to Cache Storage.
const prefix = "oxishark:" + self.registration.scope + ":";
const nameForBuild = prefix + version;

self.addEventListener("install", (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(nameForBuild);
    await cache.addAll(assets.map((path) => new Request(path, { cache: "reload" })));
  })());
});

// Wait until the old tabs close before switching versions.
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
  const url = new URL(event.request.url);
  if (url.href === self.registration.scope) url.pathname += "index.html";
  if (!assets.some((path) => new URL(path, self.registration.scope).href === url.href)) return;
  event.respondWith((async () => {
    const cache = await caches.open(nameForBuild);
    return await cache.match(url.href) ?? fetch(event.request);
  })());
});
