import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

function isStaticBootRequest(asset, { method, hasBody, resourceType }) {
  return !!asset && method === "GET" && !hasBody && asset.types.includes(resourceType);
}

// Only the known, local, bodyless static boot requests are legitimate before
// processing starts. A favicon can arrive after the load event. Wait for
// network idle, with a strict allowlist, then require zero HTTP during use.
export async function openOffline(page, url, root, requests) {
  const icon = { types: ["image", "other"] };
  assert.ok(isStaticBootRequest(icon, { method: "GET", hasBody: false, resourceType: "other" }));
  for (const observation of [
    { method: "POST", hasBody: false, resourceType: "other" },
    { method: "GET", hasBody: true, resourceType: "other" },
    ...["fetch", "xhr", "ping"].map(resourceType => ({ method: "GET", hasBody: false, resourceType })),
    { method: "GET", hasBody: false, resourceType: "script" },
  ]) assert.equal(isStaticBootRequest(icon, observation), false);
  assert.equal(isStaticBootRequest(undefined, { method: "GET", hasBody: false, resourceType: "document" }), false);

  // Derive an optional exact stamp from the deployment artifact, not from
  // requests. Development builds have no query string.
  const revision = readFileSync(join(root, "web/index.html"), "utf8").match(/data-revision="([0-9a-f]{40})"/)?.[1];
  const query = revision ? "?v=" + revision.slice(0, 12) : "";
  const bootAssets = new Map(/^https?:/.test(url) ? [
    ["", ["document"]],
    ["style.css", ["stylesheet"]],
    ["pkg/app.js", ["script"]],
    ["icon.svg", ["image", "other"]],
    ["manifest.webmanifest", ["manifest", "other"]],
  ].map(([path, types]) => [path ? new URL(path + query, url).href : url, { path, types }]) : []);
  const bootRequests = [];
  let starting = true;
  page.context().on("request", request => {
    if (!/^https?:/.test(request.url())) return;
    const asset = bootAssets.get(request.url());
    // Never include unexpected URLs or body contents in assertion output.
    const observation = {
      asset: asset?.path ?? "unexpected",
      method: request.method(),
      hasBody: request.postDataBuffer() !== null,
      resourceType: request.resourceType(),
    };
    if (starting) bootRequests.push({ ...observation, allowed: isStaticBootRequest(asset, observation) });
    else requests.push(observation);
  });
  await page.goto(url, { waitUntil: "networkidle" });
  assert.deepEqual(bootRequests.filter(request => !request.allowed), [], "unexpected startup HTTP request");
  starting = false;
  await page.context().setOffline(true);
}
