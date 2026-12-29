// A returning visitor must never run a mixed old/new page. Install build A (service worker, cache),
// serve build B on the same origin, reload like a visitor would, and check that the page is B alone:
// tabs present, the table header and rows agree, every versioned asset carries B's stamp, the cache
// holds only B's static assets, an open capture is not reloaded behind the user's back, and the
// upgraded page works offline.
// Usage: node tools/wasm/upgrade.mjs [chromium|webkit]    (needs `playwright`, NODE_PATH is honoured)
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { appendFileSync, cpSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { serve } from "./serve.mjs";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const engine = process.argv[2] ?? "chromium";
const playwright = createRequire(import.meta.url)("playwright");
const stamps = { A: "aaaaaaaaaaaa0001", B: "bbbbbbbbbbbb0002" };

/** A stamped deployment copy of web/ (as pages.yml makes it); `mark` tells the builds apart. */
function build(name) {
  const dir = mkdtempSync(join(tmpdir(), `oxishark-upgrade-${name}-`));
  cpSync(join(root, "web"), dir, { recursive: true });
  appendFileSync(join(dir, "pkg/app.js"), `\n;self.__build=${JSON.stringify(name)};`);
  appendFileSync(join(dir, "style.css"), `\n/* build ${name} */\n`);
  execFileSync("python3", [join(root, "tools/wasm/stamp.py"), dir, stamps[name]], { stdio: "ignore" });
  return dir;
}

const dirs = { A: build("A"), B: build("B") };
let server = await serve(0, dirs.A);
const port = server.address().port;
const base = `http://127.0.0.1:${port}/`;
const swap = async (name) => {
  server.closeAllConnections();
  await new Promise((ok) => server.close(ok));
  server = await serve(port, dirs[name]);
};

const browser = await playwright[engine].launch();
const context = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
const page = await context.newPage();
let urls = [];
page.on("request", (r) => urls.push(r.url()));
page.on("pageerror", (e) => assert.fail("page error " + e));

const settle = async () => {
  await page.waitForSelector("#offline:not([hidden])");
  await page.evaluate(() => navigator.serviceWorker.ready);
};
const snapshot = () => page.evaluate(async () => ({
  build: self.__build,
  tabs: [...document.querySelectorAll("#tabs [role=tab]")].length,
  caches: await Promise.all((await caches.keys()).map(async (k) =>
    (await (await caches.open(k)).keys()).map((r) => r.url))),
}));
async function tableAgrees(stage) {
  await page.click('button[data-example="small.pcap"]');
  await page.waitForFunction(() => /frames parsed/.test(document.getElementById("status").textContent));
  const [head, first] = await page.evaluate(() => [
    document.querySelectorAll("#headrow .h").length, document.querySelector("#rows .r").children.length]);
  assert.ok(head > 0 && head === first, `${stage}: header has ${head} cells, first row ${first}`);
}
const assertOnly = (build, stage) => urls.filter((u) => /\?v=/.test(u)).forEach((u) =>
  assert.ok(u.endsWith("?v=" + stamps[build].slice(0, 12)), `${stage}: ${u} is not from build ${build}`));

try {
  await page.goto(base);
  await settle();
  await page.reload();
  assert.equal((await snapshot()).build, "A");
  await tableAgrees("A");
  await assert.doesNotReject(page.waitForSelector("#tabs"));

  // Deploy B. The visitor still has the page of A open with a capture in it.
  await swap("B");
  urls = [];
  await page.evaluate(() => navigator.serviceWorker.getRegistration().then((r) => r.update()));
  await page.waitForSelector("#update", { timeout: 15000 });
  assert.equal(await page.locator("#rows .r").count() > 0, true, "open capture was reloaded or lost");
  assert.equal((await snapshot()).build, "A", "the open page must not change under the user");

  // The visitor reloads once: the page is B, completely.
  urls = [];
  await page.reload();
  await settle();
  const after = await snapshot();
  assert.equal(after.build, "B", "first reload still shows the old build");
  assert.ok(after.tabs >= 4, "statistics tabs missing after the upgrade");
  assertOnly("B", "first reload");
  await tableAgrees("B");
  const cached = after.caches.flat();
  assert.equal(after.caches.length, 1, "more than one cache after the upgrade");
  assert.ok(cached.length > 0 && cached.every((u) => /\/(index\.html|style\.css|pkg\/app\.js|manifest\.webmanifest|icon\.svg)(\?v=bbbbbbbbbbbb)?$|\/$/.test(u)),
    "cache holds something else than the static assets of B: " + cached);
  await page.reload();
  assert.equal((await snapshot()).build, "B", "second reload");
  assertOnly("B", "second reload");

  // Offline after the upgrade.
  // Stopping the server is offline for the service worker's fetch (WebKit's setOffline is unreliable).
  server.closeAllConnections();
  await new Promise((ok) => server.close(ok));
  await page.reload();
  assert.equal((await snapshot()).build, "B", "offline reload");
  assert.ok((await snapshot()).tabs >= 4);
  await tableAgrees("offline B");

  // Both the in-app root link and the documentation's index.html link must
  // work with only build B's cached shell. A URL selects a question, not a file.
  for (const [path, id, title] of [
    ["", "tls", "TLS handshake"],
    ["index.html", "nxdomain", "DNS errors"],
  ]) {
    const url = base + path + "?exercise=" + id;
    await page.goto(url);
    await page.waitForSelector("#exercise-question");
    assert.equal(page.url(), url);
    assert.equal((await snapshot()).build, "B");
    assert.equal(await page.textContent("#exercise-title"), "Exercise · " + title);
    assert.equal(await page.locator("body.viewer").count(), 0);
  }
  await page.getByRole("button", { name: "Start DNS errors" }).press("Enter");
  await page.getByRole("button", { name: "Apply · NXDOMAIN replies" }).press("Enter");
  await page.waitForFunction(() => document.getElementById("displayed").textContent === "3 of 16 displayed");
  await page.waitForFunction(() => Array.from(document.querySelectorAll("#rows .r"),
    row => row.firstChild.textContent).join(",") === "4,8,16");
  assert.deepEqual((await snapshot()).caches, after.caches, "exercise URLs must not enter Cache Storage");
  console.log(`[${engine}] upgrade A -> B: one build only, tabs present, table consistent, works offline`);
} finally {
  await browser.close();
  server.closeAllConnections();
  server.close();
}
