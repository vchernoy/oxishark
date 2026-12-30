// Exercise the real deployment stamp without modifying the build under test.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { serve } from "./serve.mjs";

function isStaticBootRequest(asset, { method, hasBody, resourceType }) {
  return !!asset && method === "GET" && !hasBody && asset.types.includes(resourceType);
}

export async function checkColumnProfile(browser, root) {
  // A matching URL alone is not permission to send private data during boot.
  const icon = { types: ["image", "other"] };
  assert.ok(isStaticBootRequest(icon, { method: "GET", hasBody: false, resourceType: "other" }));
  for (const observation of [
    { method: "POST", hasBody: false, resourceType: "other" },
    { method: "GET", hasBody: true, resourceType: "other" },
    ...["fetch", "xhr", "ping"].map(resourceType => ({ method: "GET", hasBody: false, resourceType })),
    { method: "GET", hasBody: false, resourceType: "script" },
  ]) assert.equal(isStaticBootRequest(icon, observation), false);
  assert.equal(isStaticBootRequest(undefined, { method: "GET", hasBody: false, resourceType: "document" }), false);

  const dir = mkdtempSync(join(tmpdir(), "oxishark-profile-"));
  const revision = "a".repeat(40);
  const fields = ["dns.qry.name", "frame.number", "frame.time_epoch"];
  const requests = [];
  const errors = [];
  const pages = [];
  let server;
  try {
    cpSync(join(root, "web"), dir, { recursive: true });
    execFileSync("python3", [join(root, "tools/wasm/stamp.py"), dir, revision]);
    server = await serve(0, dir);
    async function open(url, source) {
      const page = await browser.newPage({ serviceWorkers: "block", offline: !source });
      pages.push(page);
      page.on("pageerror", e => errors.push(e.message));
      if (source) await page.addInitScript(columns => {
        localStorage.setItem("oxishark.columns", JSON.stringify({ v: 1, columns, time: "r" }));
        localStorage.setItem("oxishark.layouts.v1", JSON.stringify([{ name: "PRIVATE_MARKER", summary: true }]));
      }, fields);
      // The browser may request the favicon just after the load event. Observe
      // every startup HTTP request (including worker requests), permit only
      // bodyless GETs for exact local stamped assets with their static resource
      // types, then wait for network idle. A cached, omitted or failed favicon
      // need not produce a response. Chromium classifies icons as "other".
      const bootAssets = new Map(source ? [
        ["/", ["document"]],
        ["style.css", ["stylesheet"]],
        ["pkg/app.js", ["script"]],
        ["icon.svg", ["image", "other"]],
        ["manifest.webmanifest", ["manifest", "other"]],
      ].map(([path, types]) => [new URL(path === "/" ? path : path + "?v=" + revision.slice(0, 12), url).href, { path, types }]) : []);
      const bootRequests = [];
      let starting = true;
      page.context().on("request", r => {
        if (!/^https?:/.test(r.url())) return;
        const asset = bootAssets.get(r.url());
        // Record only a known asset name (not an unexpected URL) and whether
        // a body exists, never potentially private query or body contents.
        const observation = {
          asset: asset?.path ?? "unexpected",
          method: r.method(),
          hasBody: r.postDataBuffer() !== null,
          resourceType: r.resourceType(),
        };
        if (starting) {
          bootRequests.push({ ...observation, allowed: isStaticBootRequest(asset, observation) });
        } else requests.push(observation);
      });
      await page.goto(url, { waitUntil: "networkidle" });
      assert.deepEqual(bootRequests.filter(request => !request.allowed), [], "unexpected startup HTTP request");
      starting = false;
      await page.context().setOffline(true);
      await page.click('[data-example="nxdomain.pcap"]');
      await page.waitForSelector("#rows .r");
      await page.click("#view > summary");
      await page.click("#columns > summary");
      await page.waitForSelector("#profile-import");
      return page;
    }

    const rows = async page => {
      await page.waitForFunction(() => document.querySelector('#rows [data-row="1"]')?.children[2]?.textContent === "0.012000");
      return page.$$eval("#rows .r", rs => rs.map(r => Array.from(r.children, c => c.textContent)));
    };
    const source = await open("http://127.0.0.1:" + server.address().port, true);
    const expected = await rows(source);
    assert.equal(expected.length, 16);
    const [download] = await Promise.all([source.waitForEvent("download"), source.click("#profile-export")]);
    const text = readFileSync(await download.path(), "utf8");
    assert.doesNotMatch(text, /PRIVATE_MARKER|nxdomain\.pcap|www\.example\.com/);
    const doc = JSON.parse(text);
    assert.equal(doc.engine.revision, revision);
    assert.deepEqual(doc.sections, { columns: { summary: false, columns: fields, time: "r" } });

    const dest = await open(pathToFileURL(join(dir, "pkg/oxishark.html")).href, false);
    const preview = async data => {
      const [chooser] = await Promise.all([dest.waitForEvent("filechooser"), dest.click("#profile-import")]);
      await chooser.setFiles({ name: "layout.json", mimeType: "application/json", buffer: Buffer.from(data) });
      await dest.waitForFunction(() => {
        const note = document.getElementById("profile-note").textContent;
        return note && !note.startsWith("Checking");
      });
    };
    await preview(text);
    assert.match(await dest.textContent("#profile-note"), /dns\.qry\.name, frame\.number, frame\.time_epoch/);
    await dest.click("#profile-cancel");
    assert.ok(await dest.isHidden("#profile-apply"));
    const extra = JSON.parse(text);
    extra.sections.appearance = { colors: true, theme: "dark", names: { mac: true, ports: true, dns: true } };
    for (const data of [text.replace(revision, "b".repeat(40)), text.replace("dns.qry.name", "unknown.field"),
      JSON.stringify(extra), "{", Buffer.from([0xff]), " ".repeat(16385)]) {
      await preview(data);
      assert.ok(await dest.isHidden("#profile-apply"));
      assert.equal(await dest.inputValue("#preset"), "summary");
    }
    await preview(text);
    assert.equal(await dest.inputValue("#preset"), "summary");
    await dest.click("#profile-apply");
    assert.deepEqual(await rows(dest), expected);
    await preview(text);
    await dest.click("#columns-reset");
    await dest.waitForFunction(() => document.getElementById("preset").value === "all");
    assert.ok(await dest.isHidden("#profile-apply"), "layout change must clear a staged replacement");
    assert.deepEqual(errors, []);
    assert.deepEqual(requests, []);
  } finally {
    for (const page of pages) await page.close();
    server?.close();
    rmSync(dir, { recursive: true, force: true });
  }
}
