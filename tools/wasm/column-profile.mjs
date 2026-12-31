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

    // Options-only transfer across the same offline served/standalone pair.
    const watchOpen = async page => {
      await page.fill("#filter", "frame.number == 2");
      await page.press("#filter", "Escape");
      await page.click("#tab-connections");
      await page.waitForFunction(() => document.getElementById("stats-body").dataset.key === "conn|frame.number == 2");
    };
    const watchPanel = async page => {
      await page.evaluate(() => { document.getElementById("watch-options-profile").open = true; });
      await page.waitForSelector("#watch-options-export");
    };
    const waitKey = (page, key) => page.waitForFunction(k => document.getElementById("stats-body").dataset.key === k, key);
    await watchOpen(source);
    await source.selectOption("#stats-scope-choice", "whole");
    await waitKey(source, "conn|");
    await source.click("#tab-alerts");
    await source.selectOption("#stats-scope-choice", "matching");
    await waitKey(source, "conn|frame.number == 2");
    await source.click("#tab-connections");
    await waitKey(source, "conn|");
    // The DNS-only capture has no TLS/SSH log checkbox. Stage the preference
    // using the same versioned codec contract, then export the actual state.
    await watchPanel(source);
    const engine = await source.locator(".build[data-revision]").first().evaluate(el => ({ version: el.dataset.version, revision: el.dataset.revision }));
    await source.setInputFiles("#watch-options-file", {
      name: "source-options.json", mimeType: "application/json",
      buffer: Buffer.from(JSON.stringify({ kind: "oxishark-profile", version: 1, engine,
        sections: { watchOptions: { connections: "whole", alerts: "matching", fingerprints: true } } })),
    });
    await source.waitForSelector("#watch-options-apply");
    await source.click("#watch-options-apply");
    await waitKey(source, "conn,fingerprints|");
    await watchPanel(source);
    await source.click("#watch-options-export");
    assert.match(await source.textContent("#watch-options-note"), /Connections: whole input; Alerts: frames matching.*Fingerprints: on/);
    const [optionsDownload] = await Promise.all([source.waitForEvent("download"), source.click("#watch-options-download")]);
    assert.equal(optionsDownload.suggestedFilename(), "oxishark-analysis-options.json");
    const optionsText = readFileSync(await optionsDownload.path(), "utf8");
    const optionsDoc = JSON.parse(optionsText);
    assert.deepEqual(optionsDoc.sections, { watchOptions: { connections: "whole", alerts: "matching", fingerprints: true } });
    assert.doesNotMatch(optionsText, /PRIVATE_MARKER|nxdomain\.pcap|frame\.number/);
    await watchOpen(dest);
    const previewOptions = async data => {
      await watchPanel(dest);
      const [chooser] = await Promise.all([dest.waitForEvent("filechooser"), dest.click("#watch-options-import")]);
      await chooser.setFiles({ name: "options.json", mimeType: "application/json", buffer: Buffer.from(data) });
      await dest.waitForFunction(() => {
        const note = document.getElementById("watch-options-note").textContent;
        return note && !note.startsWith("Checking");
      });
    };
    await previewOptions(optionsText);
    assert.equal(await dest.inputValue("#stats-scope-choice"), "matching");
    await dest.click("#watch-options-cancel");
    assert.ok(await dest.isHidden("#watch-options-apply"));
    for (const bad of [optionsText.replace(revision, "b".repeat(40)), text, "{", Buffer.from([0xff]), " ".repeat(16385)]) {
      await previewOptions(bad);
      assert.ok(await dest.isHidden("#watch-options-apply"));
      assert.equal(await dest.inputValue("#stats-scope-choice"), "matching");
    }
    await previewOptions(optionsText);
    await dest.selectOption("#stats-scope-choice", "whole");
    await waitKey(dest, "conn|");
    assert.ok(await dest.isHidden("#watch-options-apply"));
    await dest.selectOption("#stats-scope-choice", "matching");
    await waitKey(dest, "conn|frame.number == 2");
    await previewOptions(optionsText);
    await dest.click("#watch-options-apply");
    await waitKey(dest, "conn,fingerprints|");
    assert.equal(await dest.inputValue("#stats-scope-choice"), "whole");
    assert.equal(await dest.inputValue("#filter"), "frame.number == 2");
    assert.equal(await dest.locator("#stats-table tbody tr").count(), 8);
    await dest.click("#tab-alerts");
    await waitKey(dest, "conn,fingerprints|frame.number == 2");
    assert.equal(await dest.inputValue("#stats-scope-choice"), "matching");
    await dest.click("#tab-connections");
    await waitKey(dest, "conn,fingerprints|");
    await dest.click("#tab-packets");
    // Return to the Packets state used by the remaining profile checks.
    await dest.fill("#filter", "");
    await source.click("#tab-packets");
    await source.fill("#filter", "");

    // Coloring-only transfer: real served -> standalone, both offline.
    // Markup-like rule names must render as text, never as HTML.
    for (const page of [source, dest]) {
      await page.evaluate(() => { document.getElementById("rules").open = true; });
      await page.waitForSelector("#rules-profile-export");
    }
    await source.fill("#filter", "dns");
    await source.click("#highlight");
    await source.waitForSelector("#rules-list .rule");
    await source.fill("#rules-list .rule .name", "<private>&");
    await source.press("#rules-list .rule .name", "Tab");
    await source.waitForFunction(() => JSON.parse(localStorage.getItem("oxishark.rules")).rules[0].name === "<private>&");
    await source.fill("#filter", "frame.number == 4");
    await source.click("#highlight");
    await source.waitForFunction(() => document.querySelectorAll("#rules-list .rule").length === 2);
    await source.uncheck("#rules-list .rule:nth-child(2) .on");
    await source.waitForFunction(() => JSON.parse(localStorage.getItem("oxishark.rules")).rules[1].on === false);
    await source.click("#rules-profile-export");
    await source.waitForSelector("#rules-profile-download:not([hidden])");
    assert.match(await source.textContent("#rules-profile-preview"), /<private>&/);
    assert.equal(await source.locator("#rules-profile-preview private").count(), 0);
    const [ruleDownload] = await Promise.all([source.waitForEvent("download"), source.click("#rules-profile-download")]);
    const ruleText = readFileSync(await ruleDownload.path(), "utf8");
    const ruleDoc = JSON.parse(ruleText);
    assert.deepEqual(Object.keys(ruleDoc.sections), ["coloringRules"]);
    assert.deepEqual(ruleDoc.sections.coloringRules.map(r => [r.filter, r.on]), [["frame.number == 4", true], ["dns", false]]);
    assert.doesNotMatch(ruleText, /PRIVATE_MARKER|nxdomain\.pcap|www\.example\.com/);
    const rulePreview = async data => {
      const [chooser] = await Promise.all([dest.waitForEvent("filechooser"), dest.click("#rules-profile-import")]);
      await chooser.setFiles({ name: "rules.json", mimeType: "application/json", buffer: Buffer.from(data) });
      await dest.waitForFunction(() => {
        const note = document.getElementById("rules-profile-note").textContent;
        return note && !note.startsWith("Checking");
      });
    };
    await dest.fill("#filter", "frame.number == 2");
    await dest.click("#highlight");
    await dest.waitForSelector("#rules-list .rule");
    const shownRules = page => page.$$eval("#rules-list .rule", rows => rows.map(row => ({
      name: row.querySelector(".name").value, filter: row.querySelector(".expr").value,
      color: Number(row.querySelector(".color").value), on: row.querySelector(".on").checked,
    })));
    const savedRules = await shownRules(dest);
    await rulePreview(ruleText);
    assert.ok(await dest.isVisible("#rules-profile-apply"));
    await dest.click("#rules-profile-cancel");
    assert.deepEqual(await shownRules(dest), savedRules);
    for (const bad of [ruleText.replace('"dns"', '"unknown.field"'), ruleText.replace(revision, "b".repeat(40)),
      text, "{", Buffer.from([0xff]), " ".repeat(262145)]) {
      await rulePreview(bad);
      assert.ok(await dest.isHidden("#rules-profile-apply"));
      if (bad === text) assert.match(await dest.textContent("#rules-profile-note"), /Choose a coloring-rules-only profile/);
      assert.deepEqual(await shownRules(dest), savedRules);
    }
    await rulePreview(ruleText);
    // Editing the current rule invalidates the detached preview.
    await dest.uncheck("#rules-list .rule .on");
    await dest.waitForSelector("#rules-profile-export");
    assert.ok(await dest.isHidden("#rules-profile-apply"));
    await rulePreview(ruleText);
    await dest.click("#rules-profile-apply");
    await dest.waitForFunction(() => document.querySelectorAll("#rules-list .rule").length === 2);
    assert.deepEqual(await shownRules(dest), ruleDoc.sections.coloringRules);
    assert.equal(await dest.inputValue("#filter"), "frame.number == 2", "coloring import must not change the display filter");
    await dest.fill("#filter", "");
    await dest.waitForFunction(() => [...document.querySelectorAll("#rows .r")].some(r =>
      r.children[0]?.textContent === "4" && [...r.classList].some(c => /^u[0-9]$/.test(c))));
    assert.equal(await dest.locator("#legend .chip.rule").count(), 1);
    // Deterministically reproduce a lost confirmation reply. Intercept only
    // the next parser request, after preview validation, and restore the
    // actual Worker method immediately. All other capture/rule work is real.
    const replacement = JSON.parse(ruleText);
    replacement.sections.coloringRules[0].name = "MUST_NOT_APPLY";
    await rulePreview(JSON.stringify(replacement));
    await dest.evaluate(() => {
      const send = Worker.prototype.postMessage;
      Worker.prototype.postMessage = function (message, ...rest) {
        if (message?.type === "rules-check") {
          Worker.prototype.postMessage = send;
          window.profileConfirmationHeld = true;
          return;
        }
        return send.call(this, message, ...rest);
      };
    });
    await dest.click("#rules-profile-apply");
    await dest.waitForFunction(() => window.profileConfirmationHeld === true);
    // Real capture replacement (not explicit Close): retirement must release
    // the rules queue even though the old worker's parser response never arrives.
    await dest.click("#open-more");
    await dest.click('[data-example="small.pcap"]');
    await dest.waitForFunction(() => document.getElementById("capture-name").textContent === "small.pcap" &&
      !document.getElementById("filter").disabled);
    await dest.click("#view > summary");
    await dest.evaluate(() => { document.getElementById("rules").open = true; });
    await dest.waitForSelector("#rules-profile-export", { timeout: 10000 });
    assert.ok(await dest.isHidden("#rules-profile-apply"));
    assert.deepEqual(await shownRules(dest), ruleDoc.sections.coloringRules);
    // A subsequent real parser request and commit must work, not hang behind
    // the retired request or overwrite the old rules with the stale profile.
    await dest.fill("#filter", "frame.number == 1");
    await dest.click("#highlight");
    await dest.waitForFunction(() => document.querySelectorAll("#rules-list .rule").length === 3);
    const afterSwitch = await shownRules(dest);
    assert.equal(afterSwitch[0].filter, "frame.number == 1");
    assert.deepEqual(afterSwitch.slice(1), ruleDoc.sections.coloringRules);
    await dest.waitForSelector("#rules-profile-export", { timeout: 10000 });

    assert.deepEqual(errors, []);
    assert.deepEqual(requests, []);
    console.log("[profile] columns, analysis options and coloring transferred offline (served to standalone)");
  } finally {
    for (const page of pages) await page.close();
    server?.close();
    rmSync(dir, { recursive: true, force: true });
  }
}
