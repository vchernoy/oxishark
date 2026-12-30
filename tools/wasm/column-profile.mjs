// Exercise the real deployment stamp without modifying the build under test.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { serve } from "./serve.mjs";

export async function checkColumnProfile(browser, root) {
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
      await page.goto(url);
      page.on("request", r => { if (/^https?:/.test(r.url())) requests.push(r.url()); });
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
