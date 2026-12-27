import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { topicIndex } from "./docs-topic-index.mjs";

test("retains actual heading IDs and includes flags, fields, and keywords", () => {
  const html = topicIndex([["example.html", "Example & guide",
    '<h1 id="same">A <code>field</code></h1><p><code>-Y tcp.stream</code> NXDOMAIN</p>' +
    '<h2 id="same-1">Another &lt;tag&gt;</h2><p>--ox-strict tls.handshake</p>']]);
  assert.ok(html.includes('href="example.html#same"'));
  assert.ok(html.includes('href="example.html#same-1"'));
  for (const term of ["-Y", "tcp.stream", "NXDOMAIN", "--ox-strict", "tls.handshake"])
    assert.ok(html.includes(`<code>${term}</code>`));
  assert.ok(html.includes("Example &amp; guide"));
  assert.ok(html.includes("Another &lt;tag>"));
  assert.ok(!html.includes("<tag>"));
});

test("deduplicates keywords, caps per-section terms, and rejects excessive index size", () => {
  const text = Array.from({ length: 200 }, (_, i) => `tcp.f${i} tcp.f${i}`).join(" ");
  const html = topicIndex([["example.html", "Example", `<h1 id="main">Main</h1><p>${text}</p>`]]);
  assert.equal((html.match(/<code>tcp\.f\d+<\/code>/g) || []).length, 24);
  assert.throws(() => topicIndex([["example.html", "a".repeat(530000), ""]]), /exceeds 512 KiB/);
});

test("built index contains actual guide links, matches required terms, and needs no script", () => {
  const html = readFileSync("web/docs/topic-index.html", "utf8");
  const docs = readdirSync("docs").filter(name => name.endsWith(".md"));
  const home = readFileSync("web/docs/index.html", "utf8");
  assert.ok(home.includes('href="topic-index.html"'));
  for (const page of ["index.html", ...docs.map(name => name.replace(/\.md$/, ".html"))]) {
    assert.ok(html.includes(`href="${page}"`), page);
    const guide = readFileSync("web/docs/" + page, "utf8");
    const main = guide.match(/<main>[\s\S]*<\/main>/)[0];
    for (const [, id] of main.matchAll(/<h[1-6] id="([^"]*)">/g)) {
      assert.ok(html.includes(`href="${page}#${id}"`), `${page}#${id}`);
    }
  }
  for (const term of ["-Y", "tcp.stream", "NXDOMAIN"])
    assert.ok(html.includes(`<code>${term}</code>`), term);
  assert.ok(html.includes('href="privacy.html">'));
  assert.ok(html.includes('href="tcp-history.html">'));
  assert.ok(html.includes("Incomplete analysis"));
  assert.ok(!/<script\b|<form\b/i.test(html));
  assert.ok(html.includes("connect-src 'none'"));
  assert.ok(Buffer.byteLength(html) < 524288 + 4096);
  // The real docs builder has already validated every local target and anchor.
});
