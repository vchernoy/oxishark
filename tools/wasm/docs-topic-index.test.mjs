import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { runInNewContext } from "node:vm";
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

test("indexes the two-pass flag without indexing negative decimals or ranges", () => {
  const html = topicIndex([["cli.html", "CLI",
    '<h2 id="numbers">Numbers</h2><p>-20, -2.5, 1-2, --2</p>' +
    '<h2 id="passes">Passes</h2><p>oxishark -2 -R tcp -T fields</p>']]);
  const rows = html.split("</li>");
  assert.ok(!rows[0].includes("<code>-2</code>"));
  assert.ok(rows[1].includes("<code>-2</code>"));
});

test("deduplicates keywords, caps per-section terms, and rejects excessive index size", () => {
  const text = Array.from({ length: 200 }, (_, i) => `tcp.f${i} tcp.f${i}`).join(" ");
  const html = topicIndex([["example.html", "Example", `<h1 id="main">Main</h1><p>${text}</p>`]]);
  assert.equal((html.match(/<code>tcp\.f\d+<\/code>/g) || []).length, 24);
  assert.throws(() => topicIndex([["example.html", "a".repeat(530000), ""]]), /exceeds 512 KiB/);
});

test("built index contains actual guide links, matches required terms, and keeps static navigation", () => {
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
  assert.deepEqual(html.match(/<script\b[^>]*>/gi), ['<script defer src="../docs-search.js">']);
  assert.ok(!/<form\b/i.test(html));
  assert.ok(html.includes('<div id="topic-search" hidden>'));
  assert.equal((html.match(/<section>/g) || []).length, docs.length + 1);
  assert.ok(html.includes("connect-src 'none'"));
  assert.ok(Buffer.byteLength(html) < 524288 + 4096);
  // The real docs builder has already validated every local target and anchor.
});

test("local search keeps matching sections, reports misses and resets on Escape", () => {
  const handlers = {};
  const controls = {
    "topic-search": { hidden: true },
    "topic-query": { value: "", addEventListener(key, fn) { handlers[key] = fn; } },
    "topic-status": {},
  };
  const group = (title, alias, ...rows) => ({
    querySelector: tag => tag === "h2" ? { textContent: title } : alias && { textContent: alias },
    items: rows.map(textContent => ({
      textContent,
      querySelectorAll: () => textContent.split(" — ")[1]?.split(", ").map(term => ({ textContent: term })) ?? [],
    })),
    querySelectorAll() { return this.items; },
  });
  const guides = [
    group("CLI", null, "Display — -Y, tcp.stream, -T", "DNS — NXDOMAIN, -t"),
    group("TCP history", "Incomplete analysis", "Limits — --time, -2"),
    group("Privacy", null, "Local files"),
  ];
  const document = {
    getElementById: id => controls[id],
    querySelectorAll: () => guides,
  };
  runInNewContext(readFileSync("web/docs-search.js", "utf8"), { document });
  assert.equal(controls["topic-search"].hidden, false);
  for (const [query, index] of [["-Y", 0], [" tcp.stream ", 0], ["nxdomain", 0],
    ["privacy", 2], ["incomplete analysis", 1]]) {
    controls["topic-query"].value = query;
    handlers.input();
    assert.deepEqual(guides.map(g => g.hidden), guides.map((_, i) => i !== index));
    assert.equal(controls["topic-status"].textContent, "1 matching guide");
    if (index === 0) assert.deepEqual(guides[0].items.map(i => i.hidden), [query === "nxdomain", query !== "nxdomain"]);
  }
  for (const [query, expected] of [[" -t ", [true, false]], ["-T", [false, true]]]) {
    controls["topic-query"].value = query;
    handlers.input();
    assert.deepEqual(guides[0].items.map(i => i.hidden), expected);
    assert.equal(guides[1].hidden, true);
  }
  controls["topic-query"].value = "-2";
  handlers.input();
  assert.deepEqual(guides.map(g => g.hidden), [true, false, true]);
  controls["topic-query"].value = ".*";
  handlers.input();
  assert.match(controls["topic-status"].textContent, /No matches/);
  assert.ok(guides.every(g => g.hidden));
  handlers.keydown({ key: "Escape", isComposing: true });
  assert.equal(controls["topic-query"].value, ".*");
  handlers.keydown({ key: "Escape", preventDefault() {} });
  assert.equal(controls["topic-query"].value, "");
  assert.ok(guides.every(g => !g.hidden && g.items.every(i => !i.hidden)));
  assert.equal(controls["topic-status"].textContent, "");
});
