// Read the actual static guides without scripting. Compare their command text
// to fixed argv and run only those arguments, never a shell or Markdown input.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { getExercise } from "../../web/exercises.mjs";

const dnsEvidence = [
  ["4", "3", "10.0.0.5", "wwww.example.com"],
  ["8", "7", "10.0.0.5", "nosuchhost.example.org"],
  ["16", "15", "10.0.0.5", "_ldap._tcp.example.invalid"],
];
const dns = dnsEvidence.map(([reply, , , name]) => [reply, name]);
const tls = [["4", "example.com"], ["21", "www.example.org"]];
const guides = [
  ["guide-nxdomain", "nxdomain", dns, "dns.qry.name"],
  ["guide-tls-sni", "tls", tls, "tls.handshake.extensions_server_name"],
  ["guide-json", "nxdomain", dns, "dns.qry.name"],
];
const blobs = {
  nxdomain: "ee48d95c88a813eae17eede0ade119c09e878311",
  tls: "ce1f97a6c05ab6c528db4d35be77dd9419bbafd6",
};

// A document may offer the same lesson in more than one intended place.
// Check the complete named set and hrefs; navigate through the primary link.
const exerciseLinks = {
  index: { primary: "Open the DNS errors exercise", additional: ["a guided DNS errors exercise"] },
  wasm: { primary: "Try DNS errors" },
  "guide-nxdomain": { primary: "Open the built-in DNS errors exercise" },
  "guide-tls-sni": { primary: "Open the TLS handshake exercise" },
  "guide-json": { primary: "Preview the selection in the DNS errors exercise" },
};

async function checkExerciseLinks(page, doc, id) {
  const { primary, additional = [] } = exerciseLinks[doc];
  const href = "../index.html?exercise=" + id;
  const main = page.locator("main");
  assert.equal(await main.locator(`a[href="${href}"]`).count(), 1 + additional.length, doc);
  for (const name of [primary, ...additional]) {
    const link = main.getByRole("link", { name, exact: true });
    assert.equal(await link.count(), 1, `${doc}: ${name}`);
    assert.equal(await link.getAttribute("href"), href, `${doc}: ${name}`);
  }
  return main.getByRole("link", { name: primary, exact: true });
}

// Follow the generated link with a fresh profile. The sample must already
// be bundled, even when the docs and analyzer run on localhost.
async function visitExercise(browser, base, doc, id, expected, inspect) {
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", e => errors.push(e.message));
  page.on("request", request => {
    const url = new URL(request.url());
    if (url.origin !== new URL(base).origin || url.pathname.endsWith(".pcap")) errors.push(url.href);
  });
  const frames = expected => page.waitForFunction(want => {
    const rows = document.querySelectorAll("#rows .r");
    return rows.length === want.length && want.every((id, i) => rows[i].firstChild.textContent === String(id));
  }, expected);
  try {
    const lesson = getExercise(id);
    await page.goto(base + "docs/" + doc + ".html");
    const start = "Start " + lesson.title;
    const apply = "Apply · " + lesson.selections[0].label;
    const instructions = await page.textContent("main");
    assert.ok(instructions.includes(start) && instructions.includes(apply), doc);
    await (await checkExerciseLinks(page, doc, id)).press("Enter");
    await page.waitForURL(base + "index.html?exercise=" + id);
    assert.equal(await page.locator("body.viewer").count(), 0);
    await page.getByRole("button", { name: start, exact: true }).press("Enter");
    await page.getByRole("button", { name: apply, exact: true }).press("Enter");
    await frames(expected.map(([number]) => number));
    assert.equal(await page.textContent("#capture-name"), lesson.filename);
    await inspect(page, frames);
    assert.deepEqual(errors, []);
  } finally {
    await page.close();
  }
}

function checkDnsThresholds(text) {
  assert.match(text, /built-in rule requires more than 2 distinct names in 60 seconds/i);
  assert.match(text, /example rule requires more than 20 distinct names in 60 seconds/i);
}

async function checkDnsVisit(browser, base, root) {
  await visitExercise(browser, base, "index", "nxdomain", dns, async (page, frames) => {
    await page.locator("#exercise-solution > summary").press("Enter");
    await page.waitForSelector("#exercise-cli");
    assert.equal(await page.textContent("#exercise-file"), "nxdomain.pcap");
    checkDnsThresholds(await page.textContent("#exercise-answer"));

    // Execute only fixed arguments. Never run shell text from the page.
    const args = ["-Y", "dns.flags.rcode == 3 && dns.flags.response == 1", "-T", "fields",
      "-E", "header=y", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=|",
      "-E", "quote=n", "-e", "frame.number"];
    assert.equal(await page.textContent("#exercise-cli"),
      ["oxishark", "-r", "CAPTURE.pcap", ...args].map(arg => `'${arg}'`).join(" "));
    const output = execFileSync(join(root, "target/release/oxishark"),
      ["-r", "web/examples/nxdomain.pcap", ...args], { cwd: root, encoding: "utf8" });
    assert.deepEqual(output.trimEnd().split(/\r?\n/), ["frame.number", "4", "8", "16"]);

    await page.locator("#exercise-solution > summary").press("Enter");
    await page.click("#clear-filter");
    await page.waitForFunction(() => document.querySelector("#displayed").textContent === "16 of 16 displayed");
    await page.click("#tab-alerts");
    await page.waitForSelector("#alert-library");
    assert.equal(await page.inputValue("#stats-scope-choice"), "whole");
    assert.match(await page.textContent("#alert-library > summary"), /3 built-in, 0 example/);
    assert.equal(await page.inputValue("#alert-custom"), "");
    const notices = page.locator("#stats-table tbody tr");
    assert.deepEqual(await notices.locator("td:nth-child(2)").allTextContents(), ["DNS::NXDOMAIN_Storm"]);
    await notices.press("Enter");
    await frames([3, 4, 7, 8, 15, 16]);

    // The two rules share a name. Enabling the example does not replace the built-in.
    await page.click("#tab-alerts");
    await page.locator("#alert-library > summary").press("Enter");
    const builtin = page.getByRole("checkbox", { name: "built-in / DNS::NXDOMAIN_Storm", exact: true });
    const example = page.getByRole("checkbox", { name: "example / DNS::NXDOMAIN_Storm", exact: true });
    for (const [box, threshold] of [[builtin, "2"], [example, "20"]]) {
      const rule = page.locator("#alert-rules .rule").filter({ has: box });
      const definition = (await rule.locator("pre").textContent()).replace(/\s+/g, " ");
      assert.ok(definition.includes(`count distinct query above ${threshold} window 60s`));
    }
    await example.check();
    await page.waitForSelector("#alert-results");
    assert.deepEqual(await notices.locator("td:nth-child(2)").allTextContents(), ["DNS::NXDOMAIN_Storm"]);
    await builtin.uncheck();
    await page.waitForSelector("#alert-results");
    assert.equal(await builtin.isChecked(), false);
    assert.equal(await example.isChecked(), true);
    assert.equal(await page.inputValue("#stats-scope-choice"), "whole");
    assert.match(await page.textContent("#stats-note"), /^No alerts\./);
    assert.equal(await notices.count(), 0);
  });
}

export async function checkTaskGuides(browser, base, root) {
  await checkDnsVisit(browser, base, root);
  for (const [guide, id, rows, field] of guides) {
    await visitExercise(browser, base, guide, id, rows, async page => {
      const viewport = page.locator("#viewport");
      for (const [index, [number, value]] of rows.entries()) {
        await viewport.press(index === 0 ? "Enter" : "ArrowDown");
        await page.waitForFunction(n => document.querySelector("#fields code")?.textContent === n, number);
        const values = await page.locator("#fields div").evaluateAll((lines, field) =>
          lines.filter(line => line.querySelector("button").textContent === field)
            .map(line => line.querySelector("code").textContent), field);
        assert.deepEqual(values, [value], `${guide} frame ${number}`);
      }
    });
  }
  const page = await browser.newPage({ javaScriptEnabled: false });
  const external = [];
  await page.route("**/*", route => {
    const url = route.request().url();
    if (new URL(url).origin === new URL(base).origin) return route.continue();
    external.push(url);
    return route.abort();
  });
  try {
    for (const doc of ["index", "wasm"]) {
      await page.goto(base + "docs/" + doc + ".html");
      await checkExerciseLinks(page, doc, "nxdomain");
      if (doc === "index") assert.equal(await page.locator('main a[href="../examples/nxdomain.pcap"]').count(), 1);
    }
    for (const [guide, id, rows, field] of guides) {
      const { filename, selections } = getExercise(id);
      const { filter, frames } = selections[0];
      assert.deepEqual(frames, rows.map(([number]) => Number(number)));
      const file = "web/examples/" + filename;
      assert.equal(execFileSync("git", ["hash-object", file], { cwd: root, encoding: "utf8" }).trim(), blobs[id]);

      await page.goto(base + "docs/index.html");
      await page.locator(`a[href="${guide}.html"]`).press("Enter");
      await page.waitForURL(base + "docs/" + guide + ".html");
      await checkExerciseLinks(page, guide, id);
      const link = page.locator(`main a[href="../examples/${filename}"]`);
      const [download] = await Promise.all([page.waitForEvent("download"), link.press("Enter")]);
      assert.deepEqual(readFileSync(await download.path()), readFileSync(join(root, file)));
      await download.delete();

      const commands = (await page.locator("main pre code.language-sh").allTextContents()).map(s => s.trim());
      const run = (program, args) => {
        const printed = [program, ...args].map(arg => arg.includes(" ") ? `'${arg}'` : arg).join(" ");
        assert.equal(commands.shift(), printed, guide);
        return execFileSync(join(root, "target/release", program), args, { cwd: root, encoding: "utf8" });
      };
      const json = guide === "guide-json";
      const format = json ? ["json"] : ["fields", "-E", "separator=,"];
      const evidence = guide === "guide-nxdomain" ? ["-e", "dns.response_to", "-e", "ip.dst"] : [];
      const output = run("oxishark", ["-r", file, "-Y", filter, "-T", ...format,
        "-e", "frame.number", ...evidence, "-e", field]);
      if (guide === "guide-tls-sni") {
        const alpn = "tls.handshake.extensions_alpn_str";
        const protocols = run("oxishark", ["-r", file, "-Y", alpn, "-T", "fields", "-E", "separator=,",
          "-e", "frame.number", "-e", "tcp.srcport", "-e", "tcp.dstport", "-e", alpn]);
        const expected = "4,42070,443,h2\n6,443,42070,h2\n21,42082,443,http/1.1\n";
        assert.equal(protocols, expected);
        assert.equal(await page.textContent("main code.language-text"), expected);
      }
      if (json) {
        const layers = JSON.parse(output).map(packet => packet._source.layers);
        assert.deepEqual(layers, rows.map(([number, value]) => ({ "frame.number": [number], [field]: [value] })));
        assert.deepEqual(JSON.parse(await page.textContent("main code.language-json")), layers[0]);
      } else {
        const table = await page.locator("main tbody tr").evaluateAll(trs =>
          trs.map(tr => Array.from(tr.cells, cell => cell.textContent)));
        const expected = guide === "guide-nxdomain" ? dnsEvidence : rows;
        assert.deepEqual(table, expected);
        assert.equal(output, expected.map(row => row.join(",") + "\n").join(""));
      }
      if (guide === "guide-nxdomain") {
        checkDnsThresholds((await page.textContent("main")).replace(/\s+/g, " "));
        for (const [rules, want] of [["builtin", ["DNS::NXDOMAIN_Storm"]], ["examples", []]]) {
          const log = run("oxiwatch", ["-r", file, "--rules", `crates/oxiwatch/rules/${rules}.rules`, "--stdout", "--log", "notice"]);
          const notices = log.split(/\r?\n/).filter(line => line && !line.startsWith("#"));
          assert.deepEqual(notices.map(line => line.split("\t")[10]), want, rules);
        }
      }
      assert.deepEqual(commands, []);
    }
    assert.deepEqual(external, []);
  } finally {
    await page.close();
  }
}
