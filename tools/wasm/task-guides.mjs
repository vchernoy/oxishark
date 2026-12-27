// Read the actual static guides without scripting. Compare their command text
// to fixed argv and run only those arguments, never a shell or Markdown input.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { getExercise } from "../../web/exercises.mjs";

const dns = [
  ["4", "wwww.example.com"], ["8", "nosuchhost.example.org"], ["16", "_ldap._tcp.example.invalid"],
];
const tls = [["4", "example.com"], ["21", "www.example.org"]];
const blobs = {
  nxdomain: "ee48d95c88a813eae17eede0ade119c09e878311",
  tls: "ce1f97a6c05ab6c528db4d35be77dd9419bbafd6",
};

export async function checkTaskGuides(browser, base, root) {
  const page = await browser.newPage({ javaScriptEnabled: false });
  const external = [];
  await page.route("**/*", route => {
    const url = route.request().url();
    if (new URL(url).origin === new URL(base).origin) return route.continue();
    external.push(url);
    return route.abort();
  });
  try {
    for (const [guide, id, rows, field] of [
      ["guide-nxdomain", "nxdomain", dns, "dns.qry.name"],
      ["guide-tls-sni", "tls", tls, "tls.handshake.extensions_server_name"],
      ["guide-json", "nxdomain", dns, "dns.qry.name"],
    ]) {
      const { filename, selections } = getExercise(id);
      const { filter, frames } = selections[0];
      assert.deepEqual(frames, rows.map(([number]) => Number(number)));
      const file = "web/examples/" + filename;
      assert.equal(execFileSync("git", ["hash-object", file], { cwd: root, encoding: "utf8" }).trim(), blobs[id]);

      await page.goto(base + "docs/index.html");
      await page.locator(`a[href="${guide}.html"]`).press("Enter");
      await page.waitForURL(base + "docs/" + guide + ".html");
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
      const output = run("oxishark", ["-r", file, "-Y", filter, "-T", ...format, "-e", "frame.number", "-e", field]);
      if (json) {
        const layers = JSON.parse(output).map(packet => packet._source.layers);
        assert.deepEqual(layers, rows.map(([number, value]) => ({ "frame.number": [number], [field]: [value] })));
        assert.deepEqual(JSON.parse(await page.textContent("main code.language-json")), layers[0]);
      } else {
        const table = await page.locator("main tbody tr").evaluateAll(trs =>
          trs.map(tr => [tr.cells[0].textContent, tr.cells[tr.cells.length - 1].textContent]));
        assert.deepEqual(table, rows);
        assert.equal(output, rows.map(row => row.join(",") + "\n").join(""));
      }
      if (guide === "guide-nxdomain") {
        const log = run("oxiwatch", ["-r", file, "--rules", "crates/oxiwatch/rules/builtin.rules", "--stdout", "--log", "notice"]);
        const notices = log.split("\n").filter(line => line && !line.startsWith("#"));
        assert.deepEqual(notices.map(line => line.split("\t")[10]), ["DNS::NXDOMAIN_Storm"]);
      }
      assert.deepEqual(commands, []);
    }
    assert.deepEqual(external, []);
  } finally {
    await page.close();
  }
}
