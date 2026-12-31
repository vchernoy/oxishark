import { openOffline } from "./offline-boot.mjs";
import assert from "node:assert/strict";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

export async function checkEve(browser, base, root) {
  const signature = '<img src="https://example.invalid/"> DNS';
  const alert = severity => JSON.stringify({
    event_type: "alert", timestamp: "2026-01-01T00:00:00.000001+0000",
    src_ip: "192.0.2.1", dest_ip: "192.0.2.2", proto: "UDP", dest_port: 53,
    alert: { severity, signature, signature_id: 42, action: "allowed" },
    pcap_cnt: 7, payload: "PRIVATE",
  });
  const lines = [...Array(25).fill(alert(10)), '{"event_type":"dns"}', alert(2), '{"broken":'];
  for (const url of [base, pathToFileURL(join(root, "web/pkg/oxishark.html")).href]) {
    const page = await browser.newPage({ serviceWorkers: "block", viewport: { width: 390, height: 844 } });
    const requests = [], errors = [];
    page.on("pageerror", error => errors.push(error.message));
    try {
      await openOffline(page, url, root, requests);
      const input = (data, selector = "#eve-file") => page.setInputFiles(selector, {
        name: "renamed.jsonl", mimeType: "text/plain", buffer: Buffer.from(data),
      });
      const rows = page.locator("#eve-body tr");
      const first = rows.first().locator("td").first();
      const wait = text => page.waitForFunction(t => document.getElementById("eve-count").textContent === t, text);
      await input(lines.join("\n"), "#file");
      await wait("1–25 of 28");
      assert.match(await page.textContent("#eve-status"), /renamed.jsonl · External alerts: 26 · Other events.*: 1 · Invalid lines: 1/);
      assert.equal(await rows.count(), 25);
      assert.equal(await rows.first().locator("td").nth(5).textContent(), signature);
      assert.doesNotMatch(await page.textContent("#eve"), /PRIVATE/);
      assert.equal(await page.locator("#eve img, #eve a").count(), 0);
      assert.ok(await page.$eval("#eve", e => e.scrollWidth <= e.clientWidth && e.getBoundingClientRect().right <= innerWidth));
      await page.click("#eve-next");
      await wait("26–28 of 28");
      assert.equal(await first.textContent(), "26");
      assert.match(await rows.last().textContent(), /Invalid line/);
      await page.getByRole("button", { name: "Severity", exact: true }).press("Enter");
      await wait("1–25 of 28");
      assert.equal(await first.textContent(), "27");
      await page.selectOption("#eve-kind", "invalid");
      await wait("1–1 of 1");
      assert.equal(await first.textContent(), "28");
      await page.selectOption("#eve-kind", "other");
      await page.waitForFunction(() => document.querySelector("#eve-body td")?.textContent === "26");
      await page.fill("#eve-query", "dns");
      await page.selectOption("#eve-kind", "alert");
      await wait("1–25 of 26");
      await page.fill("#eve-query", "not a match");
      await page.press("#eve-query", "Enter");
      await wait("No matching lines");
      await page.fill("#eve-query", "dns");
      await page.press("#eve-query", "Enter");
      await wait("1–25 of 26");
      assert.equal(await first.textContent(), "27");
      const large = alert(1).replace("DNS", "PRIVATE").padEnd(65537);
      await input([alert(2), large, "{broken", alert(3), large].join("\n"));
      await wait("1–5 of 5");
      assert.match(await page.textContent("#eve-status"), /External alerts: 2 .*Invalid lines: 3 \(2 over 64 KiB\).*Incomplete results/);
      assert.doesNotMatch(await page.textContent("#eve"), /PRIVATE/);
      await page.selectOption("#eve-kind", "invalid");
      await wait("1–3 of 3");
      assert.deepEqual(await rows.locator("td:first-child").allTextContents(), ["2", "3", "5"]);
      assert.match(await rows.first().textContent(), /over 64 KiB/);
      await page.selectOption("#eve-kind", "alert");
      await wait("1–2 of 2");
      assert.deepEqual(await rows.locator("td:first-child").allTextContents(), ["1", "4"]);
      const duplicate = '{"event_type":"alert","alert":{},"metadata":{"PRIVATE":1,"PRIVATE":2}}';
      await input([alert(1), duplicate, "{broken", large, alert(2)].join("\n"));
      await wait("1–5 of 5");
      assert.match(await page.textContent("#eve-status"), /External alerts: 2 .*Invalid lines: 3 \(1 over 64 KiB, 1 with duplicate keys\)/);
      await page.selectOption("#eve-kind", "invalid");
      await wait("1–3 of 3");
      await page.fill("#eve-query", "duplicate key");
      await page.press("#eve-query", "Enter");
      await wait("1–1 of 1");
      assert.equal(await first.textContent(), "2");
      assert.equal(await rows.first().locator("td").nth(1).textContent(), "Invalid line (duplicate key)");
      assert.doesNotMatch(await page.textContent("#eve"), /PRIVATE/);

      await input(large);
      await page.waitForFunction(() => document.querySelector("#eve-body td")?.textContent === "1");
      await wait("1–1 of 1");
      assert.doesNotMatch(await page.textContent("#eve-status"), /duplicate keys/);
      assert.match(await page.textContent("#eve-status"), /External alerts: 0 .*Invalid lines: 1 .*Incomplete results/);
      assert.match(await rows.first().textContent(), /over 64 KiB/);
      await input("x\n".repeat(20001));
      await page.waitForFunction(() => document.getElementById("eve-status").textContent.includes("20,000 lines"));
      assert.equal(await rows.count(), 0);
      assert.ok(await page.isHidden("#eve-result"));
      await input(alert(1));
      await wait("1–1 of 1");
      assert.equal(await page.inputValue("#eve-query"), "");
      assert.doesNotMatch(await page.textContent("#eve-status"), /over 64 KiB|Incomplete/);
      // Native event metadata, not arbitrary nested alert objects. Check the
      // actual worker projection, numeric status sort, search and privacy on
      // both hosted and standalone views using the same local JSON Lines.
      await input([
        JSON.stringify({ event_type: "http", http: { http_method: "GET", status: 503, protocol: "HTTP/1.1", url: "PRIVATE_URL" } }),
        JSON.stringify({ event_type: "tls", tls: { version: "TLS 1.3", sni: "PRIVATE_SNI" } }),
        JSON.stringify({ event_type: "http", http: { http_method: "POST", status: 204, protocol: "HTTP/2" } }),
        JSON.stringify({ event_type: "alert", alert: { severity: 1 }, http: { status: 100 }, tls: { version: "PRIVATE_WRONG_TYPE" } }),
        '{"event_type":"http","http":{"status":"PRIVATE_INVALID"}}',
        '{"event_type":"dns"}',
      ].join("\n"));
      await wait("1–6 of 6");
      assert.match(await page.textContent("#eve-status"), /External alerts: 1 .*Other events: 4 .*Invalid lines: 1/);
      const details = () => rows.evaluateAll(rs => rs.map(r => Array.from(r.cells).slice(15, 19).map(c => c.textContent)));
      assert.deepEqual(await details(), [
        ["GET", "503", "HTTP/1.1", "—"], ["—", "—", "—", "TLS 1.3"], ["POST", "204", "HTTP/2", "—"],
        ["—", "—", "—", "—"], ["—", "—", "—", "—"], ["—", "—", "—", "—"],
      ]);
      const statusHeading = page.getByRole("button", { name: "HTTP status", exact: true });
      const waitOrder = order => page.waitForFunction(want =>
        Array.from(document.querySelectorAll("#eve-body tr td:first-child"), c => c.textContent).join(",") === want, order);
      const sortState = () => statusHeading.evaluate(button => button.parentElement.getAttribute("aria-sort"));
      assert.equal(await sortState(), null);
      await statusHeading.press("Enter");
      await waitOrder("3,1,2,4,5,6");
      assert.equal(await sortState(), "ascending");
      // The exact accessible name must still work after the CSS arrow appears.
      await statusHeading.press("Enter");
      await waitOrder("1,3,2,4,5,6");
      assert.equal(await sortState(), "descending");
      await page.fill("#eve-query", "tls 1.3");
      await page.selectOption("#eve-kind", "other");
      await wait("1–1 of 1");
      assert.equal(await first.textContent(), "2");
      await page.fill("#eve-query", "PRIVATE");
      await page.press("#eve-query", "Enter");
      await wait("No matching lines");
      assert.doesNotMatch(await page.textContent("#eve"), /PRIVATE_(URL|SNI|WRONG_TYPE|INVALID)/);
      assert.equal(await page.locator("#eve img, #eve a").count(), 0);
      // Synthetic DNS v2/v3 records, preserving multiple queries and log direction.
      await input([
        JSON.stringify({ event_type: "dns", dns: { type: "query", rrtype: "A", rrname: "PRIVATE_QUERY" } }),
        JSON.stringify({ event_type: "dns", src_ip: "192.0.2.10", dest_ip: "192.0.2.53",
          dns: { version: 2, type: "answer", rrtype: "AAAA", rcode: "NXDOMAIN" } }),
        JSON.stringify({ event_type: "dns", dns: { version: 3, type: "request", rcode: "NOERROR",
          queries: [{ rrtype: "MX", rrname: "PRIVATE_NAME" }, { rrtype: "A" }, { rrtype: "MX" }] } }),
        JSON.stringify({ event_type: "dns", src_ip: "192.0.2.53", dest_ip: "192.0.2.10",
          dns: { version: 3, type: "response", rcode: "NXDOMAIN", queries: [{ rrtype: "AAAA" }],
            answers: [{ rdata: "PRIVATE_ANSWER" }] } }),
        '{"event_type":"dns","dns":{"version":3,"type":"response"}}',
        '{"event_type":"dns","dns":{"version":3,"queries":"PRIVATE_INVALID"}}',
        '{"event_type":"alert","alert":{},"dns":{"type":"PRIVATE_WRONG_TYPE"}}',
      ].join("\n"));
      await wait("1–7 of 7");
      assert.match(await page.textContent("#eve-status"), /External alerts: 1 .*Other events: 5 .*Invalid lines: 1/);
      const dnsDetails = () => rows.evaluateAll(rs => rs.map(r => Array.from(r.cells).slice(19, 22).map(c => c.textContent)));
      assert.deepEqual(await dnsDetails(), [
        ["query", "A", "—"], ["answer", "AAAA", "NXDOMAIN"], ["request", "MX, A, MX", "NOERROR"],
        ["response", "AAAA", "NXDOMAIN"], ["response", "—", "—"], ["—", "—", "—"], ["—", "—", "—"],
      ]);
      assert.deepEqual(await rows.evaluateAll(rs => [rs[1], rs[3]].map(r => [r.cells[9].textContent, r.cells[11].textContent])),
        [["192.0.2.10", "192.0.2.53"], ["192.0.2.53", "192.0.2.10"]]);
      const rcode = page.getByRole("button", { name: "DNS RCODE", exact: true });
      await rcode.press("Enter");
      await waitOrder("3,2,4,1,5,6,7");
      assert.equal(await rcode.evaluate(button => button.parentElement.getAttribute("aria-sort")), "ascending");
      await rcode.press("Enter");
      await waitOrder("2,4,3,1,5,6,7");
      assert.equal(await rcode.evaluate(button => button.parentElement.getAttribute("aria-sort")), "descending");
      await page.fill("#eve-query", "mx, a, mx");
      await page.selectOption("#eve-kind", "other");
      await wait("1–1 of 1");
      assert.equal(await first.textContent(), "3");
      await page.fill("#eve-query", "PRIVATE");
      await page.press("#eve-query", "Enter");
      await wait("No matching lines");
      assert.doesNotMatch(await page.textContent("#eve"), /PRIVATE_/);
      assert.ok(await page.$eval("#eve", e => e.scrollWidth <= e.clientWidth && e.getBoundingClientRect().right <= innerWidth));
      // Directional flow totals keep their exact uint64 values, including
      // adjacent integers above the safe-number boundary. No nested alert
      // flow fields or rounded/out-of-range integers are projected.
      await input([
        '{"event_type":"flow","src_ip":"192.0.2.1","dest_ip":"192.0.2.2","flow":{"state":"closed","reason":"timeout","pkts_toserver":2,"pkts_toclient":0,"bytes_toserver":4294967296,"bytes_toclient":0,"bypassed":{"bytes_toserver":12345},"extra":"PRIVATE_FLOW"}}',
        '{"event_type":"flow","flow":{"state":"established","reason":"shutdown","pkts_toserver":10,"pkts_toclient":3,"bytes_toserver":9007199254740991,"bytes_toclient":100}}',
        '{"event_type":"flow","flow":{"pkts_toserver":2,"bytes_toserver":0}}',
        '{"event_type":"flow","flow":{"bytes_toserver":9007199254740993}}',
        '{"event_type":"alert","alert":{},"flow":{"state":"PRIVATE_WRONG_TYPE"}}',
        '{"event_type":"flow"}',
        '{"event_type":"flow","flow":{"bytes_toserver":9007199254740991.1}}',
        '{"event_type":"flow","flow":{"bytes_toserver":9007199254740992}}',
        '{"event_type":"flow","flow":{"bytes_toserver":18446744073709551615,"bytes_toclient":18446744073709551614}}',
        '{"event_type":"flow","flow":{"bytes_toserver":18446744073709551616}}',
      ].join("\n"));
      await wait("1–10 of 10");
      assert.match(await page.textContent("#eve-status"), /External alerts: 1 .*Other events: 7 .*Invalid lines: 2/);
      const flowDetails = () => rows.evaluateAll(rs => rs.map(r => Array.from(r.cells).slice(22, 28).map(c => c.textContent)));
      assert.deepEqual(await flowDetails(), [
        ["closed", "timeout", "2", "0", "4294967296", "0"],
        ["established", "shutdown", "10", "3", "9007199254740991", "100"],
        ["—", "—", "2", "—", "0", "—"],
        ["—", "—", "—", "—", "9007199254740993", "—"],
        ...Array.from({ length: 3 }, () => Array(6).fill("—")),
        ["—", "—", "—", "—", "9007199254740992", "—"],
        ["—", "—", "—", "—", "18446744073709551615", "18446744073709551614"],
        Array(6).fill("—"),
      ]);
      const totals = page.getByRole("button", { name: "Bytes to server", exact: true });
      await totals.press("Enter");
      await waitOrder("3,1,2,8,4,9,5,6,7,10");
      assert.equal(await totals.evaluate(button => button.parentElement.getAttribute("aria-sort")), "ascending");
      await totals.press("Enter");
      await waitOrder("9,4,8,2,1,3,5,6,7,10");
      assert.equal(await totals.evaluate(button => button.parentElement.getAttribute("aria-sort")), "descending");
      await page.fill("#eve-query", "shutdown");
      await page.selectOption("#eve-kind", "other");
      await wait("1–1 of 1");
      assert.equal(await first.textContent(), "2");
      await page.fill("#eve-query", "9007199254740993");
      await page.press("#eve-query", "Enter");
      await waitOrder("4");
      await page.fill("#eve-query", "18446744073709551615");
      await page.press("#eve-query", "Enter");
      await waitOrder("9");
      await page.selectOption("#eve-kind", "invalid");
      await page.fill("#eve-query", "");
      await page.press("#eve-query", "Enter");
      await wait("1–2 of 2");
      await waitOrder("7,10");
      assert.equal(await rows.first().locator("td").nth(1).textContent(), "Invalid line");
      await page.selectOption("#eve-kind", "");
      await page.fill("#eve-query", "PRIVATE");
      await page.press("#eve-query", "Enter");
      await wait("No matching lines");
      assert.doesNotMatch(await page.textContent("#eve"), /PRIVATE_|18446744073709551616/);
      assert.ok(await page.$eval("#eve", e => e.scrollWidth <= e.clientWidth && e.getBoundingClientRect().right <= innerWidth));
      // Native anomaly records stay in Other events, without private
      // packet bytes, invented signatures or rounded numeric event codes.
      await input([
        '{"event_type":"anomaly","anomaly":{"type":"decode","event":"decoder.example"},"packethdr":"PRIVATE_HEADER","pcap_cnt":7654321}',
        '{"event_type":"anomaly","anomaly":{"type":"applayer","event":"EXAMPLE_APP","layer":"proto_parser","app_proto":"http"}}',
        '{"event_type":"anomaly","anomaly":{"type":"unknown","code":10}}',
        '{"event_type":"anomaly","anomaly":{"type":"unknown","code":2}}',
        '{"event_type":"anomaly","anomaly":{"type":"unknown","code":0}}',
        '{"event_type":"anomaly","anomaly":{"code":1.0000000000000001}}',
        '{"event_type":"alert","alert":{},"anomaly":{"type":"PRIVATE_WRONG_TYPE"}}',
        '{"event_type":"anomaly"}',
      ].join("\n"));
      await wait("1–8 of 8");
      assert.match(await page.textContent("#eve-status"), /External alerts: 1 .*Other events: 6 .*Invalid lines: 1/);
      const anomalyDetails = () => rows.evaluateAll(rs => rs.map(r => Array.from(r.cells).slice(28).map(c => c.textContent)));
      assert.deepEqual(await anomalyDetails(), [
        ["decode", "decoder.example", "—", "—", "—"],
        ["applayer", "EXAMPLE_APP", "proto_parser", "http", "—"],
        ["unknown", "—", "—", "—", "10"],
        ["unknown", "—", "—", "—", "2"],
        ["unknown", "—", "—", "—", "0"],
        ...Array.from({ length: 3 }, () => Array(5).fill("—")),
      ]);
      assert.deepEqual(await rows.first().locator("td").allTextContents().then(cells => cells.slice(3, 8)),
        ["—", "—", "—", "—", "—"]);
      const anomalyCode = page.getByRole("button", { name: "Anomaly code", exact: true });
      await anomalyCode.press("Enter");
      await waitOrder("5,4,3,1,2,6,7,8");
      assert.equal(await anomalyCode.evaluate(button => button.parentElement.getAttribute("aria-sort")), "ascending");
      await anomalyCode.press("Enter");
      await waitOrder("3,4,5,1,2,6,7,8");
      assert.equal(await anomalyCode.evaluate(button => button.parentElement.getAttribute("aria-sort")), "descending");
      await page.fill("#eve-query", "proto_parser");
      await page.selectOption("#eve-kind", "other");
      await wait("1–1 of 1");
      await waitOrder("2");
      await page.selectOption("#eve-kind", "alert");
      await wait("No matching lines");
      await page.fill("#eve-query", "");
      await page.selectOption("#eve-kind", "invalid");
      await wait("1–1 of 1");
      await waitOrder("6");
      assert.equal(await rows.first().locator("td").nth(1).textContent(), "Invalid line");
      await page.selectOption("#eve-kind", "");
      await page.fill("#eve-query", "PRIVATE");
      await page.press("#eve-query", "Enter");
      await wait("No matching lines");
      assert.doesNotMatch(await page.textContent("#eve"), /PRIVATE_|7654321/);
      assert.ok(await page.$eval("#eve", e => e.scrollWidth <= e.clientWidth && e.getBoundingClientRect().right <= innerWidth));
      await page.keyboard.press("Escape");
      await page.waitForSelector("#eve", { state: "hidden" });
      await page.waitForSelector("#eve-body tr", { state: "detached" });

      // Opening external alerts over a capture must not change the capture.
      await page.click('[data-example="nxdomain.pcap"]');
      await page.waitForSelector("#rows .r");
      await page.click("#open-more");
      await input(alert(1), "#file");
      await wait("1–1 of 1");
      await page.click("#eve-close");
      await page.click("#open-more");
      await page.waitForSelector("#rows .r");
      assert.match(await page.textContent("#displayed"), /^16 of 16/);
      assert.deepEqual(errors, []);
      assert.deepEqual(requests, []);
      console.log("[eve] " + (url === base ? "hosted" : "standalone") + ": HTTP/TLS, DNS v2/v3, exact uint64 flow counters and anomaly metadata, stable keyboard sorting, offline and capture isolation");
    } finally {
      await page.close();
    }
  }
}
