import assert from "node:assert/strict";
import { test } from "node:test";
import { logPages } from "../../web/log-pages.mjs";

// Supply only the schema and line numbers normally provided by inspect_logs.
// The worker reads the actual cells from the original bytes.
function pages(...files) {
  const buffers = files.map(rows => Buffer.from(["#header", ...rows].join("\r\n")));
  const columns = [["ts", "time", true], ["custom", "string", false], ["n", "count", true], ["duration", "interval", true]];
  return logPages(Buffer.concat(buffers), buffers.map(b => b.length), () =>
    JSON.stringify(files.map(rows => ({ columns, lines: rows.map((_, i) => i + 2) }))));
}

test("order plain decimals precisely and keep equal keys in file order", () => {
  const values = ["-", "12", "-2", "0.0", "-0", "0.10", "0.1000", "-2.001", "unknown", "0.09"];
  const logs = pages(values.map((v, i) => `${i}.0\titem${i}\t${9007199254740993n - BigInt(i)}\t${v}`));
  const cells = (sort, direction) => logs.page({ index: 0, offset: 0, sort, direction }).rows.map(r => r[4]);
  assert.deepEqual(cells(3, 1), ["-", "-2.001", "-2", "0.0", "-0", "0.09", "0.10", "0.1000", "12", "unknown"]);
  assert.deepEqual(cells(3, -1), ["unknown", "12", "0.10", "0.1000", "0.09", "0.0", "-0", "-2", "-2.001", "-"]);
  assert.deepEqual(cells(2, 1), values.slice().reverse());
  assert.deepEqual(cells(-1, 1), values);
});

test("sort before paging and invalidate the view on every selection change", () => {
  const rows = Array.from({ length: 52 }, (_, i) => `1700000000.${String(51 - i).padStart(9, "0")}\trow${i}\t${i % 2}\t-`);
  const logs = pages(rows, ["1.0\tother\t0\t-"]);
  const page = options => logs.page({ index: 0, offset: 0, sort: 0, query: "0", field: 2, ...options });
  const first = page({});
  assert.equal(first.count, 26);
  assert.equal(first.rows.length, 25);
  assert.deepEqual(first.rows[0], [52, "1700000000.000000001", "row50", "0", "-"]);
  assert.deepEqual(page({ offset: 25 }).rows, [[2, "1700000000.000000051", "row0", "0", "-"]]);
  assert.equal(page({ direction: -1 }).rows[0][0], 2);
  assert.equal(page({ direction: -1, sort: 1 }).rows[0][0], 52);
  assert.equal(page({ query: "1" }).rows[0][0], 53);
  assert.equal(page({ query: "1", field: 1 }).count, 15);
  assert.equal(page({ field: 1 }).count, 6);
  assert.equal(page({ index: 1, field: 1 }).count, 0);
  assert.deepEqual(page({ index: 1 }).rows, [[2, "1.0", "other", "0", "-"]]);
  assert.deepEqual(page({}), first);
});
