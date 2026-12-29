// One disposable worker per local file. Only one page crosses back to the UI.
import { readEve, selectEve } from "./eve.mjs";

let rows, selected;
self.onmessage = ({ data }) => {
  if (data.bytes) {
    try {
      const result = readEve(data.bytes);
      rows = result.rows;
      const { alerts, invalid, oversized, duplicateLines } = result;
      self.postMessage({ alerts, invalid, oversized, duplicateLines, total: rows.length });
    } catch (error) {
      self.postMessage({ error: error.message });
    }
    return;
  }
  if (data.view) selected = selectEve(rows, data.view);
  const { offset, id } = data;
  self.postMessage({ id, offset, count: selected.length, page: selected.slice(offset, offset + 25).map(row => row.cells) });
};
