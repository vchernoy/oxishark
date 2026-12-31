// Row export owns only the current download job. The application supplies
// the displayed frame selection, live layout, shared request sequence and worker.
import { csvLine } from "./csv.mjs";

function planExportBatch(job, timeMode) {
  const end = Math.min(job.done + 128, job.count);
  const indices = job.ids ? job.ids.subarray(job.done, end)
    : Uint32Array.from({ length: end - job.done }, (_, i) => job.done + i);
  const previous = job.ids && timeMode === "dd"
    ? Uint32Array.from(indices, (_, i) => job.done + i ? job.ids[job.done + i - 1] + 1 : 0)
    : null;
  return { type: "rows", id: job.id, indices, previous };
}

export function setupRowExport({ $, selection, layout, nextRequestId, send }) {
  let exporting = null;

  function finish(message) {
    exporting = null;
    $("export-progress").textContent = message;
    $("cancel-export").hidden = true;
    $("export").disabled = $("filter").disabled;
  }

  function advance(rows = []) {
    const job = exporting;
    try {
      // Preserve the live layout: only the displayed frame order is snapshotted.
      const { columns, visible, timeMode } = layout();
      let text = "";
      for (const row of rows) {
        if (!row || row.length !== columns.length) throw new Error("Incomplete row");
        if (job.csv) text += csvLine(row.slice(0, visible));
        else {
          if (job.done) text += ",";
          text += JSON.stringify(Object.fromEntries(columns.slice(0, visible).map((key, i) => [key, row[i]])));
        }
        job.done++;
      }
      if (text) job.parts.push(new Blob([text]));
      if (job.done < job.count) {
        $("export-progress").textContent = `Exporting ${job.done}/${job.count}${job.note}`;
        send(planExportBatch(job, timeMode));
        return;
      }
      if (!job.csv) job.parts.push("]");
      const file = new Blob(job.parts, { type: job.csv ? "text/csv;charset=utf-8" : "application/json" });
      const link = document.createElement("a");
      link.download = job.csv ? "oxishark.csv" : "oxishark.json";
      const url = URL.createObjectURL(file);
      link.href = url;
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 30000);
      finish(`Exported ${job.count} rows${job.note}`);
    } catch (error) {
      finish(`Export failed: ${error.message}`);
    }
  }

  $("export").addEventListener("click", () => {
    const csv = $("export-format").value === "csv";
    const id = -nextRequestId(); // even cancelled replies stay out of the viewport cache
    const { count, ids, partial } = selection();
    const { columns, visible } = layout();
    // Snapshot only hits already received from the current scan.
    exporting = {
      csv, id, count, done: 0,
      ids: ids ? ids.slice(0, count) : null,
      parts: [csv ? csvLine(columns.slice(0, visible)) : "["],
      note: partial ? " (partial results at export start)" : "",
    };
    $("export").disabled = true;
    $("cancel-export").hidden = false;
    advance();
  });
  $("cancel-export").addEventListener("click", () => finish("Export cancelled"));

  return {
    receive({ id, json }) {
      if (exporting?.id === id) advance(JSON.parse(json));
    },
    fail() {
      if (exporting) finish("Export failed");
    },
    reset() {
      finish("");
    },
  };
}
