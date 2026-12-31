// Transfer only the two analysis scopes and fingerprint preference. No filter,
// rules, list contents, capture metadata, or computed results enter this file.
import { encodeProfile, MAX_PROFILE_BYTES, stageProfile } from "./profile.mjs";

export function setupWatchOptionsProfile($, { snapshot, replace }) {
  const stamp = document.querySelector(".build[data-revision]")?.dataset;
  if (!stamp || !/^[a-f0-9]{40}$/.test(stamp.revision)) return { reset() {} };
  const context = { engine: { version: stamp.version, revision: stamp.revision } };
  const area = $("watch-options-profile"), input = $("watch-options-file");
  const note = $("watch-options-note"), confirm = $("watch-options-confirm");
  const download = $("watch-options-download"), apply = $("watch-options-apply");
  let active = false, generation = 0, staged = null;
  const current = () => JSON.stringify(snapshot());

  function clear() {
    generation++;
    staged = null;
    input.value = note.textContent = "";
    confirm.hidden = true;
  }
  function show(mode, options, text, before) {
    staged = { mode, options, text, before };
    const scope = value => value === "whole" ? "whole input" : "frames matching the filter";
    note.textContent = "Connections: " + scope(options.connections) + "; Alerts: " + scope(options.alerts) +
      "; Fingerprints: " + (options.fingerprints ? "on" : "off") +
      ". The destination display filter and rules remain unchanged. Rules may require fingerprints.";
    download.hidden = mode !== "export";
    apply.hidden = mode !== "import";
    confirm.hidden = false;
  }
  function readOptions(text) {
    const { sections } = stageProfile(text, context);
    if (!sections.watchOptions || Object.keys(sections).length !== 1) throw new Error("Choose an analysis-options-only profile.");
    return sections.watchOptions;
  }
  $("watch-options-export").addEventListener("click", () => {
    if (!active) return;
    clear();
    try {
      const text = encodeProfile({ watchOptions: snapshot() }, context);
      show("export", readOptions(text), text, current());
    } catch (error) { note.textContent = error.message; }
  });
  $("watch-options-import").addEventListener("click", () => {
    if (!active) return;
    clear();
    input.click();
  });
  input.addEventListener("change", async () => {
    const file = input.files[0];
    clear();
    if (!active || !file) return;
    if (file.size > MAX_PROFILE_BYTES) {
      note.textContent = "Choose a profile of at most 16 KiB.";
      return;
    }
    const id = generation, before = current();
    note.textContent = "Checking profile…";
    try {
      const text = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer());
      if (id !== generation) return;
      if (before !== current()) return clear();
      show("import", readOptions(text), text, before);
    } catch (error) {
      if (id === generation) note.textContent = error.message;
    }
  });
  function eligible(mode) {
    if (!active || staged?.mode !== mode) return false;
    if (staged.before !== current()) { clear(); return false; }
    return true;
  }
  download.addEventListener("click", () => {
    if (!eligible("export")) return;
    const link = document.createElement("a");
    const url = URL.createObjectURL(new Blob([staged.text], { type: "application/json" }));
    link.href = url;
    link.download = "oxishark-analysis-options.json";
    area.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    clear();
  });
  apply.addEventListener("click", () => {
    if (!eligible("import")) return;
    const next = staged.options;
    clear();
    replace(next);
  });
  $("watch-options-cancel").addEventListener("click", () => {
    const target = staged?.mode === "export" ? "watch-options-export" : "watch-options-import";
    clear();
    $(target).focus();
  });
  return {
    reset(enabled) {
      active = enabled;
      clear();
      area.hidden = !enabled;
      area.open = false;
    },
  };
}
