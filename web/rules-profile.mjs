// Transfer only the applied ordered coloring rules, never capture rows,
// the active filter, rule counts, or any other browser settings.
import { MAX_FILTER_PROFILE_BYTES, encodeColoringProfile, stageColoringProfile } from "./profile.mjs";
import { PALETTE } from "./rules.mjs";

export function setupRulesProfile($, { snapshot, check, replace }) {
  const stamp = document.querySelector(".build[data-revision]")?.dataset;
  if (!stamp || !/^[a-f0-9]{40}$/.test(stamp.revision)) return { reset() {} };
  const engine = { version: stamp.version, revision: stamp.revision };
  const area = $("rules-profile"), input = $("rules-profile-file");
  const note = $("rules-profile-note"), preview = $("rules-profile-preview");
  const actions = $("rules-profile-confirm"), download = $("rules-profile-download");
  const apply = $("rules-profile-apply");
  let generation = 0, staged = null, active = false;
  function clear() {
    generation++;
    staged = null;
    input.value = note.textContent = "";
    preview.replaceChildren();
    actions.hidden = true;
  }
  function show(rules, mode, text) {
    staged = { mode, text };
    note.textContent = mode === "export"
      ? "Review the exact names and filters before downloading. These can identify private systems."
      : "Review the exact names and filters. Replacing removes every current coloring rule.";
    for (const rule of rules) {
      const row = document.createElement("li");
      row.textContent = (rule.on ? "On" : "Off") + " · " + PALETTE[rule.color] + " · " + rule.name + " — " + rule.filter;
      preview.append(row);
    }
    if (!rules.length) note.textContent += " This profile contains no rules.";
    download.hidden = mode !== "export";
    apply.hidden = mode !== "import";
    actions.hidden = false;
  }
  $("rules-profile-export").addEventListener("click", async () => {
    if (!active) return;
    clear();
    const id = generation;
    note.textContent = "Checking rules…";
    try {
      const { text, rules } = await encodeColoringProfile(snapshot(), engine, check);
      if (id === generation) show(rules, "export", text);
    } catch (error) {
      if (id === generation) note.textContent = error.message;
    }
  });
  $("rules-profile-import").addEventListener("click", () => {
    if (!active) return;
    clear();
    input.click();
  });
  input.addEventListener("change", async () => {
    const file = input.files[0];
    clear();
    if (!active || !file) return;
    if (file.size > MAX_FILTER_PROFILE_BYTES) {
      note.textContent = "Choose a coloring profile of at most 256 KiB.";
      return;
    }
    const id = generation;
    note.textContent = "Checking rules…";
    let text;
    try { text = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer()); }
    catch {
      if (id === generation) note.textContent = "Could not read a UTF-8 profile.";
      return;
    }
    if (id !== generation) return;
    try {
      const rules = await stageColoringProfile(text, engine, check);
      if (id === generation) show(rules, "import", text);
    } catch (error) {
      if (id === generation) note.textContent = error.message;
    }
  });
  download.addEventListener("click", () => {
    if (!active || staged?.mode !== "export") return;
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([staged.text], { type: "application/json" }));
    const url = link.href;
    link.download = "oxishark-coloring-rules.json";
    area.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    clear();
  });
  apply.addEventListener("click", () => {
    if (!active || staged?.mode !== "import") return;
    const text = staged.text;
    clear();
    // The editor queues, revalidates, and checks the source/settings epoch
    // before saving. Do not apply the detached preview itself.
    replace(text, engine);
  });
  $("rules-profile-cancel").addEventListener("click", () => {
    const target = staged?.mode === "export" ? "rules-profile-export" : "rules-profile-import";
    clear();
    $(target).focus();
  });
  return {
    reset(connected) {
      active = connected;
      clear();
      area.hidden = !connected;
    },
  };
}
