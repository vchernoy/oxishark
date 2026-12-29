// File transfer is deliberately narrower than the profile codec. A file with
// additional sections must never look as if it was applied in full.
import { TIME_FORMATS } from "./columns.mjs";
import { encodeProfile, MAX_PROFILE_BYTES, stageProfile } from "./profile.mjs";

export function setupColumnProfile($, replace) {
  // Read the deployment stamp once, never the imported file or visible label.
  const stamp = document.querySelector(".build[data-revision]")?.dataset;
  if (!stamp || !/^[a-f0-9]{40}$/.test(stamp.revision)) return { reset() {} };
  const engine = { version: stamp.version, revision: stamp.revision };
  const input = $("profile-file");
  const note = $("profile-note");
  const confirm = $("profile-confirm");
  let context, current, staged;
  let generation = 0;

  function clear() {
    generation++;
    staged = null;
    confirm.hidden = true;
    input.value = note.textContent = "";
  }

  $("profile-export").addEventListener("click", () => {
    if (!current) return;
    clear();
    let text;
    try {
      text = encodeProfile({ columns: current }, context);
    } catch (error) {
      note.textContent = error.message;
      return;
    }
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([text], { type: "application/json" }));
    link.download = "oxishark-columns.json";
    $("column-profile").append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 60000);
  });

  $("profile-import").addEventListener("click", () => {
    clear();
    input.click();
  });
  input.addEventListener("change", async () => {
    const file = input.files[0];
    clear();
    if (!current || !file) return;
    if (file.size > MAX_PROFILE_BYTES) {
      note.textContent = "Choose a profile of at most 16 KiB.";
      return;
    }
    const id = generation;
    note.textContent = "Checking profile…";
    let text;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer());
    } catch {
      if (id === generation) note.textContent = "Could not read a UTF-8 profile.";
      return;
    }
    if (id !== generation) return;
    try {
      const { sections } = stageProfile(text, context);
      if (!sections.columns || Object.keys(sections).length !== 1) throw new Error("Choose a columns-only profile.");
      staged = sections.columns;
    } catch (error) {
      note.textContent = error.message;
      return;
    }
    const fields = staged.columns?.join(", ") ?? "All fields";
    const time = TIME_FORMATS.find(f => f.value === staged.time).label;
    note.textContent = staged.summary ? "Summary with relative time. Exports use all fields and epoch time."
      : fields + " · " + time;
    confirm.hidden = false;
  });
  $("profile-cancel").addEventListener("click", () => {
    clear();
    $("profile-import").focus();
  });
  $("profile-apply").addEventListener("click", () => {
    if (!staged) return;
    const next = staged;
    clear();
    replace(next);
  });

  return {
    // A source or layout change invalidates even a read still in flight.
    reset(layout, available) {
      clear();
      context = { engine, available };
      current = layout;
      $("column-profile").hidden = !current;
    },
  };
}
