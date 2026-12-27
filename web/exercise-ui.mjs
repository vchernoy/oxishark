import { exerciseFromSearch, getExercise } from "./exercises.mjs";
import { buildPacketCommand } from "./packet-command.mjs";

// History selects a question, never a file. Only an explicit action may start
// the built-in sample, even when returning to a previous question with Back.
export function setupExercises({ $, start, active, apply }) {
  const panel = $("exercise");
  const offline = location.protocol === "file:";
  let sample = null;
  let ready = false;
  let command = null;

  function route() {
    // A file URL may only change its fragment without a reload.
    return exerciseFromSearch(offline ? location.hash.replace(/^#/, "?") : location.search);
  }

  function button(label, action) {
    const el = document.createElement("button");
    el.textContent = label;
    el.addEventListener("click", action);
    return el;
  }

  function render() {
    const lesson = route();
    panel.hidden = !lesson;
    $("exercise-actions").replaceChildren();
    $("exercise-answer").replaceChildren();
    $("exercise-hint").open = $("exercise-solution").open = false;
    $("exercise-solution").hidden = true;
    $("exercise-command").hidden = true;
    if (!lesson) return;
    panel.open = true;
    $("exercise-title").textContent = "Exercise · " + lesson.title;
    $("exercise-question").textContent = lesson.question;
    $("exercise-tip").textContent = lesson.hint;
    if (sample !== lesson || !ready) {
      const open = button("Start " + lesson.title, () => {
        if (active() && !window.confirm("Replace the current capture with " + lesson.filename + "?")) return;
        start(lesson);
      });
      open.disabled = sample === lesson;
      $("exercise-actions").append(open);
      return;
    }
    $("exercise-solution").hidden = false;
    showCommand();
    $("exercise-answer").append(lesson.explanation);
    for (const { label, filter, frames } of lesson.selections) {
      $("exercise-actions").append(button("Apply · " + label, () => apply(filter)));
      const row = document.createElement("div");
      row.append(label + " ");
      for (const frame of frames) {
        row.append(button("Frame " + frame, () => {
          panel.open = false;
          apply("frame.number == " + frame, frame);
        }));
      }
      $("exercise-answer").append(row);
    }
  }

  function clearCommand() {
    command = null;
    $("exercise-command").hidden = true;
  }

  // Use the worker-confirmed selection. The command prints only frame IDs,
  // independent of the user's Summary or custom table layout.
  function scanned(filter, fields) {
    if (!sample) return;
    clearCommand();
    if (!ready || !sample.selections.some(s => s.filter === filter)) return;
    const result = buildPacketCommand({
      scope: "packets", complete: true, layout: "custom", columns: ["frame.number"],
      availableFields: fields, appliedFilter: filter, time: "raw", output: "tsv",
      shell: "posix", cli: "oxishark",
    });
    if (!result.ok) return;
    command = result.command;
    showCommand();
  }

  function showCommand() {
    if (!command || sample !== route()) return;
    $("exercise-cli").textContent = command;
    $("exercise-file").textContent = sample.filename;
    $("exercise-command").hidden = false;
  }

  function dismiss() {
    if (route()) history.replaceState(null, "", location.href.split(offline ? "#" : "?")[0]);
    panel.hidden = true;
  }

  $("exercise-dismiss").addEventListener("click", () => {
    dismiss();
    (active() ? $("open-more") : $("pick")).focus();
  });
  for (const btn of document.querySelectorAll("button[data-example]")) {
    const lesson = getExercise(btn.dataset.example.replace(/\.pcap$/, ""));
    if (!lesson) continue;
    const link = document.createElement("a");
    link.href = (offline ? "#" : "?") + "exercise=" + lesson.id;
    link.textContent = lesson.title;
    link.addEventListener("click", ev => {
      if (ev.button || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey) return;
      ev.preventDefault();
      if (route() !== lesson) history.pushState(null, "", link.href);
      if (document.body.classList.contains("choosing")) $("open-more").click();
      render();
      $("exercise-title").focus();
    });
    $("exercise-links").append(link);
  }
  window.addEventListener("popstate", render);
  if (offline) window.addEventListener("hashchange", render);
  render();

  return {
    loading(lesson) {
      sample = lesson;
      command = null;
      ready = false;
      if (!lesson) dismiss();
      else render();
    },
    opened() {
      if (!sample) return;
      ready = true;
      render();
      if (sample === route()) $("exercise-actions").firstElementChild.focus();
    },
    scanned,
    clearCommand,
  };
}
