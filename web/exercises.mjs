// Built-in exercises only. The capture name is derived from a checked catalog ID;
// neither URL parameters nor caller-provided filter/path text reach the exercise.
import catalog from "./exercises.json" with { type: "json" };

const exercises = new Map(Object.entries(catalog).map(([id, lesson]) => [
  id, Object.freeze({
    ...lesson,
    id,
    filename: id + ".pcap",
    selections: Object.freeze(lesson.selections.map(selection => Object.freeze({
      ...selection, frames: Object.freeze([...selection.frames]),
    }))),
  }),
]));

export function getExercise(id) {
  return typeof id === "string" ? exercises.get(id) ?? null : null;
}

// Only the canonical single-parameter shape is accepted. Navigation/opening
// policy belongs to the future caller: resolving an ID never opens a capture,
// applies a filter, changes history or executes a command.
export function exerciseFromSearch(search) {
  if (typeof search !== "string") return null;
  const match = /^\?exercise=([a-z]+)$/.exec(search);
  return match && match[0] === search ? getExercise(match[1]) : null;
}
