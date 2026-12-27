// Pure catalog/URL checks; no browser, file picker or capture state.
import assert from "node:assert/strict";
import { exerciseFromSearch, getExercise } from "../../web/exercises.mjs";

for (const id of ["nxdomain", "retransmission", "reassembly", "tls"]) {
  const exercise = getExercise(id);
  assert.ok(exercise);
  assert.equal(exercise.id, id);
  assert.equal(exercise.filename, id + ".pcap");
  assert.equal(exerciseFromSearch("?exercise=" + id), exercise);
  assert.ok(Object.isFrozen(exercise));
  assert.ok(Object.isFrozen(exercise.selections));
  assert.ok(Object.isFrozen(exercise.selections[0]));
  assert.ok(Object.isFrozen(exercise.selections[0].frames));
}
for (const id of ["", "small", "constructor", "__proto__", "nxdomain.pcap", "../nxdomain", "https://example.com/capture", null, {}]) {
  assert.equal(getExercise(id), null);
}
for (const search of ["", "exercise=nxdomain", "?exercise=", "?exercise=unknown", "?exercise=constructor", "?exercise=../nxdomain", "?exercise=https%3A%2F%2Fexample.com%2Fcapture.pcap", "?exercise=nxdomain&url=evil", "?exercise=nxdomain&filter=tcp", "?exercise=nxdomain&exercise=reassembly", "?exercise=nxdomain%00", "?exercise=nxdomain&", "?exercise=nxdomain\n", "?exercise=%6exdomain", "?filter=tcp", null, {}]) {
  assert.equal(exerciseFromSearch(search), null);
}
console.log("Exercise catalog and URL checks passed");
