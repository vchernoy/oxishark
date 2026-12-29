// Opt-in local fixture evaluation: node tools/agents/evidence.mjs --ask | --grade FILE
import { readFileSync, statSync } from "node:fs";
import { ask, grade } from "./evidence-score.mjs";

const key = JSON.parse(readFileSync(new URL("evidence-cases.json", import.meta.url), "utf8"));
const [mode, path, ...extra] = process.argv.slice(2);
try {
  if (mode === "--ask" && path === undefined) {
    console.log(JSON.stringify(ask(key), null, 2));
  } else if (mode === "--grade" && path && extra.length === 0) {
    const info = statSync(path);
    if (!info.isFile() || info.size > 64 * 1024) throw new Error("Expected a JSON file of at most 64 KiB");
    let answers;
    try {
      answers = JSON.parse(readFileSync(path, "utf8"));
    } catch {
      throw new Error("Could not read answer JSON");
    }
    const result = grade(key, answers);
    console.log(JSON.stringify(result, null, 2));
    process.exitCode = result.passed ? 0 : 1;
  } else {
    throw new Error("Usage: node tools/agents/evidence.mjs --ask | --grade FILE");
  }
} catch {
  // Do not echo an input pathname, captured value or model response on errors.
  console.error("Invalid evidence evaluation input; use --ask or --grade with a JSON file of at most 64 KiB");
  process.exitCode = 2;
}
