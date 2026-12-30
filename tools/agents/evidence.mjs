// Opt-in local fixture evaluation: --ask | --grade FILE | --compare FILE
import { readFileSync, statSync } from "node:fs";
import { ask, compare, grade } from "./evidence-score.mjs";

const key = JSON.parse(readFileSync(new URL("evidence-cases.json", import.meta.url), "utf8"));
const [mode, path, ...extra] = process.argv.slice(2);

function readJson(file, limit) {
  const info = statSync(file);
  if (!info.isFile() || info.size > limit) throw new Error("Invalid input file");
  const bytes = readFileSync(file);
  if (bytes.length > limit) throw new Error("Oversized input");
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);

  // Reject duplicate JSON properties (JSON.parse otherwise retains only the
  // last value). Count unquoted colons, then subtract parsed object members.
  // Bound depth before the reviver visits untrusted answer objects.
  let quoted = false, depth = 0, members = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted && ch === "\\") i++;
    else if (ch === '"') quoted = !quoted;
    else if (!quoted) {
      if (ch === ":") members++;
      if (ch === "{" || ch === "[") {
        if (++depth > 32) throw new Error("Input nesting too deep");
      }
      if (ch === "}" || ch === "]") depth--;
    }
  }
  const value = JSON.parse(text, (_, member) => {
    if (member && typeof member === "object" && !Array.isArray(member)) members -= Object.keys(member).length;
    return member;
  });
  if (members !== 0) throw new Error("Duplicate JSON property");
  return value;
}
try {
  if (mode === "--ask" && path === undefined) {
    console.log(JSON.stringify(ask(key), null, 2));
  } else if (mode === "--grade" && path && extra.length === 0) {
    const result = grade(key, readJson(path, 64 * 1024));
    console.log(JSON.stringify(result, null, 2));
    process.exitCode = result.passed ? 0 : 1;
  } else if (mode === "--compare" && path && extra.length === 0) {
    // A successful comparison means the report was produced, not that any
    // model passed. Missing interfaces and unknown metrics stay explicit.
    console.log(JSON.stringify(compare(key, readJson(path, 256 * 1024)), null, 2));
  } else {
    throw new Error("Usage: --ask | --grade FILE | --compare FILE");
  }
} catch {
  // Do not echo an input pathname, captured value or model response on errors.
  console.error("Invalid evidence evaluation input; use --ask, --grade FILE (64 KiB) or --compare FILE (256 KiB)");
  process.exitCode = 2;
}
