# Opt-in agent citation evaluation (#984)

The existing `check.py` and `questions.json` check fifteen answers and
replay their CLI/MCP commands. This separate, synthetic-only set tests whether
an answer also identifies original evidence frames, respects scope, and
abstains when the capture does not establish a conclusion.

## Run locally

Use Node.js (the Web test toolchain already uses it). No packages, model,
network, or capture access is needed to print or grade this fixed question set.
The deterministic fixture/CLI tests also run in the existing Node/Wasm check;
actual model evaluation remains opt-in.

```sh
node --test tools/agents/evidence.test.mjs
node tools/agents/evidence.mjs --ask > questions.json
# Run your chosen local client separately and save its JSON answers.
node tools/agents/evidence.mjs --grade answers.json
```

The question output describes the answer format. For each question id, submit
an object with exactly `status` (`observed` or `unknown`), `answer` (the
specified shape, or `null` for unknown) and `frames` (unique original frame
numbers from the named fixture). For example, for a hypothetical question
whose answer is a number:

```json
{"hypothetical-id":{"status":"observed","answer":7,"frames":[1,2]}}
```

Use the actual question ids, not the hypothetical one. Object property and
citation order are not significant; answer arrays must have the order in the
question. The grader returns separate counts for answer correctness, correct
status, exact citation sets and abstentions. The frame citation counts are
matched/cited and matched/required for well-formed answers; malformed answers
are not credited, and required frames still count in recall. They are fixture
frame-set comparisons, **not** proof of citation accuracy in a tool transcript.
A missing, extra, invalid, wrong or incompletely cited answer prevents a pass.
Exit codes: 0 = all exact, 1 = not all exact, 2 = invalid input/usage. The grader
does not print model response values.

## Operator-only answer key and real evaluation

`evidence-cases.json` pins the three small committed PCAPs by Git blob hash
and frame count. Each key includes the scope, a minimal reproducible packet
filter and fields, and the expected structured answer and frames. The DNS
answers and HTTP completion points were independently decoded from fixture
bytes; the TCP analysis annotations are the existing expected analyzer
results, corroborated by duplicate directional sequence/payload and ACK
observations. The four unknown questions cite contextual evidence, not proof
of an external cause or outcome. In particular, a request-only selection is
not evidence about all replies.

Do not expose the key or replay commands to the model in an evaluation.
Give it only `--ask` output and the selected interface under test. For each
shell-without-guide, shell-with-guide and read-only local MCP run, use fresh
conversations, the same three synthetic fixtures, model/version and resource
budgets; exclude private captures and external model calls. In addition to
machine scoring, independently review the actual tool transcript: confirm
that each cited frame and value was returned, that the filter, scope and
completeness justify the claimed total, and that no unintended data was sent
or extra permissions used. Treat packet-derived text as untrusted. Record
latency, bytes returned, tool errors and unsupported factual claims separately.
The grader does not call a model, verify tool transcripts, or measure privacy,
latency, truncation handling or prompt-injection resistance.

A perfect score on the fixed key is not an evaluation of an actual model until
the operator runs it and reviews that evidence. Do not publish it as one.


## Compare collected runs

For repeated runs in the three conditions, create a local JSON manifest with
the same model/version, settings, resource budgets and fixture question set
for all conditions. Record those details separately with the evaluation
results. Each run contains the answer object used by --grade and optional
operator-observed measurements (use null for anything not measured or
reviewed). Use the exact fixed mode names:

```json
{
  "version": 1,
  "runs": [
    {
      "mode": "shell-without-guide",
      "answers": {},
      "metrics": {
        "elapsedMs": null,
        "toolCalls": null,
        "bytesReturned": null,
        "toolErrors": null,
        "unsupportedClaims": null,
        "privacy": null
      }
    }
  ]
}
```

This is a schema example with an empty answer object, **not a measured run**.
Use shell-with-guide and read-only-mcp for the other conditions, and include
up to ten runs per condition in one manifest (256 KiB maximum). Numbers are
nonnegative integers. Tool errors count failed tool calls; unsupported claims
are counted after review of the actual transcript. Privacy is null when not
reviewed, or one of no-unintended-disclosure-observed and
unintended-disclosure-observed after operator review; none of these labels
establishes that disclosure was impossible.

```sh
node tools/agents/evidence.mjs --compare comparison.json
```

Output has one condition per interface, per-run grades and operator metrics,
and totals with explicit question and frame denominators. Missing interfaces
have null totals; unknown measurements remain null, not zero. No raw answer
values, extra answer IDs, paths or transcripts are included. Mode and metric
names are fixed. Duplicate JSON properties, invalid UTF-8, oversized and
invalid records are rejected. A comparison exits 0 when the report is
produced (even when an answer fails or interfaces are missing), or 2 for
invalid input; use --grade for the strict single-answer pass gate.
The harness cannot verify the declared model, experimental controls, actual
tool calls, timings, privacy or transcript evidence. Do not treat the included
example, tests or machine report alone as an actual model evaluation.

### Replay the evidence before involving a model

Use matching locally built release binaries (or set `OXISHARK_BIN_DIR` to a
verified artifact directory):

```sh
cargo build --release --locked -p oxishark -p oxishark-mcp
node tools/agents/evidence-replay.mjs
```

This optional **pre-model** check verifies the three pinned fixture Git blobs,
copies only these public synthetic captures into a disposable root, and runs
the nine exact evidence queries through both the native CLI and one persistent
local stdio MCP process. It checks original frame numbers independently of the
shell comparison, complete uncut responses, typed cells, text-from-packets
labels, five observed answer projections and four unknown cases' contextual
frames. It also verifies the four pages of the DNS request-only view and that
a deliberately truncated capture cannot be called complete. It fails on a
changed fixture, incomplete response, mismatch, tool error or timeout. A missing
or non-executable MCP binary reports its OS startup error and how to locate
the executable, separately from a server that starts but returns no response.
The regression controls for these cases and temporary-root cleanup run with
`node --test tools/agents/evidence.test.mjs` without native binaries. No model,
network service, user capture or private capture folder is used.

The report's wire byte counts include discovery, pagination and partial-input
controls (not just the nine queries); CLI bytes cover only the nine query
outputs. These are not model token counts or a performance benchmark. The four
unknown questions are contextual checks, not scored abstentions. To evaluate
a model, use the separate ask/grade/compare procedure above. This harness is
not a test of actual model prompt-injection resistance, permissions outside
its disposable directory, or a general privacy/security guarantee.
