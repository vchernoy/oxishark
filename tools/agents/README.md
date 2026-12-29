# Opt-in agent citation evaluation (#984)

The existing `check.py` and `questions.json` check fifteen answers and
replay their CLI/MCP commands. This separate, synthetic-only set tests whether
an answer also identifies original evidence frames, respects scope, and
abstains when the capture does not establish a conclusion.

## Run locally

Use Node.js (the Web test toolchain already uses it). No packages, model,
network, or capture access is needed to print or grade this fixed question set.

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
