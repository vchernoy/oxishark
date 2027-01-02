# Documentation index

One line per page. The Markdown files in this folder are also built into the
[documentation on the web site](https://oxishark.org/). The [README](../README.md) is the place to start.

## User guides

- [agents.md](agents.md): how an AI agent with a shell calls `oxishark` and `oxiwatch`, and reads the output.
- [mcp.md](mcp.md): `oxishark-mcp`, a read-only server that lets an AI client ask questions about captures.
- [wasm.md](wasm.md): the browser analyzer (WebAssembly): what it does, how to build it and how to check that it stays local.
- [privacy.md](privacy.md): what the browser analyzer does and does not send or store.
- [guide-nxdomain.md](guide-nxdomain.md): find DNS replies for names that do not exist.
- [guide-tls-sni.md](guide-tls-sni.md): read the server name in a TLS ClientHello.
- [guide-json.md](guide-json.md): export selected packet fields as JSON.
- [summary.md](summary.md): `oxishark summary`, a whole-capture overview as one JSON object.
- [tcp-history.md](tcp-history.md): what happens to TCP conversations when a capture is too large to remember them all.
- [name-resolution.md](name-resolution.md): offline names for MAC addresses and ports.
- [migration.md](migration.md): check that a field extraction gives the same result as tshark before you switch.
- [oxiwatch.md](oxiwatch.md): `oxiwatch`, Zeek-style logs and alerts from a capture, also live.

## Reference

- [cli-reference.md](cli-reference.md): every option, output format and limit of the command line.
- [live-input.md](live-input.md): design note for live and never-ending input (stopping, flushing, statistics).
- [releasing.md](releasing.md): how releases are built, published and checked.
- [../CHANGELOG.md](../CHANGELOG.md) and [release-notes/](release-notes/): what each release changed.

## Behaviour and compatibility with tshark

- [protocol-coverage.md](protocol-coverage.md): for each protocol, how many of tshark's fields are emitted and how many compared values agree (regenerated weekly).
- [compatibility.md](compatibility.md): parsing, filters, fields, JSON and TCP reassembly compared on several tshark releases.
- [tshark-versions.md](tshark-versions.md): the same captures against tshark 4.0 to 4.6 (generated file).
- [tshark-behaviour.md](tshark-behaviour.md): observed tshark behaviour, as input, command and output (large file).
- [dns-compatibility.md](dns-compatibility.md): the README's DNS quick start against five tshark versions.
- [blind-checks.md](blind-checks.md): comparisons on captures that were never used for development.
- [testing.md](testing.md): how the oracle works and how to check your own capture.
- [benchmarks.md](benchmarks.md) and [speed-history.md](speed-history.md): speed and memory against tshark, and the history of the runs.

## Internals and process

- [profiling.md](profiling.md): profiling baseline and method.
- [private-holdout.md](private-holdout.md): the private holdout comparison (aggregate numbers only). It stays here because a workflow, scripts and the generated `tshark-versions.md` name this path.
- [research/plugins.md](research/plugins.md): research on extensions; a test names this path, so it stays in `research/`.
- [upstream/](upstream/README.md): drafts of upstream bug reports; nothing is sent to the Wireshark tracker.
- [internal/ai-era.md](internal/ai-era.md): research note on what could beat tshark in the AI era (not implemented).
