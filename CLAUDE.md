# Instructions for AI agents

All project text (code, comments, docs, commits, issues, PRs) is written in English.

## Clean-room rule (mandatory)

oxishark is a clean-room, behaviour-compatible alternative to tshark/Wireshark.

- **Never open, read, quote, search, or paste Wireshark or tshark source code** (the `wireshark/wireshark` repository, its mirrors, forks, packages containing sources, or code snippets from them). This includes dissector sources, `epan/`, `wiretap/`, `.c`/`.h`/`.lua` files, and `packet-*.c` files.
- Work only from: public documentation (RFCs and other protocol specifications, the Wireshark/tshark user manuals and man pages, the field reference), and **observed tshark behaviour** (running the `tshark` binary and comparing output through `tools/oracle`).
- If behaviour cannot be determined from specifications and observed output, write a reproduction, record the open question in a GitHub issue, and stop; do not look at the source to resolve it.
- Behaviour findings go into `docs/tshark-behaviour.md` described as observations (input, command, output), not as paraphrased source.
- If you notice that you have seen Wireshark source text, say so in the issue or PR and do not use it.

See also [CONTRIBUTING.md](CONTRIBUTING.md).
