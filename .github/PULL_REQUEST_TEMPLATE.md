## What and why

<!-- One topic per pull request. Say what changes and why, and link the issue: "Fixes #N" or "Refs #N". -->

Issue:

## How it was checked

<!-- Commands you ran and what they printed. For a behaviour that should match tshark, the tshark version and the
oracle check (`make oracle`, with `OXISHARK_COMPAT` set to the version you ran). -->

## Checklist

- [ ] `make ci` passes locally (see [CONTRIBUTING.md](../CONTRIBUTING.md)).
- [ ] A new field is in `tools/oracle/fields.py` and `COLUMNS`; a new filter field is in the registry and in `tools/oracle/filters.py`; a new option has its line in `help.txt`.
- [ ] A difference from tshark is recorded in `docs/tshark-behaviour.md` as an observation (input, command, output) and, if it depends on the tshark version, written through `Compat`.
- [ ] No test was skipped or weakened and no oracle threshold was lowered.
- [ ] Clean-room: I did not read or copy Wireshark or TShark source code. What I know of tshark's behaviour comes from public documentation, specifications and running the `tshark` binary ([CLAUDE.md](../CLAUDE.md)).
- [ ] Text is in English (code, comments, docs, commit messages).
- [ ] No credentials, private captures or internal hostnames in the change; test captures are synthetic.
- [ ] `main` is merged into the branch (no rebase, no force-push).
