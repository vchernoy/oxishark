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

## Issue priorities and what to take next (mandatory)

A problem that is found is always filed as an issue, without asking anyone; the only question is how soon it is fixed. Every issue carries one priority label:

- `P0`: security, or a serious bug that degrades the product (a build that fails, data loss, wrong results on common input).
- `P1`: functionality is broken or wrong and a workaround exists.
- `P2`: cosmetic, rare, version-specific or backlog work.

**Aging (no starvation).** The effective priority of an open issue is its label number minus 0.25 for every full 2 days since it was created, never below 0.5. So an issue untouched for 6 days moves from P2 to 1.25 and passes a fresh P1; after 12 days a P2 reaches 0.5 and is taken before any P1, yet still after a fresh P0. Fractions such as P1.5 are expected. Take the issue with the lowest effective priority that is not taken; break ties by age.

**Do not wait for answers.** A question to the owner never stops work: leave it open and take the next issue by effective priority.

**Few agents, related issues together.** Run about two agents at once. Give issues that change the same code (one dissector, one module) to one agent, two or three at a time, to avoid conflicts.

## Issue coordination (mandatory)

Several agents (Claude, Codex, others) work in this repository in parallel. To avoid duplicate work:

1. **Before starting an issue**, check that it is not already taken: it must not carry the `in progress` label, and its comments must not show an active claim. If it is taken, pick another issue.
2. **When you start**, add the `in progress` label and comment that you are taking it (which branch/PR you will use).
3. **When you finish**, comment what is done and what is not (with PR links).
   - If everything is done, close the issue.
   - If anything is left, remove the `in progress` label and leave the issue open (file separate issues for remaining mismatches, each with a reproduction).
4. If you stop without finishing, remove the label and say why in a comment.

Every GitHub comment ends with the footer required by the project rules.

## Merging pull requests (mandatory)

Merge a pull request once both of these hold; there is no need to ask the maintainer first:

1. **Green:** every check on the latest commit has finished and passed. Checks that are queued, running or failed are not green; a check skipped by its own workflow conditions does not count.
2. **Reviewed:** an independent review has passed, by a person or an agent that did not write the change, and its findings are fixed or answered in the pull request.

If the branch conflicts with `main`, merge `main` into it and resolve the conflicts first, then wait for green checks again. Repeat the review only if a commit made after it changed the substance of the reviewed change.

## Releases (mandatory)

Pre-releases are automatic: merging a change to the `version` in `Cargo.toml` into `main` publishes `vX.Y.Z-rc.1` (see [docs/releasing.md](docs/releasing.md)). Do not push release tags yourself. Start an **official** release (Actions → Release → Run workflow, kind `official`) only when the maintainer asks for an official release in their own words; change the version in `Cargo.toml` only on the maintainer's request too. The pull request that changes it also adds `docs/release-notes/X.Y.Z.md`, the text users see on the release page; an official release does not start without it.
