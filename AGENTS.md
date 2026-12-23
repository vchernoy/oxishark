# Instructions for AI agents

The rules for agents live in [CLAUDE.md](CLAUDE.md) and apply to every agent and tool.

In short: all project text is English, and agents must **never open or read Wireshark/tshark source code**. Work only from public documentation and observed tshark output (see the clean-room rule in CLAUDE.md).

## Issue coordination (mandatory)

Several agents (Claude, Codex, others) work here in parallel. Before starting an issue, check it is not already taken (no `in progress` label, no active claim in the comments); then add the `in progress` label and comment that you are taking it. When finished, comment what is done and what is not. Close the issue only when everything is done; otherwise remove the label and leave it open. Full rules: [CLAUDE.md](CLAUDE.md).

Every issue has a priority label (`P0`, `P1`, `P2`); old issues rise over time, see "Issue priorities and what to take next" in [CLAUDE.md](CLAUDE.md). A question to the owner never stops work: take the next issue.

Merging: merge a pull request once its checks are green and an independent review has passed, resolving conflicts with `main` first. Full rule: "Merging pull requests" in [CLAUDE.md](CLAUDE.md).

Releases: pre-releases are published automatically when the `Cargo.toml` version changes on `main`; never push release tags, and start an official release only when the maintainer asks for one in their own words. Details: "Releases" in [CLAUDE.md](CLAUDE.md) and [docs/releasing.md](docs/releasing.md).
