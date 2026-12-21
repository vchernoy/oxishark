# Private holdout comparison

## What it is and why

Agents tune code against the public corpus in `corpus/`, so a passing public comparison cannot
show whether a change generalises or merely special-cases the known captures. The private
holdout compares oxishark with tshark on a set of captures that agents never see and reports
only aggregate numbers. A drop there with a flat public score is a sign of overfitting.

It is different from the [held-out workflow](../tools/oracle/README.md) (`heldout.yml`), which
generates fresh public captures and publishes artifacts with reproductions.

- Script: `tools/oracle/private_holdout.py` (same field set, stage-0 options and
  `OXISHARK_COMPAT` handling as the rest of `tools/oracle`).
- Workflow: `.github/workflows/private-holdout.yml` (weekly and manual, `main` only).
- Test: `tools/oracle/test_private_holdout.py` (fails if a name, value or number could leak).

## What the output contains

Only rounded-down percentages over all captures together: frames matching exactly, populated
fields matching, and one line per protocol seen in at least the minimum number of captures.
Never printed: file names, paths, frame numbers, field values, per-capture numbers, child
stderr. With fewer usable captures than the minimum, only `too few captures` is printed.

Local use (the directory is read from the environment, never printed):

```
cargo build --release
OXISHARK_HOLDOUT_DIR=/path/to/captures OXISHARK_HOLDOUT_MIN=5 python3 tools/oracle/private_holdout.py
```

Use `--min N` or `OXISHARK_HOLDOUT_MIN` to change the minimum (default 5). Set
`OXISHARK_COMPAT` as for the other oracle tools if the installed tshark needs it.

## Steps for the repository owner

None of this is done by agents.

1. Create a private repository containing the capture files (`.pcap`, `.pcapng`, `.cap`).
   Use at least the minimum number of captures, preferably many more.
2. Create a read-only fine-grained personal access token (or a read-only deploy key) limited
   to that one repository with `Contents: read` only.
3. In this repository create the environment `private-holdout`. Restrict deployment branches
   to `main` and add required reviewers. Add the secret `HOLDOUT_TOKEN` (the token) and the
   variable `HOLDOUT_REPO` (`owner/name` of the private repository) to that environment.
4. Restrict the Claude GitHub App installation to selected repositories so that it does not
   include the private repository. Fixing agents must not be able to read it.

Until the secret and variable exist, the workflow ends successfully with a neutral message.

## Process rules

- A drop in the aggregate numbers is filed as a GENERAL issue that describes the class of
  error (for example "option parsing differs for a protocol family"), without captures,
  values, names or numbers that identify a capture.
- Fixing agents reproduce the problem on synthetic captures (`tools/corpus`) and add those to
  the public corpus. They have no access to the holdout and must not try to obtain it.
- Do not add special cases to chase the holdout number; that defeats its purpose.
- The workflow has no artifacts and uploads no logs; the job summary holds only the aggregate.

## Limits

- Aggregate numbers still leak a little information, and repeated queries (for example by
  triggering the run after every small change) leak more. Keep runs weekly or on demand by
  the owner, and keep the minimum capture count and the per-protocol threshold.
- The code on `main` runs against the private captures with the token available. Only merged
  code runs, which is why branch protection on `main` and the environment approval (required
  reviewers, `main` only) matter: review changes to the workflow, the script and
  `tools/oracle` as security-sensitive.
- Anyone able to change `main` or approve the environment can exfiltrate the captures.
