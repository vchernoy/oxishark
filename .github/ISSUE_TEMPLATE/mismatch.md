---
name: Output mismatch
about: Report a difference between OxiShark and TShark using synthetic data
title: "Mismatch in "
---

## Versions and environment

- OxiShark version or commit, TShark version, OS, time zone and locale
- OXISHARK_COMPAT, preferences, name resolution and other relevant options
- Browser and build revision, if applicable

## Reproduction

Include the exact commands for both tools, including filters and field selection.
If possible, include a small script that generates the same packets using
reserved example addresses and names. Start from the synthetic DNS examples
in `tools/oracle/first_dns.py` if helpful.

## Expected and actual output

Include the first differing frame number, expected and actual rows, exit
codes and any warnings. State whether the difference repeats.

## Privacy check

Do not upload private captures. A display filter can leave original packet
payloads, identifiers and comments intact. Recreate the smallest failing
sequence with synthetic data, then check that both commands still reproduce
the difference. Inspect the bytes, names and metadata before attaching it.
If the difference only appears with private data, share the commands and
redacted output without the capture.
