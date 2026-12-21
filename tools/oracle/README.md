# Held-out comparisons (#75)

The weekly Held-out comparison workflow uses a fresh random seed, UDP sequence
numbers with gaps and reordering, IPv6, nested IP, GRE and snapshot cuts. It
records a new DNS exchange on an isolated Linux loopback interface. No external
traffic or user capture is uploaded. These inputs are independent of the fixed
CI corpus. Keep them out of development until a disagreement has been filed.
Manual dispatch reports the same metrics without filing issues.

Run `python3 tools/oracle/heldout.py` after `cargo build --release` with Scapy
and tshark installed. Optional flags include `--seed 0` for a repeatable smoke
test, `--loopback path.pcap` for a self-recorded sample and `--out DIR` for a
new results directory (default `target/heldout`). Never supply private inputs.
The summary reports registered field names observed in PDML that are in the
comparison, matching populated cells and exact rows separately. The sequence
test measures field extraction on reordered UDP packets, not reassembly.

On mismatch the command exits 1. Download the heldout artifact within 90 days.
Each failing category contains a capture, column names, expected and actual TSV,
and differing rows and fields. From the repository root run
`python3 tools/oracle/heldout.py --replay path/to/heldout/gre` to compare the
current CLI with the frozen expectation, without regenerating the input.
Replay sets OXISHARK_COMPAT from tshark-version.txt in the category directory.
Older bundles use the explicit environment override or the installed version.
A nonzero CLI exit fails the category even with matching stdout. Inspect
exit-code.txt and stderr.txt for diagnostics. Other categories still run.
Promote the failed case to a permanent regression test in the follow-up issue.
Subsequent runs use fresh inputs even if the issue remains open.

A hidden comparison on private captures (aggregate numbers only) is described in
[docs/private-holdout.md](../../docs/private-holdout.md).
