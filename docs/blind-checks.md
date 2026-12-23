# Blind checks against tshark

A blind check runs oxishark and tshark on a capture that was never used to develop or tune
oxishark, with the same `-n -T fields -e …` selection on both sides, and records the agreement.
It shows whether accuracy holds on data the code has not seen, which the tracked corpus
([protocol coverage](protocol-coverage.md)) cannot show.

**Each new blind check appends one row** to the table below (newest last) and links the issues it
filed. It names the commit that was tested, as a SHA, and the build: `cargo build --release` with the
`rustc --version`, or the version and asset of a downloaded release. Keep private captures out of the repository: name a public capture only if naming it does
not defeat the purpose, otherwise describe it.

Modes, as in `tools/oracle`: **stage-0** (no reassembly, no sequence analysis), **flows**
(sequence analysis on), **reasm** (TCP reassembly on, tshark's default). Percentages count
populated cells (either side) that are byte-identical.

| Date | Capture | Frames | Size | oxishark / tshark | stage-0 | flows | reasm | Speed vs tshark | Issues |
|---|---|---:|---:|---|---:|---:|---:|---:|---|
| 2026-12-21 | Random public sample (one of 22 captures ≥ 1 MB from the Wireshark sample captures, picked at random and not named) | tens of thousands | ≥ 1 MB | `e39acce` / 4.2.2 | 100% | 100% | 99.2% | ~12× (0.07 s vs 0.89 s; 3 MiB vs 146 MiB RSS) | none filed; reasm gap only on reassembled protocols oxishark does not dissect |
| 2026-12-22 | Digital Corpora M57-Patents, `net-2009-11-16-13:08.pcap` | 142,117 | 98 MB | `24bc3ab` / 4.2.2 | 99.995% (4,310,036 / 4,310,244) | 99.996% (4,661,432 / 4,661,640) | 99.986% (4,671,065 / 4,671,718) | ~11× (1.0 s vs 11.2 s; 11 MB vs 310 MB RSS, reasm) | #553, #554, #555, #556, #557; TLS and retransmission notes in #87, #90 |
| 2026-12-22 | Random public sample (picked at random from public captures ≥ 5 MB that the project had not used, not named) | tens of thousands | tens of MB | `0b496a3` / 4.2.2 | 99.52% | 99.56% | 99.45% | ~2.5× (0.71 s vs 1.75 s; 6 vs 199 MiB RSS, reasm) | none filed; aggregates only by design |

Notes on the runs:

- **2026-12-21:** aggregates only by design; the capture's identity was not recorded. The reasm
  differences are TCP reassembly fields on frames where tshark reassembles a higher-layer protocol
  that oxishark does not dissect yet.
- **2026-12-22:** most reasm differences are TCP reassembly fields on TLS ports (84 of 98, see
  #90 and #566), HTTP on spurious retransmissions (#556), DHCP option 61 (#554) and IGMPv3 group
  records (#555). The run also found the Rust 1.97 build failure (#553).
- **2026-12-22, second run (`0b496a3`):** aggregates only by design; the capture's identity was not
  recorded. 515 fields were compared, against 174 for `24bc3ab`. On those 174 fields this capture
  gives 100%, 100% and 99.96% (`24bc3ab` on the same capture: 99.99%, 99.99% and 99.88%), so the
  lower totals come almost entirely from fields added since then.
