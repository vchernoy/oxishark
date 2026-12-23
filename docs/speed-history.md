# Speed history against tshark

One row per benchmark run, newest last, so the trend over time is visible. Speed is tshark wall time
divided by oxishark wall time on the same capture, fields and options, both reading stdin with
`-n`; memory is peak RSS. Methods and full tables are in [benchmarks.md](benchmarks.md); agreement
numbers are in [protocol coverage](protocol-coverage.md) and [blind checks](blind-checks.md).

**Each new benchmark run appends a row** (date, commit, tshark version, capture, mode, ratio,
memory, machine). Speed is not measured in CI on a schedule: shared runners are too noisy for a
useful trend. The deterministic regression check is separate (`make perf-check`, see
[benchmarks.md](benchmarks.md#regular-performance-check)).

| Date | oxishark | tshark | Capture | Mode, fields | Speed vs tshark | Peak RSS oxishark / tshark | Machine, notes |
|---|---|---|---|---|---:|---|---|
| 2026-12-21 | `66bac90` | 4.2.2 | generated HTTP/DNS 10, 100, 500 MB and real loopback 26, 302 MB | sessions and reassembly on, 38 fields | 7.0× to 9.5× | 11–26 MiB / 161–930 MiB | Xeon 2.3 GHz, 4 vCPU, shared container; median of 5 (3 over 200 MB); outputs byte-identical |
| 2026-12-21 | `66bac90` | 4.2.2 | same captures | sessions off, 29 fields | 8.5× to 13.8× | 11–22 MiB / 147–237 MiB | same run |
| 2026-12-21 | `66bac90` | 4.2.2 | Tcpreplay `bigFlows.pcap` cut to supported conversations, 160 MB | sessions on / off | 11.5× / 13.3× | 25 / 420 MiB (on) | same run; 99.82% of cells identical with sessions on |
| 2026-12-21 | `main` (README claim) | 4.2.2 | `make bench-repro`: gen100, gen500, loop300, bigflows | sessions on, 38 fields | 9.8× to 11.9× | 12.5–14 MiB / 302–928 MiB | Xeon 2.1 GHz, 4 CPUs, shared container; tables in [benchmarks.md](benchmarks.md#reproduce-same-output-tcp-sessions-on-in-both) |
| 2026-12-21 | `e39acce` | 4.2.2 | blind check: random public sample, not named | stage-0 field table | ~12× (0.07 s vs 0.89 s) | 3 / 146 MiB | best of 3; [blind checks](blind-checks.md) |
| 2026-12-22 | `24bc3ab` | 4.2.2 | blind check: Digital Corpora M57-Patents, 98 MB, 142,117 frames | reassembly on, full field list | ~11× (1.0 s vs 11.2 s) | 11 / 310 MB | single run; [blind checks](blind-checks.md) |
| 2026-12-23 | `0b496a3` | 4.2.2 | `tools/bench/repro.py --captures gen100 --repeats 3` | sessions on, 38 fields | 7.1× (0.47 s vs 3.34 s) | 10.5 / 301 MiB | Xeon 2.3 GHz, 4 vCPU cloud container; output identical. Release 0.0.2 built and timed on the same machine, median of 9: 0.36 s against 0.45 s for `0b496a3`; slowdown tracked in [#313](https://github.com/vchernoy/oxishark/issues/313) |
