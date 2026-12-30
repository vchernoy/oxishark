# Capture regression policy evaluation (prototype)

Issue #982, part of #961. The capture-diff producer and shared metrics are
still being defined in #980. This dependency-free checker accepts **already
computed** evidence. It does not read a PCAP, generate metrics, compare
captures, determine workload equivalence, or certify capture completeness.
The small example documents a test-only adapter boundary, not the proposed
native diff JSON contract.

Run the synthetic example from the repository root:

```sh
python3 tools/ci/capture_policy.py \
  tools/ci/capture-policy-examples/policy.json \
  tools/ci/capture-policy-examples/evidence.json
python3 -m unittest discover -s tools/ci -p test_capture_policy.py
```

The example is intentionally on the allowed threshold (six checks pass).
Changing candidate DNS error replies from `"6"` to `"7"` breaches the rate
and relative thresholds. Changing either capture's coverage to `"incomplete"`
produces an invalid result instead of a pass or breach.

## Input and output contract

Both JSON documents have `schema_version: 1`. Quantities and thresholds are
canonical nonnegative decimal strings (at most an unsigned 64-bit integer);
this preserves exact values even in JSON clients using floating point.

A policy maps known metric IDs to `mode`, positive `min_observations`, and
at least one of `max_increase` or `max_relative_increase_bps`. The former is
an upper bound on candidate minus baseline in the comparison unit, the latter
a relative increase threshold in basis points (500 = 5%). With both present,
exceeding either breaches the policy. Equality passes. Decreases pass.

| Metric ID (from #980's candidate vocabulary) | Observations | Value mode |
| --- | --- | --- |
| `tcp.retransmission_frames` | eligible TCP frames | distinct marked frames |
| `tcp.explicit_refusals` | observed initial attempts | refused attempts |
| `dns.error_replies` | eligible DNS response messages | error replies |
| `dns.matched_latency_p95_ns` | matched latency samples | nanoseconds |
| `http1.error_final_responses` | observed final response headers | error responses |
| `capture.wire_bytes` | observed frames | reported bytes |

The four event counts also support `rate` mode. Here comparison quantities
are exact fractions in parts per million (10,000 = one percentage point);
the numerator is the event count and denominator is the eligible observations,
not number of exported rows. The evaluator does not infer these counts
or validate protocol definitions. A DNS p95 check requires at least 20
matched samples on each side; a policy cannot lower that minimum. In a zero-baseline comparison, relative
increase is undefined, shown as null: a relative limit passes only if the
candidate also equals zero. Absolute bounds are still applied independently.

Evidence has `comparable: true` only after the caller confirms compatible
scope, reference profile and workload. Each side must explicitly mark both
input and analysis coverage complete. Each metric carries `status`, `value`
and `observations`. Missing records or incomplete coverage are invalid.
Only when `allow_unavailable: true` may a metric be skipped if **both**
sides explicitly declare status unavailable, null value and zero observations.
At least one metric must be evaluated. A one-sided absence, partial evidence,
or too few observations is always invalid even if another check breaches.

Output is deterministic JSON with fixed metric IDs, exact numerator/denominator
comparisons and threshold outcomes. No file names, arbitrary labels, packet
data, endpoints, or input error excerpts are emitted. Local callers must
still treat aggregate values as potentially sensitive. Inputs are capped
at 256 KiB each and duplicate JSON object keys are rejected.

Exit statuses: 0 pass, 1 threshold breach, 2 invalid evidence or policy.
The output is not a guarantee that traffic is safe or that a regression's
cause is known.

## CI example

A minimal local-evidence job can run the synthetic control:

```yaml
steps:
  - uses: actions/checkout@v4
  - run: python3 tools/ci/capture_policy.py tools/ci/capture-policy-examples/policy.json tools/ci/capture-policy-examples/evidence.json
```

For actual regression checking, replace the synthetic evidence only with the
future reviewed #980 adapter, which must preserve coverage/comparability and
metric denominators. Do not send private captures or payloads to CI. No new
workflow, capture producer, or runtime dependency is introduced here.
