"""Evaluate a capture regression policy over precomputed aggregate evidence (#982).

A standalone policy consumer, not a capture reader or the pending #980 diff
contract. All quantities are exact nonnegative integers; comparisons use rational
arithmetic, with no rounding at threshold boundaries. No network or subprocesses.
"""

import argparse
import json
import re
from fractions import Fraction

MAX_BYTES = 256 * 1024
MAX_U64 = (1 << 64) - 1
# Observations are the eligible denominator for the four event counts.
COUNT_METRICS = {
    "tcp.retransmission_frames",
    "tcp.explicit_refusals",
    "dns.error_replies",
    "http1.error_final_responses",
}
METRICS = COUNT_METRICS | {"dns.matched_latency_p95_ns", "capture.wire_bytes"}


class Invalid(ValueError):
    """Controlled error code, never includes input values or filesystem paths."""


def require(condition, code):
    if not condition:
        raise Invalid(code)


def keys(obj, required, optional=()):
    require(
        isinstance(obj, dict) and set(required) <= obj.keys() <= set(required) | set(optional),
        "invalid_shape",
    )


def integer(value):
    # Decimal strings preserve u64 values in JSON readers with IEEE-754 numbers.
    require(
        isinstance(value, str) and re.fullmatch(r"0|[1-9][0-9]{0,19}", value), "invalid_integer"
    )
    number = int(value)
    require(number <= MAX_U64, "invalid_integer")
    return number


def version(obj):
    require(type(obj["schema_version"]) is int and obj["schema_version"] == 1, "invalid_version")


def parse_policy(policy):
    keys(policy, ("schema_version", "checks"))
    version(policy)
    checks = policy["checks"]
    require(isinstance(checks, dict) and checks and checks.keys() <= METRICS, "invalid_checks")
    parsed = {}
    for metric, check in checks.items():
        keys(
            check,
            ("mode", "min_observations"),
            ("max_increase", "max_relative_increase_bps", "allow_unavailable"),
        )
        mode = check["mode"]
        require(
            mode == "value" or (mode == "rate" and metric in COUNT_METRICS),
            "invalid_mode",
        )
        minimum = integer(check["min_observations"])
        require(minimum >= (20 if metric == "dns.matched_latency_p95_ns" else 1), "invalid_minimum")
        absolute = integer(check["max_increase"]) if "max_increase" in check else None
        relative = (
            integer(check["max_relative_increase_bps"])
            if "max_relative_increase_bps" in check
            else None
        )
        require(absolute is not None or relative is not None, "missing_threshold")
        optional = check.get("allow_unavailable", False)
        require(type(optional) is bool, "invalid_optional")
        parsed[metric] = (mode, minimum, absolute, relative, optional)
    return parsed


def parse_side(side):
    keys(side, ("input_coverage", "analysis_coverage", "metrics"))
    require(
        side["input_coverage"] == side["analysis_coverage"] == "complete",
        "incomplete_evidence",
    )
    raw = side["metrics"]
    require(isinstance(raw, dict) and raw.keys() <= METRICS, "invalid_metrics")
    result = {}
    for metric, record in raw.items():
        keys(record, ("status", "value", "observations"))
        observations = integer(record["observations"])
        if record["status"] == "unavailable":
            require(record["value"] is None and observations == 0, "invalid_unavailable")
            result[metric] = None
            continue
        require(record["status"] == "complete", "incomplete_evidence")
        value = integer(record["value"])
        if metric in COUNT_METRICS:
            require(value <= observations, "invalid_count")
        elif not observations:
            require(metric == "capture.wire_bytes" and value == 0, "invalid_observations")
        result[metric] = (value, observations)
    return result


def ratio(value):
    return {"numerator": str(value.numerator), "denominator": str(value.denominator)}


def quantity(record, mode):
    value, observations = record
    return Fraction(value * 1_000_000, observations) if mode == "rate" else Fraction(value)


def evaluate(policy, evidence):
    """Return (exit code, aggregate-only report): 0 pass, 1 breach, 2 invalid."""
    try:
        checks = parse_policy(policy)
        keys(evidence, ("schema_version", "comparable", "baseline", "candidate"))
        version(evidence)
        # The caller declares workload/profile/scope comparability. A complete
        # read alone cannot establish an equivalent before/after workload.
        require(evidence["comparable"] is True, "incomparable_evidence")
        baseline = parse_side(evidence["baseline"])
        candidate = parse_side(evidence["candidate"])
        rows = []
        evaluated = 0
        for metric, (mode, minimum, absolute, relative, optional) in sorted(checks.items()):
            require(metric in baseline and metric in candidate, "missing_metric")
            before, after = baseline[metric], candidate[metric]
            if before is None or after is None:
                require(optional and before is None and after is None, "unavailable_metric")
                rows.append({"metric": metric, "status": "skipped_unavailable"})
                continue
            require(min(before[1], after[1]) >= minimum, "insufficient_observations")
            b, a = quantity(before, mode), quantity(after, mode)
            delta = a - b
            relative_delta = delta * 10_000 / b if b else None
            abs_breach = absolute is not None and delta > absolute
            rel_breach = relative is not None and (relative_delta > relative if b else a > 0)
            evaluated += 1
            rows.append(
                {
                    "metric": metric,
                    "status": "breach" if abs_breach or rel_breach else "pass",
                    "mode": mode,
                    "unit": "rate_ppm"
                    if mode == "rate"
                    else (
                        "ns"
                        if metric == "dns.matched_latency_p95_ns"
                        else "bytes"
                        if metric == "capture.wire_bytes"
                        else "count"
                    ),
                    "baseline_comparison_value": ratio(b),
                    "candidate_comparison_value": ratio(a),
                    "baseline": {"value": str(before[0]), "observations": str(before[1])},
                    "candidate": {"value": str(after[0]), "observations": str(after[1])},
                    "min_observations": str(minimum),
                    "delta": ratio(delta),
                    "max_increase": None if absolute is None else str(absolute),
                    "relative_increase_bps": None
                    if relative_delta is None
                    else ratio(relative_delta),
                    "max_relative_increase_bps": None if relative is None else str(relative),
                    "zero_baseline": not b,
                    "absolute_breach": abs_breach,
                    "relative_breach": rel_breach,
                }
            )
        require(evaluated > 0, "no_evaluated_metrics")
    except Invalid as error:
        # Invalid or incomplete evidence takes precedence over any threshold breach.
        return 2, {"schema_version": 1, "status": "invalid", "reason": str(error)}
    breach = any(row["status"] == "breach" for row in rows)
    return int(breach), {
        "schema_version": 1,
        "status": "breach" if breach else "pass",
        "checks": rows,
    }


def unique_object(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, "duplicate_key")
        result[name] = value
    return result


def invalid_constant(_value):
    raise Invalid("invalid_json")


def load_json(path):
    try:
        with open(path, "rb") as stream:
            data = stream.read(MAX_BYTES + 1)
        require(len(data) <= MAX_BYTES, "input_too_large")
        return json.loads(
            data.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=invalid_constant
        )
    except Invalid:
        raise
    except (OSError, UnicodeError, ValueError, RecursionError):
        raise Invalid("invalid_json_or_file") from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", help="local versioned policy JSON")
    parser.add_argument("evidence", help="local precomputed aggregate evidence JSON")
    args = parser.parse_args()
    try:
        code, report = evaluate(load_json(args.policy), load_json(args.evidence))
    except Invalid as error:
        code, report = 2, {"schema_version": 1, "status": "invalid", "reason": str(error)}
    print(json.dumps(report, sort_keys=True, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
