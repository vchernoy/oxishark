"""Deterministic capture-regression policy tests (no capture producer needed)."""

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from capture_policy import MAX_BYTES, evaluate

HERE = Path(__file__).resolve().parent
EXAMPLES = HERE / "capture-policy-examples"
POLICY = json.loads((EXAMPLES / "policy.json").read_text())
EVIDENCE = json.loads((EXAMPLES / "evidence.json").read_text())
DNS = "dns.error_replies"
WIRE = "capture.wire_bytes"


class CapturePolicy(unittest.TestCase):
    def setUp(self):
        self.policy = copy.deepcopy(POLICY)
        self.evidence = copy.deepcopy(EVIDENCE)

    def metric(self, side="candidate", metric=DNS):
        return self.evidence[side]["metrics"][metric]

    def result(self):
        return evaluate(self.policy, self.evidence)

    def invalid(self, reason):
        self.assertEqual(
            self.result(), (2, {"schema_version": 1, "status": "invalid", "reason": reason})
        )

    def test_example_exact_thresholds_and_repeat(self):
        code, report = self.result()
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], "pass")
        self.assertEqual(len(report["checks"]), 6)
        self.assertEqual(self.result(), (code, report))

    def test_single_controlled_regression(self):
        self.metric()["value"] = "7"
        code, report = self.result()
        self.assertEqual(code, 1)
        bad = [row for row in report["checks"] if row["status"] == "breach"]
        self.assertEqual([row["metric"] for row in bad], [DNS])
        self.assertTrue(bad[0]["absolute_breach"])
        self.assertTrue(bad[0]["relative_breach"])

    def test_rate_normalizes_unequal_denominators_without_rounding(self):
        self.policy["checks"][DNS] = {"mode": "rate", "min_observations": "1", "max_increase": "1"}
        self.metric("baseline").update(value="1", observations="3")
        self.metric().update(value="2", observations="6")
        self.assertEqual(self.result()[0], 0)
        self.metric().update(value="2000001", observations="6000000")
        self.assertEqual(self.result()[0], 0)  # 1/6 ppm increase
        self.metric().update(value="2000007")
        self.assertEqual(self.result()[0], 1)  # 7/6 ppm increase

    def test_zero_baseline_relative_policy(self):
        self.metric("baseline")["value"] = "0"
        self.metric()["value"] = "0"
        self.assertEqual(self.result()[0], 0)
        self.metric()["value"] = "1"
        code, report = self.result()
        self.assertEqual(code, 1)
        row = next(row for row in report["checks"] if row["metric"] == DNS)
        self.assertIsNone(row["relative_increase_bps"])
        self.assertTrue(row["zero_baseline"])
        self.assertTrue(row["relative_breach"])

    def test_missing_incomplete_and_incomparable_are_invalid_even_with_breach(self):
        self.metric()["value"] = "7"
        self.evidence["candidate"]["input_coverage"] = "incomplete"
        self.invalid("incomplete_evidence")
        self.evidence["candidate"]["input_coverage"] = "complete"
        self.evidence["comparable"] = False
        self.invalid("incomparable_evidence")
        self.evidence["comparable"] = True
        del self.evidence["baseline"]["metrics"][WIRE]
        self.invalid("missing_metric")

    def test_insufficient_observations(self):
        self.metric()["observations"] = "99"
        self.invalid("insufficient_observations")
        self.metric().update(value="0", observations="0")
        self.invalid("insufficient_observations")

    def test_explicit_optional_unavailability_only_on_both_sides(self):
        for side in ("baseline", "candidate"):
            self.metric(side).update(status="unavailable", value=None, observations="0")
        self.invalid("unavailable_metric")
        self.policy["checks"][DNS]["allow_unavailable"] = True
        code, report = self.result()
        self.assertEqual(code, 0)
        self.assertIn({"metric": DNS, "status": "skipped_unavailable"}, report["checks"])
        self.policy["checks"] = {DNS: self.policy["checks"][DNS]}
        self.invalid("no_evaluated_metrics")
        self.metric().update(status="complete", value="0", observations="100")
        self.invalid("unavailable_metric")

    def test_invalid_policy_and_evidence(self):
        variants = [
            ("mode", "other", "invalid_mode"),
            ("min_observations", "0", "invalid_minimum"),
            ("min_observations", True, "invalid_integer"),
            ("max_increase", "18446744073709551616", "invalid_integer"),
            ("allow_unavailable", 1, "invalid_optional"),
        ]
        for key, value, reason in variants:
            with self.subTest(key=key, value=value):
                self.policy = copy.deepcopy(POLICY)
                self.policy["checks"][DNS][key] = value
                self.invalid(reason)
        self.policy = copy.deepcopy(POLICY)
        self.metric().update(value="101")
        self.invalid("invalid_count")

    def test_dns_p95_policy_requires_at_least_twenty_samples(self):
        metric = "dns.matched_latency_p95_ns"
        self.policy["checks"][metric]["min_observations"] = "19"
        self.invalid("invalid_minimum")
        self.policy["checks"][metric]["min_observations"] = "20"
        self.metric(metric=metric)["observations"] = "19"
        self.invalid("insufficient_observations")

    def test_u64_no_float_rounding(self):
        self.policy["checks"][WIRE] = {
            "mode": "value",
            "min_observations": "1",
            "max_increase": "0",
        }
        self.metric("baseline", WIRE)["value"] = "18446744073709551614"
        self.metric("candidate", WIRE)["value"] = "18446744073709551615"
        self.assertEqual(self.result()[0], 1)

    def test_invalid_shape_and_no_arbitrary_text_in_report(self):
        self.evidence["secret-customer"] = "private/path"
        code, report = self.result()
        self.assertEqual(code, 2)
        self.assertNotIn("private", json.dumps(report))
        self.assertNotIn("secret", json.dumps(report))


class Command(unittest.TestCase):
    def test_cli(self):
        r = subprocess.run(
            [
                sys.executable,
                HERE / "capture_policy.py",
                EXAMPLES / "policy.json",
                EXAMPLES / "evidence.json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["status"], "pass")

    def test_cli_breach_and_repeat(self):
        data = copy.deepcopy(EVIDENCE)
        data["candidate"]["metrics"][DNS]["value"] = "7"
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "candidate.json"
            p.write_text(json.dumps(data))
            cmd = [sys.executable, HERE / "capture_policy.py", EXAMPLES / "policy.json", p]
            first = subprocess.run(cmd, capture_output=True, text=True, check=False)
            second = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(first.returncode, 1, first.stderr)
            self.assertEqual(json.loads(first.stdout)["status"], "breach")
            self.assertEqual((first.returncode, first.stdout), (second.returncode, second.stdout))

    def test_cli_invalid_inputs_no_details_or_paths(self):
        for data, reason in [
            (b'{"schema_version":1,"schema_version":1}', "duplicate_key"),
            (b'{"value": NaN}', "invalid_json"),
            (b"x" * (MAX_BYTES + 1), "input_too_large"),
            (b"private/customer/path", "invalid_json_or_file"),
            (b"[" * 2000 + b"]" * 2000, ("invalid_json_or_file", "invalid_shape")),
        ]:
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp) / "secret-customer.json"
                p.write_bytes(data)
                r = subprocess.run(
                    [sys.executable, HERE / "capture_policy.py", EXAMPLES / "policy.json", p],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r.returncode, 2)
                self.assertIn(
                    json.loads(r.stdout)["reason"],
                    reason if isinstance(reason, tuple) else (reason,),
                )
                self.assertNotIn("secret-customer", r.stdout + r.stderr)
                self.assertNotIn("private/customer/path", r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
