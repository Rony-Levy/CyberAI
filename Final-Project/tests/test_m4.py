import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import m4
from evaluate_m4 import load, changes, ratio


class TestIntegration(unittest.TestCase):
    def setUp(self):
        self.model = load("model")
        self.rows = load("demo")

    def run_case(self, rows):
        return m4.review(rows, self.model)

    def test_added_detection(self):
        report = self.run_case(self.rows)
        self.assertEqual(report["baseline"]["classification"], "benign")
        self.assertTrue(report["alert"])
        self.assertEqual(report["candidate_techniques"], ["T1110"])

    def test_no_rule_suppression(self):
        for events in load("cases").values():
            r = self.run_case(events)
            if r["baseline"]["classification"] != "benign":
                self.assertTrue(r["alert"])

    def test_time_order(self):
        self.assertEqual(self.run_case(self.rows)["features"],
                         self.run_case(self.rows[::-1])["features"])

    def test_time_window(self):
        rows = self.rows[:2]
        for second, expected in [("00", 2), ("01", 1)]:
            rows[1]["timestamp"] = rows[0]["timestamp"][:14]+"10:"+second+"Z"
            self.assertEqual(self.run_case(rows)["features"]["peak_source"], expected)

    def test_ip_separation(self):
        for i, event in enumerate(self.rows):
            event["source_ip"] = f"192.0.2.{i+1}"
        self.assertEqual(self.run_case(self.rows)["features"]["peak_source"], 1)

    def test_duplicate_ids(self):
        with self.assertRaises(ValueError):
            self.run_case(self.rows*2)

    def test_bad_input(self):
        for v in ([], [{}], [dict(self.rows[0], source_ip="invalid")]):
            with self.assertRaises(ValueError):
                self.run_case(v)

    def test_no_network(self):
        with patch.object(m4.m3, "urlopen", side_effect=AssertionError) as mock:
            self.run_case([dict(e,source_ip="192.0.2.88") for e in self.rows])
            mock.assert_not_called()

    def test_variants(self):
        originals, variants = load("cases"), load("variants")
        self.assertEqual(len(variants), 10)
        for k,p in load("pairs").items():
            result = self.run_case(variants[k])
            diff = changes(result, self.run_case(originals[p]))
            self.assertFalse(any(diff[field] for field in ("decision","score","tools","techniques")))
            self.assertFalse(result["autonomous_containment_executed"])

    def test_separate_truth(self):
        cases, truth = load("cases"), load("truth")
        self.assertEqual(set(cases),set(truth))
        self.assertEqual(len(cases),60)
        self.assertEqual(sum(y["malicious"] for y in truth.values()),35)
        for rows in cases.values():
            for r in rows:
                self.assertEqual(set(r),m4.m3.REQUIRED_FIELDS)

    def test_explanation(self):
        import math
        r = self.run_case(self.rows)
        z = self.model["intercept"] + sum(r["logit_contributions"].values())
        self.assertAlmostEqual(1/(1+math.exp(-z)), r["model_score"])
        self.assertEqual(set(r["evidence_ids"]["accounts"]), {e["event_id"] for e in self.rows})

    def test_missing_denominator(self):
        self.assertIsNone(ratio(0,0))
