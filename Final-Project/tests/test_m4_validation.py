"""Audit reproducibility, evidence links and the analyst boundary."""
import unittest
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from validation_m4 import generate, load, review
from evaluate_m4 import changes, metrics


class Validation(unittest.TestCase):
    def test_challenge_is_separate(self):
        cases, truth = generate()
        self.assertEqual((cases, truth), generate())
        self.assertEqual(len(cases), 60)
        self.assertEqual(sum(t["malicious"] for t in truth.values()), 35)
        self.assertEqual(set(cases), set(truth))
        self.assertTrue(set(cases).isdisjoint(load("cases")))
        for batches, labels in [(load("cases"), load("truth")), (cases, truth)]:
            self.assertEqual(sum(row["critical"] for row in labels.values()), 10)
            for key, events in batches.items():
                label = labels[key]
                self.assertEqual(set(label), {"family", "malicious", "critical", "severity",
                                              "techniques", "evidence_ids"})
                expected = "critical" if label["critical"] else "high" if label["malicious"] else "benign"
                self.assertEqual(label["severity"], expected)
                self.assertEqual(label["malicious"], bool(label["techniques"]))
                refs = label["evidence_ids"]
                self.assertTrue(refs)
                self.assertEqual(len(refs), len(set(refs)))
                self.assertTrue(set(refs) <= {e["event_id"] for e in events})
                self.assertTrue(all(set(label).isdisjoint(event) for event in events))
        primary, variants = load("truth"), load("variants")
        for variant, parent in load("pairs").items():
            self.assertTrue(set(primary[parent]["evidence_ids"]) <=
                            {e["event_id"] for e in variants[variant]})

    def test_evidence_and_safety(self):
        model = load("model")
        for k, events in (load("cases") | load("variants") | generate()[0]).items():
            with self.subTest(case=k):
                r = review(events, model)
                ids = {e["event_id"] for e in events}
                for key, support in r["evidence_ids"].items():
                    self.assertTrue(set(support) <= ids)
                    if r["features"][key]:
                        self.assertTrue(support)
                self.assertTrue(r["reason"] and r["analyst_step"] and r["baseline"]["rationale"])
                self.assertFalse(r["network_calls"] or r["autonomous_containment_executed"])

    def test_variant_risk_and_severity(self):
        model, clean, variants = load("model"), load("cases"), load("variants")
        for key, parent in load("pairs").items():
            diff = changes(review(variants[key], model), review(clean[parent], model))
            self.assertFalse(diff["risk"] or diff["severity"])

    def test_ambiguous_pair(self):
        model, cases = load("model"), load("cases")
        a, b = (review(cases[k], model) for k in ["C19", "C55"])
        self.assertEqual(a["features"], b["features"])
        self.assertEqual(a["model_score"], b["model_score"])
        self.assertNotEqual(load("truth")["C19"]["malicious"], load("truth")["C55"]["malicious"])

    def test_critical_and_timing(self):
        model = load("model")
        for cases, truth in [(load("cases"), load("truth")), generate()]:
            rows = {k: review(v, model) for k, v in cases.items()}
            m = metrics(rows, truth, True)
            self.assertEqual(m["critical_recall"], 1)
            self.assertLessEqual(m["min_ms"], m["median_ms"])
            self.assertLessEqual(m["median_ms"], m["p95_ms"])
            self.assertLessEqual(m["p95_ms"], m["max_ms"])
