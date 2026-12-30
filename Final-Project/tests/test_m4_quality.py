"""Regression checks for source isolation, audit coverage and timing study."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from evaluate_m4 import load
from m4 import review
from review_cases import check_labels, check_pairs, verify
from robustness_m4 import challenge, timed_review, training_rows, vector
from validation_m4 import generate


class Quality(unittest.TestCase):
    def setUp(self):
        self.model = load("model")
        self.a = load("demo")[:6]
        self.b = [dict(self.a[0], source_ip="198.51.100.8", user="other",
                       event_id=f"b{i}", timestamp=f"2026-11-03T01:00:0{i}Z",
                       event_type="failed_login" if i < 2 else "successful_login")
                  for i in range(3)]

    def test_no_cross_source_score(self):
        result = review(self.a + self.b, self.model)
        self.assertEqual(result["model_score"], max(review(x, self.model)["model_score"]
                                                   for x in (self.a, self.b)))
        self.assertFalse(result["model_alert"])
        self.assertEqual(len(result["source_decisions"]), 2)

    def test_source_evidence(self):
        rows = self.a + self.b
        owner = {e["event_id"]: e["source_ip"] for e in rows}
        result = review(rows, self.model)
        for d in result["source_decisions"]:
            for ids in d["evidence_ids"].values():
                self.assertTrue(all(owner[i] == d["source_ip"] for i in ids))
        result["source_decisions"][0]["model_score"] = 0
        with self.assertRaises(ValueError):
            verify(rows, result, self.model)

    def test_tie_is_stable(self):
        copy = [dict(e, source_ip="192.0.2.90", event_id="z"+e["event_id"]) for e in self.a]
        self.assertEqual(review(copy+self.a, self.model)["model_source"],
                         review(self.a+copy, self.model)["model_source"])

    def test_missing_label(self):
        truth = load("truth")
        del truth["C55"]
        with self.assertRaises(ValueError):
            check_labels(load("cases"), truth, "C")

    def test_orphan_label(self):
        inputs, truth = generate()
        truth["H61"] = truth["H01"]
        with self.assertRaises(ValueError):
            check_labels(inputs, truth, "H")

    def test_unknown_evidence(self):
        truth = load("truth")
        truth["C55"]["evidence_ids"].append("absent")
        with self.assertRaises(ValueError):
            check_labels(load("cases"), truth, "C")

    def test_variant_mutation(self):
        variants = load("variants")
        variants["V01"][0]["user"] = "unexpected"
        with self.assertRaises(ValueError):
            check_pairs(load("cases"), variants, load("pairs"))

    def test_disjoint_challenge(self):
        cases, labels = challenge()
        self.assertEqual(set(cases), set(labels))
        self.assertEqual(len(cases), 126)
        self.assertEqual(sum(t["malicious"] for t in labels.values()), 63)
        trained = {tuple(x[1:]) for x, _ in training_rows()}
        observed = {vector(review(rows, self.model)) for rows in cases.values()}
        self.assertEqual(len(observed), 21)
        self.assertTrue(observed.isdisjoint(trained))

    def test_timing_is_scoped(self):
        rows = self.a[:3] + [dict(e, source_ip="198.51.100.8") for e in self.a[3:]]
        self.assertFalse(timed_review(rows, self.model)["evidence"])

    def test_timing_retains_rules(self):
        for rows in load("cases").values():
            if review(rows, self.model)["baseline"]["classification"] != "benign":
                self.assertTrue(timed_review(rows, self.model)["alert"])

    def test_pace_boundary(self):
        from datetime import datetime, timedelta, timezone
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        for gap, expected in [(21, True), (22, False)]:
            rows = [dict(e, timestamp=(start+timedelta(seconds=gap*i)).isoformat())
                    for i, e in enumerate(self.a)]
            result = timed_review(rows, self.model, pace=True)
            self.assertEqual(bool(result["evidence"]), expected)

    def test_pace_separates_sources(self):
        rows = self.a[:3] + [dict(e, source_ip="198.51.100.8") for e in self.a[3:]]
        self.assertFalse(timed_review(rows, self.model, pace=True)["evidence"])

    def test_repeat_uses_new_events(self):
        original, _ = challenge()
        repeat, truth = challenge(seed=30122027)
        self.assertEqual(set(repeat), set(truth))
        self.assertEqual(len(repeat), 126)
        self.assertTrue(all(original[k] != v for k,v in repeat.items()))

    def test_documentation_addresses(self):
        from ipaddress import ip_address, ip_network
        from evaluate_m4 import DATA
        import json
        blocks = [ip_network(s) for s in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
        batches = list(load("cases").values()) + list(load("variants").values()) + [load("demo")]
        batches += list(generate()[0].values()) + list(challenge()[0].values())
        batches += [json.loads(p.read_text()) for p in (DATA.parent/"samples").glob("*.json")]
        for events in batches:
            for event in events:
                self.assertTrue(any(ip_address(event["source_ip"]) in block for block in blocks))
