import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from review_cases import DATA, read, verify
from m4 import review


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.model = read(DATA/"model.json")
        self.events = read(DATA/"demo.json")
        self.report = review(self.events, self.model)

    def check(self):
        return verify(self.events, self.report, self.model)

    def test_original(self):
        self.assertEqual(sum(self.check().values()), 0)
        self.assertTrue(self.report["model_alert"])

    def test_bad_risk(self):
        self.report["baseline"]["risk_score"] += 1
        with self.assertRaisesRegex(ValueError, "Rule score"):
            self.check()

    def test_unknown_event(self):
        self.report["evidence_ids"]["accounts"].append("unknown")
        with self.assertRaisesRegex(ValueError, "evidence"):
            self.check()

    def test_modified_score(self):
        self.report["model_score"] = 0
        with self.assertRaisesRegex(ValueError, "Decision"):
            self.check()

    def test_modified_decision(self):
        self.report["alert"] = False
        with self.assertRaisesRegex(ValueError, "Decision"):
            self.check()

    def test_severity(self):
        self.report["baseline"]["severity"] = "Critical"
        with self.assertRaisesRegex(ValueError, "severity"):
            self.check()

    def test_removed_mapping(self):
        self.report["candidate_techniques"] = []
        with self.assertRaisesRegex(ValueError, "candidate_techniques"):
            self.check()

    def test_added_mapping(self):
        self.report["candidate_techniques"].append("T1078")
        with self.assertRaisesRegex(ValueError, "candidate_techniques"):
            self.check()

    def test_recommendations(self):
        self.report["baseline"]["recommended_actions"] = []
        with self.assertRaisesRegex(ValueError, "recommended_actions"):
            self.check()

    def test_blank_or_altered_step(self):
        for step in ("", "Dismiss without review"):
            self.report["analyst_step"] = step
            with self.assertRaisesRegex(ValueError, "analyst_step"):
                self.check()

    def test_missing_field(self):
        del self.report["reason"]
        with self.assertRaisesRegex(ValueError, "missing field"):
            self.check()

    def test_valid_id_wrong_evidence(self):
        self.report["evidence_ids"]["accounts"].pop()
        with self.assertRaisesRegex(ValueError, "evidence_ids"):
            self.check()

    def test_recorded_time_can_vary(self):
        self.report["total_ms"] += 1
        self.assertEqual(sum(self.check().values()), 0)
