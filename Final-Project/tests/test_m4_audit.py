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
