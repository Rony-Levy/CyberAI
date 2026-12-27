"""Compare integrated output with the original M3 reference files."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import m4


class ReferenceReports(unittest.TestCase):
    def compare(self, name):
        events = json.loads((ROOT / f"data/samples/sample_{name}.json").read_text())
        expected = json.loads((ROOT / f"outputs/samples/{name}_report.json").read_text())
        expected.pop("elapsed_seconds")
        actual = m4.review(events, json.loads(m4.MODEL.read_text()))
        self.assertEqual(actual["baseline"], expected)
        self.assertEqual(actual["alert"], name == "malicious")

    def test_benign_reference(self):
        self.compare("benign")

    def test_malicious_reference(self):
        self.compare("malicious")
