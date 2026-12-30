import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src import run_triage as app

ROOT = Path(__file__).resolve().parents[1]


def sample(name):
    return json.loads((ROOT / "data/samples" / f"sample_{name}.json").read_text())


def analyze(events):
    return app.analyze_events(app.validate_and_normalize(events), [])


class BaselineTests(unittest.TestCase):
    def check_cli(self, name, score, label):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "reports/report.json"
            subprocess.run([sys.executable, "src/run_triage.py", "--input",
                            f"data/samples/sample_{name}.json", "--out", str(out)],
                           check=True, cwd=ROOT, capture_output=True)
            report = json.loads(out.read_text())
        expected = json.loads((ROOT / f"outputs/samples/{name}_report.json").read_text())
        self.assertEqual((report["risk_score"], report["classification"]), (score, label))
        self.assertFalse(report["autonomous_containment_executed"])
        for item in (report, expected):
            self.assertGreaterEqual(item.pop("elapsed_seconds"), 0)
        self.assertEqual(report, expected)

    def test_benign(self):
        self.check_cli("benign", 0, "benign")

    def test_malicious(self):
        self.check_cli("malicious", 100, "malicious")

    def test_reversed(self):
        events = sample("malicious")
        self.assertEqual(analyze(events), analyze(events[::-1]))

    def test_boundary(self):
        events = sample("malicious")[:3]
        events[-1]["timestamp"] = "2026-12-20T02:21:04Z"
        self.assertEqual(analyze(events)["risk_score"], 30)
        events[-1]["timestamp"] = "2026-12-20T02:21:05Z"
        self.assertEqual(analyze(events)["risk_score"], 0)

    def test_separate_accounts(self):
        events = sample("malicious")[:3]
        events[-1]["user"] = "other"
        self.assertEqual(analyze(events)["risk_score"], 0)

    def test_success_clears_failures(self):
        events = sample("malicious")[:4]
        events.append(dict(events[-1], event_id="next", timestamp="2026-12-20T02:13:45Z"))
        self.assertEqual(len(analyze(events)["evidence"]), 2)

    def test_utc(self):
        self.assertTrue(app.is_off_hours("2026-12-20T07:00:00+02:00"))
        self.assertFalse(app.is_off_hours("2026-12-20T06:00:00Z"))

    def test_invalid_input(self):
        event = sample("benign")[0]
        for events in ([], {}, [None], [{}], [dict(event, timestamp="bad")],
                       [dict(event, source_ip="bad")], [dict(event, user=None)]):
            with self.subTest(events=events), self.assertRaises(ValueError):
                app.validate_and_normalize(events)

    @patch.object(app, "urlopen")
    def test_non_public(self, client):
        for ip in ("203.0.113.44", "172.16.2.4", "10.0.1.1", "192.168.0.1", "::1", "fd00::1", "127.0.0.1"):
            self.assertEqual(app.enrich_ip_abuseipdb(ip, "test")["source"], "skipped_non_public")
        client.assert_not_called()

    def test_unknown_address(self):
        self.assertEqual(app.enrich_ip_abuseipdb("192.0.2.88", None)["abuse_confidence_score"], 0)

    @patch.object(app, "urlopen", side_effect=TimeoutError)
    def test_timeout(self, client):
        with patch.object(app, "eligible_for_lookup", return_value=True):
            result = app.enrich_ip_abuseipdb("192.0.2.88", "test")
        self.assertEqual(result["source"], "unavailable")
        self.assertEqual(result["abuse_confidence_score"], 0)

    @patch.object(app, "urlopen")
    def test_mock_live(self, client):
        client.return_value.__enter__.return_value.read.return_value = b'{"data":{"abuseConfidenceScore":74}}'
        with patch.object(app, "eligible_for_lookup", return_value=True):
            result = app.enrich_ip_abuseipdb("192.0.2.88", "test")
        self.assertEqual(result["abuse_confidence_score"], 74)
