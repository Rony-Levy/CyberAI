import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import URLError

import pipeline as p
from run import build, OUT, load


class Workflow(unittest.TestCase):
    def setUp(self):
        self.events = load("demo")
        self.model = p.model()

    def test_replay_twice_without_network(self):
        with patch("pipeline.build_opener", side_effect=AssertionError), \
                patch.object(p.m3, "urlopen", side_effect=AssertionError):
            a,b = build(),build()
        self.assertEqual(a,b)
        for name, data in a.items():
            self.assertEqual(data,(OUT/name).read_bytes().replace(b"\r\n",b"\n"))

    def test_labels_do_not_enter_inference(self):
        changed = [dict(r, malicious=False, family="routine") for r in self.events]
        self.assertEqual(p.triage(self.events,self.model), p.triage(changed,self.model))

    def test_order_and_evidence(self):
        a = p.triage(self.events,self.model)
        self.assertEqual(a,p.triage(self.events[::-1],self.model))
        self.assertEqual(a["queue"],"urgent")
        self.assertFalse(a["containment_executed"])
        self.assertEqual(a["reviewer_status"],"pending")
        self.assertEqual(a["timed_evidence"][a["model_source"]]["ids"],["e1","e2","e3","e4","e5"])

    def test_handoff(self):
        samples = p.read(OUT/"walkthrough.json")
        self.assertEqual(samples["critical"]["baseline"]["risk_score"],100)
        self.assertEqual(samples["routine"]["queue"],"routine")
        self.assertEqual(samples["H37"]["queue"],"watch")

    def test_reported_feedback(self):
        result = json.loads(build()["evaluation.json"])
        cases = result["original"]["cases"]
        recovered = {k for k,r in cases.items() if r["malicious"] and not r["M3"] and r["M4"]}
        self.assertEqual(recovered,{"C09","C15","C30","C44","C58"})
        self.assertTrue(all(cases[k]["M5"] for k in recovered))
        h = result["validation"]
        for detector,fp in [("M4",4),("M5",2)]:
            self.assertEqual(h[detector]["counts"]["FP"],fp)
            self.assertEqual(h[detector]["counts"]["TP"],32)
        self.assertEqual(set(h["watch"]),{"H15","H37","H39"})
        self.assertIn("H15",h["M5"]["errors"])
        self.assertNotIn("H14",h["M5"]["errors"])
        self.assertIsNone(result["live"]["metrics"])

    def test_invalid_batch(self):
        for rows in ([],{},[{}],self.events*2,self.events*300,
                     [dict(self.events[0],timestamp="2026-01-01T10:00:00")],
                     [dict(self.events[0],source_ip="invalid")],
                     [dict(self.events[0],event_type="unsupported")]):
            with self.subTest(size=len(rows)),self.assertRaises(p.Stop):
                p.triage(rows,self.model)

    def test_model_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td)/"absent.json"
            with self.assertRaisesRegex(p.Stop,"MODEL_UNAVAILABLE"):
                p.model(path)
            path.write_text("{}")
            with self.assertRaisesRegex(p.Stop,"MODEL_MISMATCH"):
                p.model(path)

    def test_cli_error_then_recovery(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"input.json"
            args=[sys.executable,str(p.ROOT/"m5/run.py"),"--input",str(path)]
            for invalid in ("{private-text", "[]"+" "*2000000):
                path.write_text(invalid)
                result=subprocess.run(args,capture_output=True,text=True)
                self.assertEqual(result.returncode,2)
                self.assertFalse(result.stdout)
                self.assertNotIn("private-text",result.stderr)
                self.assertIsNone(json.loads(result.stderr)["decision"])
            path.write_text(json.dumps(self.events))
            self.assertEqual(json.loads(subprocess.check_output(args))["queue"],"urgent")

    @patch("pipeline.build_opener")
    def test_offline_ignores_key(self, opener):
        with patch.dict(os.environ,ABUSEIPDB_API_KEY="dummy"):
            self.assertEqual(p.triage(self.events,self.model)["network_calls"],0)
        opener.assert_not_called()

    @patch("pipeline.build_opener")
    def test_scope_blocks_before_io(self, opener):
        ip = self.events[0]["source_ip"]
        for opts in (dict(live=True),dict(allowed=ip),dict(live=True,allowed=ip),
                     dict(live=True,allowed="192.0.2.20")):
            with self.assertRaises(p.Stop):
                p.triage(self.events,self.model,**opts)
        opener.assert_not_called()

    @patch("pipeline.m3.eligible_for_lookup",return_value=True)
    @patch("pipeline.build_opener")
    def test_mock_provider_only(self, opener, eligible):
        ip = self.events[0]["source_ip"]
        with patch.dict(os.environ,ABUSEIPDB_API_KEY=""):
            with self.assertRaisesRegex(p.Stop,"LIVE_KEY_MISSING"):
                p.triage(self.events,self.model,live=True,allowed=ip)
        opener.assert_not_called()
        with patch.dict(os.environ,ABUSEIPDB_API_KEY="dummy"):
            call = opener.return_value.open
            response = call.return_value.__enter__.return_value
            response.read.return_value=json.dumps({"data":{"ipAddress":ip,"abuseConfidenceScore":80}}).encode()
            r = p.triage(self.events,self.model,live=True,allowed=ip)
            call.assert_called_once()
            self.assertEqual(call.call_args.kwargs["timeout"],3)
            self.assertIsNone(call.call_args.args[0].data)
            self.assertEqual(r["baseline"]["risk_score"],15)
            self.assertNotIn("dummy",json.dumps(r))
            self.assertIsNone(p.NoRedirect().redirect_request())
            for data in ({}, {"ipAddress":ip,"abuseConfidenceScore":True},
                         {"ipAddress":ip,"abuseConfidenceScore":101},
                         {"ipAddress":"192.0.2.15","abuseConfidenceScore":70}):
                response.read.return_value=json.dumps({"data":data}).encode()
                with self.assertRaisesRegex(p.Stop,"LIVE_UNAVAILABLE"):
                    p.triage(self.events,self.model,live=True,allowed=ip)
            for fault in (TimeoutError(),URLError("offline")):
                call.side_effect=fault
                with self.assertRaisesRegex(p.Stop,"LIVE_UNAVAILABLE"):
                    p.triage(self.events,self.model,live=True,allowed=ip)

    def test_stream_reads_one_at_a_time(self):
        from diagnostics import stream
        seen = []
        def source():
            for row in p.validate(self.events):
                seen.append(row)
                yield row
        updates = stream(source(),self.model)
        self.assertEqual(next(updates)["step"],1)
        self.assertEqual(len(seen),1)
        self.assertEqual(list(updates)[-1]["queue"],"urgent")

    def test_stream_rejects_late_event(self):
        from diagnostics import stream
        with self.assertRaisesRegex(p.Stop,"OUT_OF_ORDER"):
            list(stream(p.validate(self.events)[::-1],self.model))

    def test_diagnostic_coverage(self):
        report = json.loads(build()["evaluation.json"])
        for group,diag in report["diagnostics"].items():
            rows = report[group]["cases"]
            expected = {k for k,r in rows.items() if r["malicious"] and not r["M5"]}
            self.assertEqual(set(diag["misses"]),expected)
            self.assertEqual(diag["sensitivity"][0]["changed"],[])

    def test_diagnostic_boundaries(self):
        report = json.loads(build()["evaluation.json"])["diagnostics"]
        h = report["validation"]["misses"]
        self.assertEqual(h["H57"]["shortest_five_s"],80)
        self.assertEqual(h["H07"]["shortest_five_s"],81)
        self.assertAlmostEqual(h["H15"]["best_seven_mean_s"],199/6)
        self.assertEqual(report["stress"]["misses"]["S22"]["shortest_five_s"],85)
        self.assertEqual(report["validation"]["sensitivity"][2]["fp"],3)
