"""M5 | Read-only triage. Only an explicit, authorized single-IP lookup can go online."""
import json
import os
import sys
from hashlib import sha256
from pathlib import Path
from urllib.request import HTTPRedirectHandler, Request, build_opener
from urllib.parse import urlencode
from http.client import HTTPException

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import m4
from robustness_m4 import timed_review
from m4 import m3

MODEL_ID = "97b8d6c5fc8db94f11b1872823b5123c945ff5d3004e67e084869d9e6eb5cffc"


class Stop(Exception):
    """Public error codes intentionally exclude raw events and credentials."""


def model(path=m4.MODEL):
    try:
        raw = path.read_bytes().replace(b"\r\n", b"\n")
    except OSError:
        raise Stop("MODEL_UNAVAILABLE") from None
    if sha256(raw).hexdigest() != MODEL_ID:
        raise Stop("MODEL_MISMATCH")
    return json.loads(raw)


def read(path):
    try:
        if path.stat().st_size > 2_000_000:
            raise Stop("INPUT_TOO_LARGE")
        return json.loads(path.read_bytes())
    except OSError:
        raise Stop("INPUT_UNAVAILABLE") from None
    except (ValueError, RecursionError):
        raise Stop("INVALID_JSON") from None


def validate(raw):
    if isinstance(raw, list) and len(raw) > 2000:
        raise Stop("TOO_MANY_EVENTS")
    try:
        rows = m3.validate_and_normalize(raw)
    except (ValueError, TypeError, OverflowError):
        raise Stop("INVALID_EVENT") from None
    if len({r["event_id"] for r in rows}) != len(rows):
        raise Stop("DUPLICATE_ID")
    if any(r["event_type"] not in {"failed_login", "successful_login", "process_start", "process_creation"} for r in rows):
        raise Stop("UNKNOWN_EVENT_TYPE")
    return rows


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def lookup(rows, allowed):
    sources = {r["source_ip"] for r in rows}
    if sources != {allowed} or not m3.eligible_for_lookup(allowed):
        raise Stop("LIVE_SCOPE_DENIED")
    key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    if not key:
        raise Stop("LIVE_KEY_MISSING")
    query = urlencode({"ipAddress": allowed, "maxAgeInDays": 90})
    try:
        req = Request("https://api.abuseipdb.com/api/v2/check?" + query,
                      headers={"Key": key, "Accept": "application/json"})
        with build_opener(NoRedirect()).open(req, timeout=3) as reply:
            data = json.loads(reply.read(65537))["data"]
            score = data["abuseConfidenceScore"]
            if data["ipAddress"] != allowed or type(score) is not int or not 0 <= score <= 100:
                raise ValueError
    except (OSError, HTTPException, ValueError, TypeError, KeyError, RecursionError):
        raise Stop("LIVE_UNAVAILABLE") from None
    return [{"ip": allowed, "source": "abuseipdb_live", "abuse_confidence_score": score}]


def triage(raw, fitted, *, live=False, allowed=None):
    rows = validate(raw)
    if live and not allowed:
        raise Stop("LIVE_SCOPE_DENIED")
    if not live and allowed is not None:
        raise Stop("LIVE_FLAG_REQUIRED")
    # Both controls run offline. Use only the authentication evidence from the
    # timing experiment, then combine it with the baseline of the selected mode.
    control = m4.review(rows, fitted)
    signals = timed_review(rows, fitted)["evidence"]
    base = m3.analyze_events(rows, lookup(rows, allowed)) if live else control["baseline"]
    rule = base["classification"] != "benign"
    alert = rule or bool(signals)
    watch = not alert and control["model_alert"]
    queue = "urgent" if alert else "watch" if watch else "routine"
    reason = ("Rule and timed authentication evidence" if rule and signals else
              "M3 rule retained" if rule else "Timed cross-account failures" if signals else
              "High model score without a confirmed burst" if watch else "No alert threshold met")
    action = ("Check session history and ownership before escalation." if alert else
              "Check for a shared gateway or slow attack in the next review." if watch else
              "Retain for routine monitoring.")
    techniques = set(base["mitre_techniques"])
    if signals:
        techniques.add("T1110")
    if rule:
        techniques.update(control["candidate_techniques"])
    return dict(mode="live" if live else "offline", baseline=base,
                model_source=control["model_source"], model_score=control["model_score"],
                sources=control["source_decisions"], timed_evidence=signals,
                classification=base["classification"] if rule else "suspicious" if alert else "benign",
                alert=alert, queue=queue, reason=reason, candidate_techniques=sorted(techniques),
                recommendation=action, reviewer_status="pending", containment_executed=False,
                network_calls=int(live), offline_m4_alert=control["alert"])
