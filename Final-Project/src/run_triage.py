import argparse
import json
import os
import re
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from urllib.parse import urlencode
from pathlib import Path
from urllib.request import Request, urlopen

WINDOW = timedelta(minutes=10)
# Synthetic fixture scores only. Unknown addresses have no simulated evidence.
SIMULATED_SCORES = {"203.0.113.44": 78}

REQUIRED_FIELDS = {
    "event_id",
    "timestamp",
    "source_ip",
    "user",
    "hostname",
    "process",
    "command_line",
    "event_type",
}

SUSPICIOUS_PS_PATTERNS = [
    r"-encodedcommand\b",
    r"\benc\b",
    r"invoke-webrequest",
    r"downloadstring",
    r"frombase64string",
    r"bypass",
]


def load_env_file(env_path: Path) -> None:
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def validate_and_normalize(events: list[dict]) -> list[dict]:
    if not isinstance(events, list) or not events:
        raise ValueError("Input JSON must be a non-empty list of log events.")
    normalized = []
    for idx, evt in enumerate(events):
        if not isinstance(evt, dict):
            raise ValueError(f"Event at index {idx} must be an object.")
        missing = REQUIRED_FIELDS - set(evt.keys())
        if missing:
            raise ValueError(f"Event at index {idx} missing fields: {sorted(missing)}")
        for field in sorted(REQUIRED_FIELDS):
            value = evt[field]
            if not isinstance(value, str) or (field != "command_line" and not value.strip()):
                raise ValueError(f"Invalid {field} at index {idx}")
        try:
            timestamp = parse_time(evt["timestamp"])
            address = str(ip_address(evt["source_ip"]))
            if "%" in address:
                raise ValueError("Scoped IPs are unsupported")
        except ValueError as exc:
            raise ValueError(f"Invalid timestamp or IP at index {idx}: {exc}") from exc
        normalized.append(
            {
                "event_id": str(evt["event_id"]),
                "timestamp": timestamp.isoformat().replace("+00:00", "Z"),
                "source_ip": address,
                "user": str(evt["user"]),
                "hostname": str(evt["hostname"]),
                "process": str(evt["process"]).lower(),
                "command_line": str(evt["command_line"]),
                "event_type": str(evt["event_type"]).lower(),
            }
        )
    return sorted(normalized, key=lambda e: parse_time(e["timestamp"]))


def parse_time(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts.removesuffix("Z") + ("+00:00" if ts.endswith("Z") else ""))
    if dt.tzinfo is None:
        raise ValueError("An explicit UTC offset or Z is required")
    return dt.astimezone(timezone.utc)


def is_off_hours(ts: str) -> bool:
    hour = parse_time(ts).hour
    return hour < 6 or hour >= 22


def eligible_for_lookup(ip: str) -> bool:
    addr = ip_address(ip)
    target = getattr(addr, "ipv4_mapped", None) or addr
    return target.is_global and not target.is_multicast


def enrich_ip_abuseipdb(ip: str, api_key: str | None, timeout: float = 3.0) -> dict:
    public = eligible_for_lookup(ip)
    if not api_key or not public:
        return {
            "ip": ip,
            "source": "simulated" if not api_key else "skipped_non_public",
            "abuse_confidence_score": SIMULATED_SCORES.get(ip, 0) if not api_key else 0,
            "note": ("Offline fixture score only. Unknown addresses contribute no points."
                     if not api_key else "Non-public address. No request sent."),
        }
    query = urlencode({"ipAddress": ip, "maxAgeInDays": 90})
    url = f"https://api.abuseipdb.com/api/v2/check?{query}"
    req = Request(url, headers={"Key": api_key, "Accept": "application/json"})
    try:
        with urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            score = payload["data"]["abuseConfidenceScore"]
            if type(score) is not int or not 0 <= score <= 100:
                raise ValueError("Invalid score")
            return {
                "ip": ip,
                "source": "abuseipdb_live",
                "abuse_confidence_score": score,
            }
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return {
            "ip": ip,
            "source": "unavailable",
            "abuse_confidence_score": 0,
            "error": type(exc).__name__,
        }


def analyze_events(events: list[dict], ti_results: list[dict]) -> dict:
    failures = defaultdict(deque)
    success_events = []
    suspicious_ps = []
    mitre_techniques = set()
    evidence = []

    for evt in events:
        key = (evt["source_ip"], evt["user"])
        now = parse_time(evt["timestamp"])
        recent = failures[key]
        while recent and now - recent[0] > WINDOW:
            recent.popleft()
        if evt["event_type"] == "failed_login":
            recent.append(now)
            if len(recent) >= 3:
                mitre_techniques.add("T1110")
                evidence.append(f"{evt['event_id']}: repeated failed_login from {evt['source_ip']} for {evt['user']}")
        elif evt["event_type"] == "successful_login":
            success_events.append(evt)
            if is_off_hours(evt["timestamp"]) and len(recent) >= 3:
                mitre_techniques.add("T1078")
                evidence.append(f"{evt['event_id']}: off-hours successful_login after brute-force ({evt['timestamp']})")

            recent.clear()

        cmd_lower = evt["command_line"].lower()
        if "powershell" in evt["process"] or "powershell" in cmd_lower:
            if any(re.search(pat, cmd_lower) for pat in SUSPICIOUS_PS_PATTERNS):
                suspicious_ps.append(evt)
                mitre_techniques.add("T1059.001")
                evidence.append(f"{evt['event_id']}: suspicious PowerShell command -> {evt['command_line']}")

    max_ti = max((item.get("abuse_confidence_score", 0) for item in ti_results), default=0)

    risk_score = 0
    if "T1110" in mitre_techniques:
        risk_score += 30
    if "T1078" in mitre_techniques:
        risk_score += 25
    if "T1059.001" in mitre_techniques:
        risk_score += 30
    if max_ti >= 70:
        risk_score += 15
    elif max_ti >= 40:
        risk_score += 8

    risk_score = min(100, risk_score)

    if risk_score >= 80:
        severity = "Critical"
        classification = "malicious"
    elif risk_score >= 55:
        severity = "High"
        classification = "malicious"
    elif risk_score >= 30:
        severity = "Medium"
        classification = "suspicious"
    else:
        severity = "Low"
        classification = "benign"

    recommendations = (
        ["Review source IP and consider containment with analyst approval", "Inspect session logs and assess whether a credential reset is warranted"]
        if classification in {"malicious", "suspicious"}
        else ["No containment required; log for routine baseline monitoring"]
    )

    return {
        "mode": "baseline_prototype",
        "autonomous_containment_executed": False,
        "classification": classification,
        "severity": severity,
        "risk_score": risk_score,
        "mitre_techniques": sorted(mitre_techniques),
        "event_count": len(events),
        "successful_logins": len(success_events),
        "suspicious_powershell_count": len(suspicious_ps),
        "threat_intelligence": ti_results,
        "evidence": evidence or ["No high-risk correlation rules triggered in baseline checks."],
        "rationale": (
            f"Detected {len(mitre_techniques)} MITRE technique(s) with max TI confidence {max_ti}; "
            "final remediation requires human-in-the-loop review."
        ),
        "recommended_actions": recommendations,
    }


def main() -> None:
    start = time.perf_counter()
    parser = argparse.ArgumentParser(description="AI SOC Analyst M3 baseline triage runner")
    parser.add_argument("--input", required=True, help="Path to normalized JSON log events")
    parser.add_argument("--out", required=True, help="Path to output JSON report")
    parser.add_argument("--live", action="store_true", help="Check public IPs via AbuseIPDB if configured")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    load_env_file(repo_root / ".env")

    try:
        raw_events = json.loads(Path(args.input).read_text(encoding="utf-8"))
        events = validate_and_normalize(raw_events)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    api_key = os.getenv("ABUSEIPDB_API_KEY") if args.live else None
    unique_ips = sorted({evt["source_ip"] for evt in events})
    ti_results = [enrich_ip_abuseipdb(ip, api_key) for ip in unique_ips]

    report = analyze_events(events, ti_results)
    report["elapsed_seconds"] = round(time.perf_counter() - start, 3)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Saved report to {out_path} (classification={report['classification']}, risk_score={report['risk_score']})")


if __name__ == "__main__":
    main()
