"""Read-only AI triage. Python 3.10+, standard library only."""
import argparse
import json
import math
from collections import defaultdict, deque
from pathlib import Path
from time import perf_counter

import run_triage as m3

ROOT = Path(__file__).resolve().parents[1]
MODEL = ROOT / "data/m4/model.json"
FEATURES = ("peak_pair", "peak_source", "accounts", "recovery_depth", "night_recovery")


def extract(events):
    """Peak counts over rolling 10-minute windows. Track supporting IDs."""
    sources, pairs = defaultdict(deque), defaultdict(deque)
    values = dict.fromkeys(FEATURES, 0)
    support = {k: [] for k in FEATURES}

    def observe(key, value, rows):
        if value > values[key]:
            values[key] = value
            support[key] = [r["event_id"] for r in rows]

    for row in events:
        ip, user = row["source_ip"], row["user"]
        now = m3.parse_time(row["timestamp"])
        src, pair = sources[ip], pairs[ip, user]
        for queue in (src, pair):
            while queue and (now - m3.parse_time(queue[0]["timestamp"])).total_seconds() > 600:
                queue.popleft()
        if row["event_type"] == "failed_login":
            src.append(row)
            pair.append(row)
            observe("peak_pair", len(pair), pair)
            observe("peak_source", len(src), src)
            observe("accounts", len({r["user"] for r in src}), src)
        elif row["event_type"] == "successful_login":
            observe("recovery_depth", len(pair), [*pair, row])
            if m3.is_off_hours(row["timestamp"]):
                observe("night_recovery", len(pair), [*pair, row])
            pair.clear()
    return values, support


def predict(features, model):
    if model["features"] != list(FEATURES):
        raise ValueError("Incompatible model")
    terms = {k: model["weights"][k] * min(features[k], 12) for k in FEATURES}
    logit = model["intercept"] + sum(terms.values())
    return 1 / (1 + math.exp(-logit)), terms


def review(raw, model):
    start = perf_counter()
    events = m3.validate_and_normalize(raw)
    if len({e["event_id"] for e in events}) != len(events):
        raise ValueError("Duplicate event ID")
    enrichment = [m3.enrich_ip_abuseipdb(ip, None)
                  for ip in sorted({e["source_ip"] for e in events})]
    base = m3.analyze_events(events, enrichment)
    middle = perf_counter()
    # A single feature vector must only contain observations from one source.
    by_ip = defaultdict(list)
    for event in events:
        by_ip[event["source_ip"]].append(event)
    candidates = []
    for ip in sorted(by_ip):
        values, evidence = extract(by_ip[ip])
        probability, weights = predict(values, model)
        candidates.append((probability, ip, values, evidence, weights))
    score, source, features, support, terms = max(candidates, key=lambda row: row[0])
    rule = base["classification"] != "benign"
    learned = score >= model["threshold"]
    alert = rule or learned
    techniques = set(base["mitre_techniques"])
    decisions = []
    for probability, ip, values, evidence, _ in candidates:
        hit = probability >= model["threshold"]
        mapped = []
        if hit and values["peak_source"] >= 3:
            mapped.append("T1110")
        if hit and values["recovery_depth"] >= 2:
            mapped.append("T1078")
        techniques.update(mapped)
        decisions.append(dict(source_ip=ip, model_score=round(probability, 8),
                              model_alert=hit, candidate_techniques=mapped,
                              evidence_ids={k: list(ids) for k, ids in evidence.items()}))
    reason = ("Both detectors raised an alert." if rule and learned else
              "M3 rule match retained." if rule else
              "Authentication model crossed the review threshold." if learned else
              "No rule matched and the authentication score stayed below threshold.")
    result = dict(baseline=base, model_source=source, source_decisions=decisions,
                  features=features, evidence_ids=support,
                  logit_contributions=terms, model_score=round(score, 8),
                  threshold=model["threshold"], model_alert=learned, alert=alert,
                  classification="suspicious" if learned and not rule else base["classification"],
                  candidate_techniques=sorted(techniques), reason=reason,
                  analyst_step=("Verify source ownership and session history before any action."
                                if learned else base["recommended_actions"][0]),
                  tools=["M3 validation", "offline IP lookup", "M3 rules", "logistic regression"],
                  network_calls=0, autonomous_containment_executed=False)
    result["baseline_ms"] = round(1000 * (middle - start), 5)
    result["total_ms"] = round(1000 * (perf_counter() - start), 5)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    report = review(json.loads(args.input.read_text()), json.loads(MODEL.read_text()))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n")
    print(report["classification"], report["reason"])
