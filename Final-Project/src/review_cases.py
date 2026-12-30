"""Build an offline analyst worksheet from recorded results, with offline replay."""
import json
import math
from m4 import review
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "outputs/m4"
DATA = ROOT / "data/m4"


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def verify(events, report, model):
    """Fail closed on incomplete records and compare against a fresh offline run."""
    try:
        parts = verify_arithmetic(events, report, model)
        expected = review(events, model)
        for key, value in expected.items():
            if key in ("total_ms", "baseline_ms"):
                continue
            if key == "baseline":
                for field, item in value.items():
                    if report[key][field] != item:
                        raise ValueError(f"Baseline mismatch in {field}")
            elif report[key] != value:
                raise ValueError(f"Replay mismatch in {key}")
        return parts
    except (KeyError, TypeError, AttributeError, OverflowError) as exc:
        raise ValueError("Malformed report or missing field") from exc


def verify_arithmetic(events, report, model):
    base = report["baseline"]
    points = {"T1110": 30, "T1078": 25, "T1059.001": 30}
    parts = {tech: points[tech] for tech in base["mitre_techniques"]}
    rep = max((item["abuse_confidence_score"] for item in base["threat_intelligence"]), default=0)
    parts["IP reputation"] = 15 if rep >= 70 else 8 if rep >= 40 else 0
    if min(100, sum(parts.values())) != base["risk_score"]:
        raise ValueError("Rule score mismatch")
    ids = {e["event_id"] for e in events}
    if len(ids) != len(events) or len(ids) != base["event_count"]:
        raise ValueError("Event count mismatch")
    for entry in base["evidence"]:
        if base["mitre_techniques"] and entry.split(": ", 1)[0] not in ids:
            raise ValueError("Missing rule evidence")
    terms = []
    for feature in model["features"]:
        count = report["features"][feature]
        refs = report["evidence_ids"][feature]
        if not set(refs) <= ids or bool(count) != bool(refs):
            raise ValueError("Missing model evidence")
        term = model["weights"][feature] * min(12, count)
        if term != report["logit_contributions"][feature]:
            raise ValueError("Contribution mismatch")
        terms.append(term)
    score = 1 / (1 + math.exp(-model["intercept"] - sum(terms)))
    hit = score >= model["threshold"]
    expected = base["classification"]
    if hit and expected == "benign":
        expected = "suspicious"
    if (round(score, 8) != report["model_score"] or report["threshold"] != model["threshold"]
            or hit != report["model_alert"] or report["classification"] != expected
            or report["alert"] != (expected != "benign")):
        raise ValueError("Decision mismatch")
    if report["autonomous_containment_executed"] or report["network_calls"]:
        raise ValueError("Unexpected external action")
    return parts


def check_labels(inputs, truth, prefix):
    expected = {f"{prefix}{i:02}" for i in range(1, 61)}
    if set(inputs) != expected or set(truth) != expected:
        raise ValueError(f"{prefix} label coverage mismatch")
    fields = {"family", "malicious", "critical", "severity", "techniques", "evidence_ids"}
    for key, item in truth.items():
        if not isinstance(item, dict) or set(item) != fields:
            raise ValueError(f"Invalid label fields for {key}")
        refs = item["evidence_ids"]
        techniques = item["techniques"]
        ids = {event["event_id"] for event in inputs[key]}
        severity = "critical" if item["critical"] else "high" if item["malicious"] else "benign"
        if (type(item["critical"]) is not bool or type(item["malicious"]) is not bool
                or item["critical"] and not item["malicious"]
                or item["severity"] != severity or not isinstance(item["family"], str)
                or not item["family"].strip() or not isinstance(techniques, list)
                or not all(t in ("T1110", "T1078", "T1059.001") for t in techniques)
                or len(set(techniques)) != len(techniques)
                or bool(techniques) != item["malicious"]
                or not isinstance(refs, list) or not refs
                or not all(isinstance(r, str) and r in ids for r in refs)
                or len(set(refs)) != len(refs)):
            raise ValueError(f"Invalid label or evidence for {key}")
    if sum(t["malicious"] for t in truth.values()) != 35 or sum(t["critical"] for t in truth.values()) != 10:
        raise ValueError("Label count mismatch")


def check_pairs(clean, variants, pairs):
    required = {f"V{i:02}" for i in range(1, 11)}
    if set(variants) != required or set(pairs) != required:
        raise ValueError("Incomplete variant coverage")
    for k, parent in pairs.items():
        if parent not in clean or len(variants[k]) != len(clean[parent]):
            raise ValueError(f"Incorrect parent for {k}")
        a, b = variants[k], clean[parent]
        if (a[:-1] != b[:-1] or a[-1] == b[-1]
                or dict(a[-1], command_line=b[-1]["command_line"]) != b[-1]):
            raise ValueError(f"Variant differs outside final command for {k}")


def build():
    model = read(DATA/"model.json")
    clean, variants = read(DATA/"cases.json"), read(DATA/"variants.json")
    primary, fresh = read(DATA/"truth.json"), read(OUT/"validation_truth.json")
    held = read(OUT/"validation_inputs.json")
    check_labels(clean, primary, "C")
    check_labels(held, fresh, "H")
    check_pairs(clean, variants, read(DATA/"pairs.json"))
    first, second = read(OUT/"reports.json"), read(OUT/"validation_reports.json")
    if set(first) != set(clean) | set(variants) or set(second) != set(held):
        raise ValueError("Incomplete report coverage")
    inputs, reports, truth = clean | variants | held, first | second, primary | fresh
    groups = defaultdict(list)
    cards = {}
    for key, report in sorted(reports.items()):
        parts = verify(inputs[key], report, model)
        cards[key] = dict(events=inputs[key], result=report, points=parts)
        if key in truth and report["baseline"]["classification"] == "benign":
            groups[tuple(report["features"][f] for f in model["features"])].append(key)
    collisions = []
    for features, keys in groups.items():
        pos = [k for k in keys if truth[k]["malicious"]]
        neg = [k for k in keys if not truth[k]["malicious"]]
        if pos and neg:
            collisions.append(dict(features=features, malicious=pos, benign=neg,
                                   minimum_errors=min(len(pos), len(neg))))
    audit = dict(verified=len(cards), validated_labels=len(truth), validated_pairs=len(variants), features=model["features"], mixed_groups=collisions,
                 minimum_conflicting_errors=sum(g["minimum_errors"] for g in collisions))
    (OUT/"audit.json").write_text(json.dumps(audit, indent=2)+"\n")
    template = (ROOT/"src/analyst.html").read_text(encoding="utf-8")
    payload = json.dumps(cards, separators=(",", ":")).replace("<", r"\u003c")
    (OUT/"analyst.html").write_text(template.replace("/*CASES*/", payload), encoding="utf-8")
    print(json.dumps(audit))


if __name__ == "__main__":
    build()
