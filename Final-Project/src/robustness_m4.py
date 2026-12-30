"""Secondary timing experiment. Uses fixed policies and synthetic logs only."""
import json
import random
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from evaluate_m4 import OUT, load, metrics
from m4 import FEATURES, review, m3
from train_m4 import training_rows
from validation_m4 import generate


def timed_review(events, model, *, pace=False):
    """Experimental alert policy using only observed events. Preserve M3 alerts."""
    result = review(events, model)
    scores = {d["source_ip"]: d["model_score"] for d in result["source_decisions"]}
    windows = defaultdict(deque)
    reasons = {}
    for row in m3.validate_and_normalize(events):
        if row["event_type"] != "failed_login":
            continue
        ip = row["source_ip"]
        timestamp = m3.parse_time(row["timestamp"])
        queue = windows[ip]
        queue.append((timestamp, row["user"], row["event_id"]))
        while (timestamp - queue[0][0]).total_seconds() > 600:
            queue.popleft()
        if ip in reasons or scores[ip] < 0.50:
            continue
        short = [r for r in queue if (timestamp - r[0]).total_seconds() <= 75]
        span = (timestamp - queue[0][0]).total_seconds()
        if pace:
            # Use the entire rolling window to reduce sensitivity to short bursts.
            if (len(queue) >= 6 and len({r[1] for r in queue}) >= 4
                    and span <= 21 * (len(queue) - 1)):
                reasons[ip] = dict(trigger="pace", ids=[r[2] for r in queue])
        elif len({r[1] for r in short}) >= 5:
            reasons[ip] = dict(trigger="rapid", ids=[r[2] for r in short])
        elif (scores[ip] >= 0.75 and len({r[1] for r in queue}) >= 7
              and span <= 25 * (len(queue) - 1)):
            reasons[ip] = dict(trigger="sustained", ids=[r[2] for r in queue])
    rule = result["baseline"]["classification"] != "benign"
    alert = rule or bool(reasons)
    mapped = set(result["baseline"]["mitre_techniques"])
    if reasons:
        mapped.add("T1110")
    if result["model_alert"] and result["features"]["recovery_depth"] >= 2 and rule:
        mapped.update(result["candidate_techniques"])
    return dict(alert=alert, evidence=reasons, candidate_techniques=sorted(mapped))


def challenge(seed=30122026):
    """Paired independent campaigns and gateway traffic with uneven retry counts."""
    rng = random.Random(seed)
    cases, labels = {}, {}
    for users in range(4, 11):
        for extra in range(max(1, 6-users), min(users, 12-users)):
            for repeat in range(3):
                for malicious in (True, False):
                    key = f"N{len(cases)+1:03}"
                    people = list(range(users)) + rng.sample(range(users), extra)
                    rng.shuffle(people)
                    # Overlapping timing distributions. Each account appears at most twice.
                    when = datetime(2026, 12, 30, 9, tzinfo=timezone.utc)
                    logs = []
                    for index, user in enumerate(people):
                        when += timedelta(seconds=rng.randint(4, 26) if malicious else rng.randint(12, 48))
                        logs.append(dict(event_id=f"e{index}", timestamp=when.isoformat(),
                                         source_ip="192.0.2.10", user=f"u{user}", hostname="lab",
                                         process="auth", command_line="", event_type="failed_login"))
                    cases[key] = logs
                    labels[key] = dict(malicious=malicious, critical=False,
                                       techniques=["T1110"] if malicious else [])
    return cases, labels


def vector(row):
    # Apply the same cap used by predict before comparing with training inputs.
    return tuple(min(row["features"][k], 12) for k in FEATURES)


def compare(cases, labels, model, training):
    rows = {k: review(events, model) for k, events in cases.items()}
    trial = {k: timed_review(events, model) for k, events in cases.items()}
    vectors = [vector(row) for row in rows.values()]
    def score(use_time):
        selected = {k: dict(r, **trial[k]) if use_time else r for k, r in rows.items()}
        measured = metrics(selected, labels, True)
        return {k:v for k,v in measured.items() if not k.endswith("_ms")}
    return dict(cases=len(rows), unique_vectors=len(set(vectors)),
                seen_in_training=sum(v in training for v in vectors),
                default=score(False), timing=score(True), timing_decisions=trial)


def pace_study(model, training):
    """Repeat with new event draws from the same simulator. Keep both controls."""
    results = {}
    for name, (cases, truth) in dict(original=(load("cases"), load("truth")),
                                    validation=generate(), novel=challenge(),
                                    repeat=challenge(seed=30122027)).items():
        rows = {}
        for key, events in cases.items():
            row = review(events, model)
            row.update(timed_review(events, model, pace=True))
            rows[key] = row
        measured = metrics(rows, truth, True)
        results[name] = {k:v for k,v in measured.items() if not k.endswith("_ms")}
        if name == "repeat":
            reference = compare(cases, truth, model, training)
            assert reference["seen_in_training"] == 0
            results["controls"] = {k:v for k,v in reference.items() if k != "timing_decisions"}
            results["seed"] = 30122027
            results["repeat_decisions"] = {k:{f:r[f] for f in ("alert", "evidence", "candidate_techniques")}
                                           for k,r in rows.items()}
    return results


def main():
    model = load("model")
    training = {tuple(x[1:]) for x, _ in training_rows()}
    runs = dict(original=(load("cases"), load("truth")), validation=generate(), novel=challenge())
    results = {k: compare(*pair, model, training) for k, pair in runs.items()}
    if results["novel"]["seen_in_training"]:
        raise ValueError("Challenge overlaps training")
    OUT.mkdir(exist_ok=True, parents=True)
    for name, obj in (("pace", pace_study(model, training)), ("robustness", results), ("novel_inputs", runs["novel"][0]),
                      ("novel_labels", runs["novel"][1])):
        (OUT/(name+".json")).write_text(json.dumps(obj,indent=2)+"\n", encoding="utf8")
    print(json.dumps({k:{f:v for f,v in r.items() if f!="timing_decisions"}
                      for k,r in results.items()}))


if __name__ == "__main__":
    main()
