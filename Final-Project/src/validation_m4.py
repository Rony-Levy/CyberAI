"""Fresh synthetic challenge, generated separately from the original M4 benchmark."""
from datetime import datetime, timedelta, timezone
from random import Random
import json

from review_cases import check_labels
from evaluate_m4 import OUT, load, metrics, review


def generate():
    rng = Random(20270103)
    batches, labels = {}, {}
    groups = (["repeat"] * 8 + ["distributed"] * 7 + ["compromise"] * 10
              + ["execution"] * 10 + ["retry"] * 12 + ["gateway"] * 6
              + ["maintenance"] * 6 + ["recovery"])
    rng.shuffle(groups)
    for i, group in enumerate(groups, 1):
        key = f"H{i:02}"
        hour = rng.randrange(24)
        events = []
        def emit(kind, account, source=i, marker=""):
            when = datetime(2026, 12, i % 27 + 1, hour, tzinfo=timezone.utc)
            when += timedelta(seconds=offset)
            events.append(dict(event_id=f"{key}-{len(events)}", timestamp=when.isoformat(),
                               user=f"user{account}", source_ip=f"198.51.100.{source}",
                               hostname=f"host-{rng.randint(1,4)}", event_type=kind,
                               process="powershell.exe" if marker else "auth", command_line=marker))

        offset = 0
        emit("successful_login", 100, i + 100)
        techniques = []
        if group in ("execution", "maintenance"):
            marker = rng.choice(["-enc", "DownloadString", "FromBase64String"]) if group == "execution" else "Get-Date"
            offset += rng.randint(1, 30)
            emit("process_start", 1, marker=marker + " [inert fixture]")
            if group == "execution":
                techniques = ["T1059.001"]
        else:
            count = {"repeat": (3, 8), "distributed": (5, 12), "compromise": (3, 6),
                     "retry": (1, 2), "gateway": (2, 8), "recovery": (3, 3)}[group]
            for j in range(rng.randint(*count)):
                offset += rng.randint(3, 45)
                emit("failed_login", j+1 if group in ("distributed", "gateway") else 1)
            if group in ("compromise", "recovery", "retry"):
                offset += rng.randint(1, 30)
                emit("successful_login", 1)
            if group in ("repeat", "distributed", "compromise"):
                techniques = ["T1110"]
            if group == "compromise":
                techniques.append("T1078")
        ids = [e["event_id"] for e in events[1:]]
        rng.shuffle(events)
        batches[key] = events
        severity = "critical" if group == "compromise" else "high" if techniques else "benign"
        labels[key] = dict(family=group, critical=severity == "critical", severity=severity,
                           malicious=bool(techniques), techniques=techniques, evidence_ids=ids)
    return batches, labels


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    batches, labels = generate()
    check_labels(batches, labels, "H")
    model = load("model")
    results = {}
    for threshold in (0.75, 0.50):
        rows = {k: review(v, dict(model, threshold=threshold)) for k, v in batches.items()}
        results[str(threshold)] = metrics(rows, labels, True)
        if threshold == 0.75:
            results["M3"] = metrics(rows, labels, False)
            (OUT/"validation_reports.json").write_text(json.dumps(rows, indent=2)+"\n")
    for name, data in [("inputs", batches), ("truth", labels), ("metrics", results)]:
        (OUT/f"validation_{name}.json").write_text(json.dumps(data, indent=2)+"\n")
    print(json.dumps(results))


if __name__ == "__main__":
    main()
