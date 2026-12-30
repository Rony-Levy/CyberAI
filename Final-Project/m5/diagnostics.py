"""Offline failure analysis plus a local event-by-event demonstration."""
from datetime import datetime, timezone
import json
import sys
from time import sleep
from pipeline import Stop, validate, model, triage, m3


def stream(events, fitted):
    """One incident, in event time order. Score each prefix before reading more."""
    prefix = []
    for event in events:
        row = validate([event])[0]
        if prefix and m3.parse_time(row["timestamp"]) < m3.parse_time(prefix[-1]["timestamp"]):
            raise Stop("OUT_OF_ORDER")
        if len(prefix) >= 200:
            raise Stop("STREAM_LIMIT")
        prefix.append(row)
        report = triage(prefix, fitted)
        yield dict(step=len(prefix), event_time=row["timestamp"], queue=report["queue"],
                   score=report["model_score"], network_calls=report["network_calls"])


def synthetic_now():
    for i in range(7):
        if i:
            sleep(0.2)
        yield dict(event_id=f"e{i+1}", timestamp=datetime.now(timezone.utc).isoformat(),
                   source_ip="192.0.2.90", user=f"demo{i}", hostname="sandbox",
                   event_type="failed_login", process="auth", command_line="")


def windows(events):
    """For these cohorts, one active source per case, no repeated spread users."""
    rows = [e for e in validate(events) if e["event_type"]=="failed_login"]
    if len({e["source_ip"] for e in rows}) > 1:
        raise Stop("UNSUPPORTED_DIAGNOSTIC_SCOPE")
    times = [m3.parse_time(e["timestamp"]) for e in rows]
    spans, means = [], []
    for end,t in enumerate(times):
        users = set()
        for start in range(end,-1,-1):
            span = (t-times[start]).total_seconds()
            if span > 600:
                break
            users.add(rows[start]["user"])
            if len(users)==5:
                spans.append(span)
        if len(users)>=7:
            first = next(i for i in range(end+1) if (t-times[i]).total_seconds()<=600)
            means.append((t-times[first]).total_seconds()/(end-first))
    return dict(accounts=len({e["user"] for e in rows}), shortest_five_s=min(spans,default=None),
                best_seven_mean_s=min(means,default=None),
                failed_ids=[e["event_id"] for e in rows])


def analyze(sets, report):
    results = {}
    for group,(cases,truth) in sets.items():
        detail, trials = {}, []
        for key,events in cases.items():
            record = report[group]["cases"][key]
            detail[key] = dict(**windows(events),score=record["score"],queue=record["queue"],
                               threat=truth[key]["malicious"],rule=record["M3"])
        for rapid,mean in [(75,25),(80,25),(85,25),(75,35),(85,35)]:
            hits, false, changed = [], [], []
            for k,d in detail.items():
                short, long = d["shortest_five_s"], d["best_seven_mean_s"]
                alert = (d["rule"] or (d["score"]>=0.50 and short is not None and short<=rapid)
                         or (d["score"]>=0.75 and long is not None and long<=mean))
                if alert != (d["queue"]=="urgent"):
                    changed.append(k)
                if alert:
                    (hits if d["threat"] else false).append(k)
            if (rapid,mean)==(75,25) and changed:
                raise Stop("DIAGNOSTIC_MISMATCH")
            trials.append(dict(rapid_s=rapid,mean_s=mean,tp=len(hits),fp=len(false),changed=changed))
        misses = {k:v for k,v in detail.items() if v["threat"] and v["queue"]!="urgent"}
        results[group] = dict(misses=misses, sensitivity=trials)
    return results


if __name__=="__main__":
    try:
        if sys.argv[1:]==["--demo-now"]:
            source = synthetic_now()
        elif sys.argv[1:]==["--stdin"]:
            source = (json.loads(line) for line in sys.stdin)
        else:
            raise Stop("USE_DEMO_NOW_OR_STDIN")
        count = 0
        for update in stream(source, model()):
            count += 1
            print(json.dumps(update),flush=True)
        if count == 0:
            raise Stop("EMPTY_STREAM")
    except (Stop, ValueError, RecursionError) as err:
        print(json.dumps({"error":str(err) if isinstance(err,Stop) else "INVALID_JSON"}), file=sys.stderr)
        sys.exit(2)
