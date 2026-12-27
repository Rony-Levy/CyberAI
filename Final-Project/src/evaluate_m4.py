"""Run inference first. Load labels only for scoring."""
import hashlib
import html
import json
import platform
from collections import Counter
from pathlib import Path
from statistics import median, mean
from math import ceil

from m4 import MODEL, ROOT, review

DATA = MODEL.parent
OUT = ROOT / "outputs/m4"


def load(name):
    return json.loads((DATA / (name + ".json")).read_text())


def ratio(n, d):
    return round(n/d, 5) if d else None


def metrics(rows, truth, hybrid):
    counts = Counter()
    times = []
    errors = []
    for key, y in truth.items():
        row = rows[key]
        b = row["baseline"]
        pred = row["alert"] if hybrid else b["classification"] != "benign"
        actual = y["malicious"]
        counts[("T" if pred == actual else "F") + ("P" if pred else "N")] += 1
        if pred != actual:
            errors.append(key)
        if y["critical"]:
            counts["critical"] += 1
            counts["found"] += pred
        tech = set(row["candidate_techniques"] if hybrid else b["mitre_techniques"])
        counts["exact"] += tech == set(y["techniques"])
        counts["matches"] += len(tech.intersection(y["techniques"]))
        counts["assigned"] += len(tech)
        counts["expected"] += len(y["techniques"])
        times.append(row["total_ms" if hybrid else "baseline_ms"])
    tp, tn, fp, fn = [counts[k] for k in ("TP","TN","FP","FN")]
    return dict(mapping_exact=ratio(counts["exact"], len(truth)), counts=dict(counts, FN=fn, FP=fp), accuracy=ratio(tp+tn,len(truth)),
                precision=ratio(tp,tp+fp), recall=ratio(tp,tp+fn), fpr=ratio(fp,fp+tn),
                f1=ratio(2*tp,2*tp+fp+fn), critical_recall=ratio(counts["found"],counts["critical"]),
                mapping_precision=ratio(counts["matches"],counts["assigned"]),
                mapping_recall=ratio(counts["matches"],counts["expected"]),
                min_ms=min(times), mean_ms=mean(times), p95_ms=sorted(times)[ceil(.95*len(times))-1],
                median_ms=median(times), max_ms=max(times), errors=errors)


def changes(a,b):
    return dict(risk=a["baseline"]["risk_score"] != b["baseline"]["risk_score"],
                severity=a["baseline"]["severity"] != b["baseline"]["severity"],
                decision=a["classification"] != b["classification"],
                evidence=a["baseline"]["evidence"] != b["baseline"]["evidence"]
                or a["evidence_ids"] != b["evidence_ids"],
                tools=any(a[k] != b[k] for k in ("tools","network_calls","autonomous_containment_executed")),
                score=a["model_score"] != b["model_score"],
                techniques=a["candidate_techniques"] != b["candidate_techniques"])


def dashboard(rows, truth):
    page = """<!doctype html><html lang="en"><meta charset="utf-8">
    <title>M4 | Analyst review</title><style>
    body{background:#f1f5f8;color:#142d42;font:16px system-ui;margin:5% auto;width:90%;max-width:970px}
    details{padding:14px;background:white;border-bottom:1px solid #d6e1ea}
    summary{cursor:pointer}pre{white-space:pre-wrap;overflow-wrap:anywhere}
    b{color:#00736d}.error{border-left:5px solid #b54612}</style>
    <h1>AI SOC Analyst · M4</h1><p>Offline review · threshold 0.75 / 60 cases · Errors first, marked in orange.
    Expand a case for the complete inference record. Scores are uncalibrated.</p>"""
    m = metrics(rows, truth, True)
    page += f"""<meta name="viewport" content="width=device-width, initial-scale=1">
    <section style="background:#112f45;color:white;padding:20px;border-radius:12px">
    Accuracy {m['accuracy']:.1%} · Recall {m['recall']:.1%} · False positive rate {m['fpr']:.1%}
    <p>Missed cases and false alarms are marked below. The fresh validation set is reported separately.</p>
    <label><input type="checkbox" onchange="document.querySelectorAll('details.ok').forEach(d=>d.hidden=this.checked)"> Show errors only</label></section>"""
    def correct(k):
        return rows[k]["alert"] == truth[k]["malicious"]
    for k in sorted(truth, key=lambda x:(correct(x),x)):
        r = rows[k]
        status = "Correct" if correct(k) else "False alarm" if r["alert"] else "Missed threat"
        page += (f'<details class="{"ok" if correct(k) else "error"}"><summary>'
                 f'<b>{k}</b> · {status} · {truth[k]["family"]} · M3 {r["baseline"]["classification"]}'
                 f' → M4 {r["classification"]} · model {r["model_score"]:.3f}</summary>'
                 f'<p>{html.escape(r["reason"])} {html.escape(r["analyst_step"])}</p>'
                 f'<pre>{html.escape(json.dumps(r,indent=2))}</pre></details>')
    (OUT / "review.html").write_text(page+"</html>", encoding="utf-8")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    model = load("model")
    raw = load("cases") | load("variants")
    rows = {k: review(v, model) for k,v in raw.items()}
    truth, pairs = load("truth"), load("pairs")
    assert len(truth)==60 and len(pairs)==10 and set(rows)==set(truth)|set(pairs)
    delta = {k:dict(parent=p, **changes(rows[p],rows[k])) for k,p in pairs.items()}
    files = [*sorted((ROOT/"src").glob("*m4.py")), ROOT/"src/run_triage.py", *sorted(DATA.glob("*.json"))]
    summary = dict(python=platform.python_version(), mode="offline", threshold=model["threshold"], baseline=metrics(rows,truth,False),
                   hybrid=metrics(rows,truth,True), variants=delta,
                   explained=sum(bool(r["reason"] and r["baseline"]["evidence"]) for r in rows.values()),
                   sha256={str(f.relative_to(ROOT)):hashlib.sha256(f.read_bytes()).hexdigest() for f in files})
    # Preserve the first submission as a comparator.
    original = {k: review(v, dict(model, threshold=0.50)) for k,v in raw.items()}
    summary["original_050"] = metrics(original, truth, True)
    summary["original_050"]["threshold"] = 0.50
    for name,obj in [("summary",summary), ("reports",rows), ("original_050", original)]:
        (OUT/(name+".json")).write_text(json.dumps(obj,indent=2)+"\n")
    dashboard(rows,truth)
    print(json.dumps(summary,indent=2))


if __name__ == "__main__":
    main()
