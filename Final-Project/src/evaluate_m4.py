"""Run inference first. Load labels only for scoring."""
import hashlib
import html
import json
import platform
from collections import Counter
from pathlib import Path
from statistics import median, mean
from math import ceil

from review_cases import check_labels, check_pairs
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
    """Render the primary benchmark. Event type filters both charts and the case list."""
    page = """<!doctype html><html lang="en"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'">
    <title>M4 | Detection results</title><style>
    *{box-sizing:border-box}body{background:#eff4f7;color:#153249;font:16px/1.5 system-ui;margin:auto;padding:20px;max-width:1040px}
    header,section,details{background:white;border-radius:12px;padding:18px;margin:10px 0}
    header{background:#123148;color:white}h1,h2,p{margin:0 0 8px}h1{font-size:26px}h2{font-size:18px}
    nav,.charts{display:flex;flex-wrap:wrap;gap:12px;align-items:center}section{flex:1 1 300px}
    select,button{padding:9px;font:inherit;background:white;border-radius:7px;border:1px solid #aac2d1}
    button,summary{cursor:pointer}button{color:#00665d}b{color:#00665d}pre{white-space:pre-wrap;overflow-wrap:anywhere}
    .error{border-left:5px solid #bf5223}.bar{display:grid;grid-template-columns:92px 1fr 42px;gap:8px;align-items:center}
    meter{width:100%;height:24px}meter::-webkit-meter-optimum-value{background:#00766c}
    .bad meter::-webkit-meter-optimum-value{background:#bf5223}#count{font-weight:bold}
    </style>
    <header><h1>AI SOC Analyst · Original benchmark</h1>
    <p>Threshold THRESHOLD · 60 labeled cases. The 10 text variants and fresh set are evaluated separately.</p>
    <div id="metrics" aria-live="polite"></div></header>
    <nav><label>Event type <select id="family"><option value="">All types</option>"""
    names = {"burst":"Single account", "spread":"Multiple accounts", "compromise":"Account compromise",
             "script":"PowerShell", "routine":"Routine activity"}
    for family in sorted({t["family"] for t in truth.values()}):
        page += f'<option value="{html.escape(family)}">{html.escape(names[family])}</option>'
    page = page.replace("THRESHOLD", str(rows[next(iter(truth))]["threshold"]))
    page += """</select></label>
    <label>Outcome <select id="outcome"><option value="">All outcomes</option>
    <option value="errors">Errors only</option><option value="FP">False alarms</option>
    <option value="FN">Missed threats</option><option value="TP">Detected threats</option>
    <option value="TN">Correct dismissals</option></select></label>
    <button id="reset">Reset</button></nav>
    <div class="charts"><section><h2>M3 rules</h2><div id="m3"></div></section>
    <section><h2>M4 combined</h2><div id="m4"></div></section></div>
    <p>Charts and rates use the selected event type. The outcome filter narrows the list below.
    A dash means no cases qualify for the denominator.</p><p id="count" role="status"></p>"""

    def correct(k):
        return rows[k]["alert"] == truth[k]["malicious"]

    for k in sorted(truth, key=lambda x: (correct(x), x)):
        r = rows[k]
        actual = truth[k]["malicious"]
        def outcome(alert):
            return ("T" if alert == actual else "F") + ("P" if alert else "N")
        prior = outcome(r["baseline"]["classification"] != "benign")
        combined = outcome(r["alert"])
        status = {"TP":"Detected threat", "TN":"Correct dismissal", "FP":"False alarm", "FN":"Missed threat"}[combined]
        family = truth[k]["family"]
        page += (f'<details class="{"ok" if correct(k) else "error"}" data-family="{html.escape(family)}" '
                 f'data-m3="{prior}" data-m4="{combined}"><summary><b>{html.escape(k)}</b> · {status} · '
                 f'{html.escape(names[family])} · M3 {html.escape(r["baseline"]["classification"])}'
                 f' → M4 {html.escape(r["classification"])} · model {r["model_score"]:.3f}</summary>'
                 f'<p>{html.escape(r["reason"])} {html.escape(r["analyst_step"])}</p>'
                 f'<pre>{html.escape(json.dumps(r,indent=2))}</pre></details>')
    page += """<script>
    const el=id=>document.getElementById(id), cards=[...document.querySelectorAll('details')];
    const labels={TP:'Detected',FN:'Missed',FP:'False alarm',TN:'Dismissed'};
    const rate=(n,d)=>d?(100*n/d).toFixed(1)+'%':'—';
    function update(){
      const family=el('family').value,outcome=el('outcome').value;
      const selected=cards.filter(c=>!family||c.dataset.family===family);
      for(const mode of ['m3','m4']){
        const counts={TP:0,TN:0,FP:0,FN:0};
        for(const c of selected)counts[c.dataset[mode]]++;
        const node=el(mode);node.replaceChildren();
        for(const [key,label] of Object.entries(labels)){
          const row=document.createElement('div'),meter=document.createElement('meter');
          row.className=key.startsWith('F')?'bar bad':'bar';
          meter.max=selected.length||1;meter.value=counts[key];meter.setAttribute('aria-label',label);
          row.append(label,meter,String(counts[key]));node.append(row)
        }
        const {TP,TN,FP,FN}=counts;
        if(mode==='m4')el('metrics').textContent='M4 accuracy '+rate(TP+TN,selected.length)+
          ' · Recall '+rate(TP,TP+FN)+' · False positive rate '+rate(FP,FP+TN)
      }
      let visible=0;
      for(const c of cards){
        const key=c.dataset.m4;
        c.hidden=!selected.includes(c)||!!outcome&&(outcome==='errors'?!key.startsWith('F'):key!==outcome);
        if(!c.hidden)visible++
      }
      el('count').textContent=visible?visible+' of '+selected.length+' cases · Errors first':'No matches. Try Reset.'
    }
    el('family').onchange=el('outcome').onchange=update;
    el('reset').onclick=()=>{el('family').value=el('outcome').value='';update()};
    update();
    </script></html>"""
    (OUT/"review.html").write_text(page, encoding="utf-8")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    model = load("model")
    clean, variants = load("cases"), load("variants")
    raw = clean | variants
    rows = {k: review(v, model) for k,v in raw.items()}
    truth, pairs = load("truth"), load("pairs")
    check_labels(clean, truth, "C")
    check_pairs(clean, variants, pairs)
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
