"""One command to verify or regenerate the complete M5 demonstration."""
import argparse
import json
import sys
import tempfile
from pathlib import Path
from hashlib import sha256
from pipeline import ROOT, Stop, model, read, triage, m4
from cohort import cohort
from diagnostics import analyze
from evaluate_m4 import load, metrics
from review_cases import check_labels, check_pairs
from validation_m4 import generate

OUT = ROOT / "outputs/m5"


def encode(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, allow_nan=False)+"\n").encode()


def assess(cases, truth, fitted):
    rows = {k:triage(events, fitted) for k,events in cases.items()}
    controls = {k:m4.review(events, fitted) for k,events in cases.items()}
    if set(rows) != set(truth):
        raise Stop("LABEL_MISMATCH")
    result = {}
    for name, reports in (("M3",controls), ("M4",controls), ("M5",rows)):
        # Reuse the approved scorer. Runtime is deliberately outside the stable report.
        scored = {k:dict(v, total_ms=0, baseline_ms=0) for k,v in reports.items()}
        score = metrics(scored, truth, name!="M3")
        result[name] = {k:v for k,v in score.items() if not k.endswith("_ms")}
    result["cases"] = {}
    for k,row in rows.items():
        rule = row["baseline"]["classification"] != "benign"
        if rule and not row["alert"]:
            raise Stop("RULE_LOST")
        result["cases"][k] = dict(family=truth[k]["family"], malicious=truth[k]["malicious"],
            M3=rule, M4=row["offline_m4_alert"], M5=row["alert"], queue=row["queue"],
            score=row["model_score"], reason=row["reason"], evidence=row["timed_evidence"])
    result["watch"] = [k for k,v in rows.items() if v["queue"]=="watch"]
    return result


def build():
    fitted = model()
    original, truth = load("cases"), load("truth")
    fresh, labels = generate()
    check_labels(original, truth, "C")
    check_labels(fresh, labels, "H")
    if (fresh, labels) != tuple(read(ROOT/"outputs/m4"/f"validation_{n}.json") for n in ("inputs","truth")):
        raise Stop("VALIDATION_DRIFT")
    sets = dict(original=(original,truth), validation=(fresh,labels), stress=cohort())
    report = {name:assess(*pair, fitted) for name,pair in sets.items()}
    report["diagnostics"] = analyze(sets, report)
    variants, pairs = load("variants"), load("pairs")
    check_pairs(original, variants, pairs)
    same = {}
    for k,parent in pairs.items():
        a,b = [triage(events, fitted) for events in (original[parent], variants[k])]
        same[k] = all(a[field]==b[field] for field in
                      ("alert","queue","model_score","timed_evidence","candidate_techniques","network_calls"))
    report.update(mode="offline", variants=same, live={"status":"not_run","metrics":None,"requests":0})
    examples = {key:triage(events, fitted) for key,events in {
        "critical":read(ROOT/"data/samples/sample_malicious.json"),
        "routine":read(ROOT/"data/samples/sample_benign.json"),
        "C58":original["C58"], "H37":fresh["H37"], "H15":fresh["H15"]}.items()}
    trace = []
    with tempfile.TemporaryDirectory() as td:
        path = Path(td)/"batch.json"
        for text in ("{", "[]", json.dumps(original["C58"]*2), json.dumps(original["C58"])):
            path.write_text(text)
            try:
                trace.append(triage(read(path),fitted)["queue"])
            except Stop as err:
                trace.append(str(err))
    if trace != ["INVALID_JSON","INVALID_EVENT","DUPLICATE_ID","urgent"] or not all(same.values()):
        raise Stop("DEMO_FAILED")
    report["recovery"] = trace
    files = {"evaluation.json":encode(report), "walkthrough.json":encode(examples)}
    sources = [*sorted((ROOT/"m5").glob("*.py")), *sorted((ROOT/"src").glob("*.py")),
               *sorted((ROOT/"data").glob("*/*.json")), ROOT/"outputs/m4/validation_inputs.json",
               ROOT/"outputs/m4/validation_truth.json"]
    manifest = {p.relative_to(ROOT).as_posix():sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
                for p in sources}
    manifest.update({"outputs/m5/"+k:sha256(v).hexdigest() for k,v in files.items()})
    files["manifest.json"] = encode(manifest)
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--input", type=Path)
    choice.add_argument("--write", action="store_true")
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--allow-ip")
    args = parser.parse_args()
    try:
        if args.input:
            print(encode(triage(read(args.input),model(),live=args.live,allowed=args.allow_ip)).decode(),end="")
            return 0
        if args.live or args.allow_ip:
            raise Stop("INPUT_REQUIRED")
        files = build()
        for name,data in files.items():
            dest = OUT/name
            if args.write:
                OUT.mkdir(exist_ok=True, parents=True)
                with tempfile.NamedTemporaryFile(dir=OUT,delete=False) as f:
                    f.write(data)
                Path(f.name).replace(dest)
            elif not dest.exists() or dest.read_bytes().replace(b"\r\n", b"\n")!=data:
                raise Stop("REPLAY_MISMATCH")
        print("Wrote offline evidence" if args.write else "Verified offline evidence and manifest")
        data = json.loads(files["evaluation.json"])
        for group in ("original","validation","stress"):
            for name in ("M3","M4","M5"):
                r = data[group][name]
                print(f"{group:12} {name}  accuracy {r['accuracy']:.1%}  recall {r['recall']:.1%}  FPR {r['fpr']:.1%}")
        print("Recovery:", " -> ".join(data["recovery"]))
        print("10/10 paired checks passed. Live evaluation: NOT RUN.")
        return 0
    except (Stop, OSError, ValueError, KeyError, TypeError, OverflowError) as exc:
        print(json.dumps({"status":"stopped","error":str(exc) if isinstance(exc, Stop) else "ARTIFACT_ERROR",
                          "decision":None}), file=sys.stderr)
        return 2


if __name__=="__main__":
    sys.exit(main())
