# AI SOC Analyst | M4 AI Integration

Rony Levy and Noa Cohen

[Integration report](docs/M4/M4-AI-Integration.md) · [Notebook](notebooks/M4-AI-Integration.ipynb) · [Open in Colab](https://colab.research.google.com/github/Rony-Levy/CyberAI/blob/main/Final-Project/notebooks/M4-AI-Integration.ipynb) · [Run metrics](outputs/m4/summary.json) · [Test log](outputs/m4/tests.txt)

The authentication model flags patterns across accounts while preserving the M3 rule results. In 60 synthetic cases it caught five more malicious cases than M3 with the same two false alarms. In a [fresh 60-case challenge](outputs/m4/validation_metrics.json), it caught four more than M3 and raised three additional false alarms. Ten additional paired variants test how log text affects decisions. All actions require analyst review.

**Review the evidence.** Download [analyst.html](outputs/m4/analyst.html) and open it locally. Compare C58 and H37 to see why an identical score can have two different ground-truth labels. [Audit results](outputs/m4/audit.json) cover all 130 records. Export any recorded decisions before closing the worksheet.

## Reproduce M4

Run from Final-Project with Python 3.10+ using only the standard library.

```bash
python src/m4.py --input data/m4/demo.json --out outputs/m4/demo.json
python src/evaluate_m4.py
python src/validation_m4.py
python src/review_cases.py
python -m unittest discover -s tests -v
python -m unittest discover -s checks -v
```

Start with [case C58](outputs/m4/demo.json). Compare the baseline risk score with the model score and inspect the event IDs. Download [review.html](outputs/m4/review.html) and open it locally to examine errors first.

## M3 working baseline

Run a rule-based investigation on a batch of synthetic logs. The CLI writes one JSON report with evidence, MITRE ATT&CK mappings, a risk score and suggested actions for analyst review. It never executes remediation.

[M1 · Scope](docs/M1/M1-Scope-and-Kickoff.md) · [M2 · Architecture and data](docs/M2/M2-Architecture-and-Data.md) · [M3 · Baseline and test results](docs/M3/M3-Working-Baseline.md)

## Interactive walkthrough

[![Open in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/Rony-Levy/CyberAI/blob/main/Final-Project/notebooks/M3-Working-Baseline.ipynb) · [View saved results on GitHub](notebooks/M3-Working-Baseline.ipynb)

Choose **Runtime → Run all** in Colab. The notebook uses the standard CPU runtime with pandas and Matplotlib, downloads six files from [M3 revision c73648b](https://github.com/Rony-Levy/CyberAI/commit/c73648bad4cd361d78f3e02d74c7f468099597b0), and verifies them before execution. It compares both reports, isolates the simulated IP bonus and runs all 12 tests. The CLI below uses only the standard library.

## Setup

Use Python 3.10 or newer. The baseline uses only the standard library. No API key or package installation is required. If you already have the repository, open a terminal in `Final-Project` and skip the clone step.

```bash
git clone https://github.com/Rony-Levy/CyberAI.git
cd CyberAI/Final-Project
```

On macOS or Linux, run the following in Bash.

```bash
python3 -m venv .venv
source .venv/bin/activate
```

On Windows, use PowerShell.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

## Run both examples

Run these commands from `Final-Project` with the environment active.

```bash
python src/run_triage.py --input data/samples/sample_malicious.json --out outputs/run/malicious_report.json
python src/run_triage.py --input data/samples/sample_benign.json --out outputs/run/benign_report.json
```

| Input | Events | Classification | Severity | Risk | Reference report |
|---|---:|---|---|---:|---|
| [Malicious](data/samples/sample_malicious.json) | 5 | malicious | Critical | 100 | [JSON](outputs/samples/malicious_report.json) |
| [Benign](data/samples/sample_benign.json) | 2 | benign | Low | 0 | [JSON](outputs/samples/benign_report.json) |

The runner creates `outputs/run/` automatically. The examples preserve the reference reports. Only `elapsed_seconds` should vary in offline mode.

## Verify

```bash
python -m unittest discover -s tests -v
python -m unittest discover -s checks -v
```

The first command runs the same 12 baseline tests as the notebook. The second runs six additional local checks, including 36 scoring combinations and mocked network permission checks. See the [risk formula](docs/M3/M3-Working-Baseline.md#4-risk-scoring), [benchmark protocol](docs/M3/M3-Working-Baseline.md#benchmark-protocol) and [tool permissions](docs/M3/M3-Working-Baseline.md#tool-permissions). The 60 held-out cases and 10 adversarial variants are planned for M4.

## Optional live enrichment

Offline mode is the default. To query AbuseIPDB, copy `.env.example` to `.env` if the latter does not exist, set `ABUSEIPDB_API_KEY` locally and append `--live` to a run command. This sends public IP addresses to AbuseIPDB and may change scores. Use authorized data only. Keep secrets out of version control. Without a key, the runner uses offline scores.

See the [M3 design, scoring and limitations](docs/M3/M3-Working-Baseline.md).
