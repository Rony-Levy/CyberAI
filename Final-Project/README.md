# AI SOC Analyst | M1–M5

Rony Levy and Noa Cohen · Group 09

## M5 · End-to-end integration

[Submission report](docs/M5/M5-End-to-End.md) · [Executed notebook](notebooks/M5-End-to-End.ipynb) · [Open in Colab](https://colab.research.google.com/github/Rony-Levy/CyberAI/blob/main/Final-Project/notebooks/M5-End-to-End.ipynb) · [Offline results](outputs/m5/evaluation.json) · [Example reports](outputs/m5/walkthrough.json)

Run `python m5/run.py` from `Final-Project` with Python 3.10+ to verify all offline evidence. Use `python m5/run.py --input data/m4/demo.json` for one investigation and `python -m unittest discover -s m5 -v` for 15 workflow checks.

On the same 60 validation cases, urgent false alerts fell from four to two. Both versions caught 32 of 35 threats. M5 caught H14 and moved H15 to watch. Reviewing all three watch cases brings the workload to 37 cases, one more than M4.

To see the decision change as events arrive, run `python m5/diagnostics.py --demo-now`. The demo generates seven synthetic events locally. [Miss analysis](docs/M5/M5-End-to-End.md#why-four-threats-were-missed) shows what happens when the timing limits change. The external provider was tested with mocks only.

The three test commands cover **79 checks** across the project. Run them from `Final-Project`.

```bash
python -m unittest discover -s tests
python -m unittest discover -s checks
python -m unittest discover -s m5
```

### M4 references

[Integration report](docs/M4/M4-AI-Integration.md) · [Notebook](notebooks/M4-AI-Integration.ipynb) · [Open in Colab](https://colab.research.google.com/github/Rony-Levy/CyberAI/blob/main/Final-Project/notebooks/M4-AI-Integration.ipynb) · [Run metrics](outputs/m4/summary.json) · [Test log](outputs/m4/tests.txt)

## Project milestones

| Milestone | Contribution | What carries forward |
|---|---|---|
| [M1 · Scope](docs/M1/M1-Scope-and-Kickoff.md) | Define the SOC investigation and success criteria | The analyst makes the final decision. |
| [M2 · Architecture and data](docs/M2/M2-Architecture-and-Data.md) | Specify eight event fields, threat categories and an evaluation protocol | Synthetic events and separate labels support repeatable comparisons. |
| [M3 · Working baseline](docs/M3/M3-Working-Baseline.md) | Apply rules, IP enrichment and a 0–100 risk score | [Two reference investigations](notebooks/M3-Working-Baseline.ipynb) establish expected behavior. |
| [M4 · AI integration](docs/M4/M4-AI-Integration.md) | Add an offline authentication classifier and an analyst worksheet | [The notebook](notebooks/M4-AI-Integration.ipynb) compares rules and model decisions on the same events. |
| [M5 · End-to-end integration](docs/M5/M5-End-to-End.md) | Route cases, handle errors and verify outputs | [Offline replay](m5/run.py) and a separate opt-in provider path |

**Follow one investigation.** M1 describes repeated failures, an off-hours success and a PowerShell event. M3 turns those [five events](data/samples/sample_malicious.json) into a [critical report](outputs/samples/malicious_report.json) with a risk score of 100. [M4 regression tests](tests/test_m4_samples.py) preserve that result and the benign reference. [Case C58](outputs/m4/demo.json) shows what the model adds when failures span accounts.

**Scope at M4.** The prototype runs offline. It retains the M3 rule score and adds a separate model score. The LLM agent and live versus offline enrichment comparison remain future work. M3 provides an optional live IP lookup. The worksheet records analyst decisions locally. No component executes containment.

## M4 results

The authentication model flags patterns across accounts while preserving the M3 rule results. In 60 synthetic cases it caught five more malicious cases than M3 with the same two false alarms. In a [fresh 60-case challenge](outputs/m4/validation_metrics.json), it caught four more than M3 and raised three additional false alarms. Ten additional paired variants test how log text affects decisions. All actions require analyst review.

**Review the evidence.** Download [analyst.html](outputs/m4/analyst.html) and open it locally. Compare C58 and H37 to see why an identical score can have two different ground-truth labels. [Audit results](outputs/m4/audit.json) cover all 130 records. Export any recorded decisions before closing the worksheet.

### Results at the 0.75 threshold

| Synthetic set | Accuracy | Threats detected | False alarms | Critical cases detected |
|---|---:|---:|---:|---:|
| Original | 93.3% | 33/35 | 2/25 | 10/10 |
| Fresh validation | 88.3% | 32/35 | 4/25 | 10/10 |

The original set informed the threshold choice. Fresh validation missed the 90% accuracy and 10% false alarm targets. The [error analysis](docs/M4/M4-AI-Integration.md#why-threshold-changes-alone-cannot-resolve-shared-gateways) explains why identical features can support conflicting labels.

![Original benchmark at two thresholds and the M3 baseline](docs/M4/comparison.png)

## Run the M4 notebook

The [timing study](docs/M4/M4-AI-Integration.md#timing-study) measures training overlap and tests an experimental policy. On 126 synthetic cases with unseen feature combinations, it achieved 86.5% accuracy, 82.5% recall and 9.5% false alarms. Keep human review in place. The dashboard above uses the frozen default.

The [follow-up experiment](docs/M4/M4-AI-Integration.md#mean-gap-experiment) measures the mean time between failures. It missed one threat on the 126 development examples and raised one false alarm on a new draw of 126 cases from the same generator. These tests cover one synthetic behavior. The main dashboard retains the original 0.75 policy.

The [worksheet](outputs/m4/analyst.html) now summarizes review coverage, outstanding cases and requested corrections. Human review is pending. Keep reviewer exports outside Git.

For saved figures, open the [27-cell notebook](notebooks/M4-AI-Integration.ipynb). In Colab, sign in and choose **Runtime → Run all**. The notebook checks the downloaded inputs against a pinned revision. To run locally in an activated Python 3.10+ environment, use the following commands from the project directory.

```bash
python -m pip install -r requirements-notebook.txt
python -m jupyterlab notebooks/M4-AI-Integration.ipynb
```

## Reproduce M4 from the command line

Run from Final-Project with Python 3.10+ using only the standard library. These commands regenerate files under `outputs/m4`. Use a working copy to preserve recorded timings.

```bash
python src/m4.py --input data/m4/demo.json --out outputs/m4/demo.json
python src/evaluate_m4.py
python src/validation_m4.py
python src/review_cases.py
python src/robustness_m4.py
python -m unittest discover -s tests -v
python -m unittest discover -s checks -v
```

Start with [case C58](outputs/m4/demo.json). Compare the baseline risk score with the model score and inspect the event IDs. Download [review.html](outputs/m4/review.html) and open it locally to compare charts by event type and filter cases by outcome. Open the [worksheet](outputs/m4/analyst.html) separately to record human decisions. Drafts survive case changes in the current tab. Export recorded reviews as JSON and import that file to resume later.

## M3 working baseline

Run a rule-based investigation on a batch of synthetic logs. The CLI writes one JSON report with evidence, MITRE ATT&CK mappings, a risk score and suggested actions for analyst review. It never executes remediation.

[M1 · Scope](docs/M1/M1-Scope-and-Kickoff.md) · [M2 · Architecture and data](docs/M2/M2-Architecture-and-Data.md) · [M3 · Baseline and test results](docs/M3/M3-Working-Baseline.md)

### M3 interactive walkthrough

[![Open in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/Rony-Levy/CyberAI/blob/main/Final-Project/notebooks/M3-Working-Baseline.ipynb) · [View saved results on GitHub](notebooks/M3-Working-Baseline.ipynb)

Choose **Runtime → Run all** in Colab. The notebook uses the standard CPU runtime with pandas and Matplotlib, downloads six files from the revision pinned in the notebook, and verifies them before execution. It compares both reports, isolates the simulated IP bonus and runs all 12 tests. The CLI below uses only the standard library.

### M3 setup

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

### Run both M3 examples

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

## Verify M3 and M4

```bash
python -m unittest discover -s tests -v
python -m unittest discover -s checks -v
```

The first command runs 58 tests, including 12 M3 and 46 M4 tests. The second runs six additional local checks, including 36 scoring combinations and mocked network permission checks. See the [risk formula](docs/M3/M3-Working-Baseline.md#4-risk-scoring), [benchmark protocol](docs/M3/M3-Working-Baseline.md#benchmark-protocol) and [tool permissions](docs/M3/M3-Working-Baseline.md#tool-permissions). All 64 tests passed in the [recorded run](outputs/m4/tests.txt).

## Optional live enrichment for M3 only

The sample logs use documentation addresses. Live mode with a key skips these addresses and gives no reputation bonus. The saved 100-point example uses the offline fixture. Offline mode is the default. To query AbuseIPDB, copy `.env.example` to `.env` if the latter does not exist, set `ABUSEIPDB_API_KEY` locally and append `--live` to a run command. This sends public IP addresses to AbuseIPDB and may change scores. Use authorized data only. Keep secrets out of version control. Without a key, the runner uses offline scores.

See the [M3 design, scoring and limitations](docs/M3/M3-Working-Baseline.md).
