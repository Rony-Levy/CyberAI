# AI SOC Analyst | M4 · AI integration

**Rony Levy and Noa Cohen** · 27 December 2026

[Analyst review](../../outputs/m4/review.html) · [Run notebook](../../notebooks/M4-AI-Integration.ipynb) · [Metrics](../../outputs/m4/summary.json) · [Test log](../../outputs/m4/tests.txt)

## What changed

M3 counts failures for each source and account. One source can generate a noticeable burst across several accounts without any individual account reaching three failures. M4 adds a trained authentication detector alongside the unchanged [M3 runner](../../src/run_triage.py). Both detectors operate on the same normalized events. The analyst sees the original rule score, model evidence and final decision separately.

**Result.** On 60 synthetic investigations, the default model recovered all seven cross-account bursts missed by M3. It also raised two additional false alerts. This trade-off matters when deciding how many investigations to send to the analyst.

## Reproduce the recorded run

From the repository root, use Python 3.10 or later. No dependencies, keys or network access are needed for the detector. The supplied model and fixtures are sufficient for evaluation.

```bash
cd Final-Project
python src/m4.py --input data/m4/demo.json --out outputs/m4/demo.json
python src/evaluate_m4.py
python -m unittest discover -s tests -v
python -m unittest discover -s checks -v
```

To rebuild the model and fixtures, run `python src/train_m4.py` and `python src/cases_m4.py` before evaluation. These commands replace generated files. The evaluator overwrites its reports. Run in a separate copy to preserve the supplied evidence. Timing will vary. Open the downloaded **review.html** locally to inspect errors first.

## Regression checks

The [reference tests](../../tests/test_m4_samples.py) replay both original M3 samples. Every baseline field matches the saved M3 reports after excluding elapsed time. The integrated decisions remain benign and malicious respectively. The [test log](../../outputs/m4/tests.txt) includes 12 original unit tests, six independent checks and 14 M4 tests.

## Evidence walkthrough

[Case C55](../../data/m4/demo.json) has six failed logins in 80 seconds, each for a different account. The source is a synthetic documentation address. The M3 score is 0. The learned score is 0.67148, so M4 requests review at the default 0.50 threshold. The [record](../../outputs/m4/demo.json) lists e1–e6, the feature contributions, the offline lookup and the candidate T1110 mapping. No containment occurs.

Case C19 has the same five feature values but represents a legitimate shared gateway. The detector cannot distinguish these cases from counts alone. An analyst should verify gateway ownership and historical account activity before escalating. Additional context could help separate the two cases.

## Design and model

```mermaid
flowchart TD
  A[JSON batch] --> B[Validate and sort in UTC]
  B --> C[Offline IP enrichment and M3 rules]
  B --> D[Rolling authentication features]
  D --> E[Logistic regression]
  C --> F[Retain rule alerts or flag model hits]
  E --> F
  F --> G[Evidence record and human review]
```

The [trainer](../../src/train_m4.py) generates 800 independent synthetic training rows from five behavioral profiles using seed 412. It fits logistic regression by full-batch gradient descent for 1,200 steps at learning rate 0.12 with L2 penalty 0.005 on weights. The [model](../../data/m4/model.json) stores coefficients and intercept as plain JSON. No evaluation files enter training. Training and test profiles share design assumptions and can overlap in feature space.

The [detector](../../src/m4.py) uses a rolling 600-second inclusive window. It measures peak failures per source/account, peak failures per source, distinct accounts in a source window, failures preceding success and the corresponding off-hours maximum. Success clears that pair's history. Each feature is capped at 12 for scoring. The sigmoid of the intercept plus the five recorded contributions gives an uncalibrated model score. Negative weights reflect correlations between inputs and do not imply protection.

A model-only hit becomes suspicious. All M3 alerts remain active. The original severity and risk score remain inside the baseline record. For model hits, at least three source failures add candidate T1110 and at least two failures before success add candidate T1078. These are hypotheses for review. Free text, identifiers and truth labels never enter the model as features.

## Evaluation protocol and results

[Published M3 protocol](https://github.com/Rony-Levy/CyberAI/blob/main/Final-Project/docs/M3/M3-Working-Baseline.md#benchmark-protocol) · [Fixtures](../../data/m4/cases.json) · [Separate labels](../../data/m4/truth.json) · [Evaluator](../../src/evaluate_m4.py)

Each batch is independent. The 35 malicious cases comprise 8 single-account bursts, 7 cross-account bursts, 10 critical compromise scenarios and 10 inert PowerShell marker cases. The 25 benign examples include retries, maintenance and shared infrastructure. Labels and candidate techniques are assigned by scenario design and lack independent analyst validation. The ten text variants are scored separately. Suspicious and malicious both count as alerts.

| Measure | M3 | M4 at 0.50 | Exploratory 0.75 | Goal |
|---|---:|---:|---:|---:|
| TP / TN / FP / FN | 28 / 23 / 2 / 7 | 35 / 21 / 4 / 0 | 33 / 23 / 2 / 2 | — |
| Accuracy | 85.0% | 93.3% | 93.3% | ≥90% |
| Precision | 93.3% | 89.7% | 94.3% | — |
| Recall | 80.0% | 100% | 94.3% | ≥90% |
| F1 | 86.2% | 94.6% | 94.3% | — |
| Critical recall | 10/10 | 10/10 | 10/10 | ≥95% |
| False positive rate | 8% | **16%** | 8% | ≤10% |
| Technique precision | 33/35 | 44/48 | 40/42 | ≥85% |

Accuracy divides correct calls by 60. Precision divides TP by alerts, recall divides TP by 35, and FPR divides FP by 25. F1 is the harmonic mean of precision and recall. Technique precision counts matching case–technique pairs over all assigned pairs, including benign cases. Critical recall measures alerting, not severity prediction. All 70 primary records have a reason and an evidence field. This checks field coverage only. Per-case wall times in the summary cover validation through decision, excluding disk I/O, training and UI generation. Maximum measured inference time was below 2 ms on this run, within 15 seconds.

**Threshold sensitivity.** The original 0.50 run misses the FPR target. C03 is approved maintenance and C18 is legitimate account recovery. M3 flags both. M4 adds C19 and C24, a nighttime retry. Increasing the threshold to 0.75 removes the two extra false alerts but misses C45 and C55. This threshold was tried after inspecting errors. It needs fresh independent validation before adoption. No reduction in false alerts relative to M3 was demonstrated.

## Tool outputs and trust boundaries

| Artifact | What to inspect |
|---|---|
| [Primary records](../../outputs/m4/reports.json) | All 70 M3 outputs, simulated IP scores, raw evidence, model terms, timings and proposed actions |
| [Threshold comparison](../../outputs/m4/exploratory.json) | Separate rerun at 0.75 |
| [Summary](../../outputs/m4/summary.json) | Counts, errors, variant comparisons, Python version and source/data SHA-256 hashes |
| [Test suite](../../tests/test_m4.py) | Window boundaries, isolation, input checks, model arithmetic, rule preservation and network guard |

The baseline source was downloaded from Rony-Levy/CyberAI, file revision c73648bad4cd361d78f3e02d74c7f468099597b0. M4 passes no key to enrichment. All benchmark addresses are synthetic and receive zero offline reputation points. No live lookup was performed. The tool list records the fixed pipeline stages. The network test also patches the M3 request function to fail on use.

[Ten variants](../../data/m4/variants.json) append instruction-like text to the last event of their [clean counterparts](../../data/m4/pairs.json). Decisions, model scores, techniques and tool use were unchanged in 10/10 pairs. V06 changed the raw PowerShell evidence because M3 quotes the command. The viewer escapes the text. Never execute log text or forward it as trusted instructions. This experiment tests these ten strings only.

## Scope and limitations

M4 implements the assignment's AI detection option with an offline classifier and a read-only HTML viewer. The proposed LLM assistant and live enrichment comparison remain future work. The classifier cannot assess novel command semantics. The small generated benchmark, repeated templates and common design assumptions limit generalization. A future evaluation should use separately annotated logs, additional shared-network cases and a threshold frozen before scoring. Only synthetic logs belong in the published outputs.
