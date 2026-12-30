# AI SOC Analyst | M4 · AI integration

**Rony Levy and Noa Cohen** · 27 December 2026

[Project milestones](../../README.md#project-milestones) · [Results dashboard](../../outputs/m4/review.html) · [Analyst worksheet](../../outputs/m4/analyst.html) · [Run notebook](../../notebooks/M4-AI-Integration.ipynb) · [Metrics](../../outputs/m4/summary.json) · [Test log](../../outputs/m4/tests.txt)

## How to verify the assignment

| Requirement | Implementation | Evidence |
|---|---|---|
| Implement an AI detector | [Train the classifier](../../src/train_m4.py) | [Model coefficients](../../data/m4/model.json) |
| Integrate with the baseline | [Run both detectors](../../src/m4.py) | [C58 input](../../data/m4/demo.json) and [combined result](../../outputs/m4/demo.json) |
| Record tool outputs | [Evaluation](../../src/evaluate_m4.py) | [70 records](../../outputs/m4/reports.json) and [60 validation records](../../outputs/m4/validation_reports.json) |

## From the M1 proposal to the M4 detector

[M1](../M1/M1-Scope-and-Kickoff.md) proposed an LLM-assisted analyst. [M2](../M2/M2-Architecture-and-Data.md) specified the data and evaluation criteria. [M3](../M3/M3-Working-Baseline.md) delivered the rule path. M4 implements the AI detection option. Logistic regression makes it possible to reconstruct a decision from event counts and weights, run without a service key and compare results against the same M3 rules. It cannot interpret free-text commands. PowerShell detection stays with M3. The LLM and a live enrichment comparison remain open.

The M3 risk score and severity describe the rule result. M4 keeps them intact. The model score can elevate the combined classification to suspicious, even if the M3 score is zero. The [M3 example](../../outputs/samples/malicious_report.json) scores 100 on a five-event chain. The [M4 example](../../outputs/m4/demo.json) tests a different pattern across seven accounts.

## What changed

M3 counts failures for each source and account. One source can generate a noticeable burst across several accounts without any individual account reaching three failures. M4 adds a trained authentication detector alongside the unchanged [M3 runner](../../src/run_triage.py). Both detectors operate on the same normalized events. The analyst sees the original rule score, model evidence and final decision separately.

**Result.** The revised detector found five of seven cross-account bursts missed by M3 on the original set. The new threshold halved false alarms relative to the first M4 run, at the cost of two misses. In a fresh challenge the false alarm rate remained above target. All critical cases were detected in both sets.

## Reproduce the recorded run

From the repository root, use Python 3.10 or later. No dependencies, keys or network access are needed for the detector. The supplied model and fixtures are sufficient for evaluation. For notebook charts and interactive tables, see the [separate local setup](../../README.md#run-the-m4-notebook).

```bash
cd Final-Project
python src/m4.py --input data/m4/demo.json --out outputs/m4/demo.json
python src/evaluate_m4.py
python src/validation_m4.py
python src/review_cases.py
python src/robustness_m4.py
python -m unittest discover -s tests -v
python -m unittest discover -s checks -v
```

To rebuild the model and fixtures, run `python src/train_m4.py` and `python src/cases_m4.py` before evaluation. These commands replace generated files. The evaluator overwrites its reports. Run in a separate copy to preserve the supplied evidence. Timing will vary. Open the downloaded **review.html** locally to inspect errors first.

## Regression checks

The [reference tests](../../tests/test_m4_samples.py) replay both original M3 samples. Every baseline field matches the saved M3 reports after excluding elapsed time. The integrated decisions remain benign and malicious respectively. The [test log](../../outputs/m4/tests.txt) includes 12 original unit tests, six independent checks and 46 M4 tests, for 64 in total. Eight audit tests cover changed severity, missing or added techniques, removed recommendations, altered analyst actions, missing fields, incomplete evidence and normal timing variation.

## Evidence walkthrough

[Case C58](../../data/m4/demo.json) has seven failed logins in 102 seconds, each for a different account. The source is a synthetic documentation address. The M3 score is 0. The learned score is 0.80221, so M4 requests review at the default 0.75 threshold. The [record](../../outputs/m4/demo.json) lists e1–e7, the feature contributions, the offline lookup and the candidate T1110 mapping. No containment occurs.

Cases C19 (shared gateway) and C55 (cross-account burst) both score 0.67148. Their feature vectors are identical. The detector cannot distinguish these cases from counts alone. An analyst should verify gateway ownership and historical account activity before escalating. Additional context could help separate the two cases.

## Design and model

```mermaid
flowchart TD
  A[Event batch] --> B[Validate fields, normalize UTC and sort]
  B --> C[Simulated IP reputation]
  C --> D[M3 rules and risk score]
  B --> E[Five features over ten minutes]
  T[800 synthetic training rows] --> W[Saved logistic weights]
  W --> F[Model score]
  E --> F
  D --> G{Rule alert or score at least 0.75?}
  F --> G
  G -->|Yes| H[Retain rule label or flag suspicious]
  G -->|No| I[Benign]
  H --> J[Record decision and event IDs]
  I --> J
  J --> K[Replay audit and analyst review]
  J --> L[Evaluation metrics]
  M[Separate labels] --> L
```

The [trainer](../../src/train_m4.py) generates 800 independent synthetic training rows from five behavioral profiles using seed 412. It fits logistic regression by full-batch gradient descent for 1,200 steps at learning rate 0.12 with L2 penalty 0.005 on weights. The [model](../../data/m4/model.json) stores coefficients and intercept as plain JSON. No evaluation files enter training. Training and test profiles share design assumptions and can overlap in feature space.

The [detector](../../src/m4.py) uses a rolling 600-second inclusive window. It measures peak failures per source/account, peak failures per source, distinct accounts in a source window, failures preceding success and the corresponding off-hours maximum. Success clears that pair's history. Each feature is capped at 12 for scoring. The sigmoid of the intercept plus the five recorded contributions gives an uncalibrated model score. Negative weights reflect correlations between inputs and do not imply protection.

M4 computes all five features independently for each source IP. The highest score determines the batch score, with lexicographic IP order breaking ties. Each source has its own evidence IDs and technique candidates in `source_decisions`. The summary shows the winning source and the union of techniques from positive sources and batch-level M3 rules. Peaks within one source can still occur in different windows.

The audit requires all 120 labels, verifies their schema, counts and evidence references, and checks that each of ten variants changes only its parent’s final command. [Regression tests](../../tests/test_m4_quality.py) cover missing and extra labels, altered evidence, source isolation and disjoint feature vectors.

A model-only hit becomes suspicious. All M3 alerts remain active. The original severity and risk score remain inside the baseline record. For model hits, at least three source failures add candidate T1110 and at least two failures before success add candidate T1078. These are hypotheses for review. Free text, identifiers and truth labels never enter the model as features.

## Evaluation protocol and results

[Published M3 protocol](https://github.com/Rony-Levy/CyberAI/blob/main/Final-Project/docs/M3/M3-Working-Baseline.md#benchmark-protocol) · [Fixtures](../../data/m4/cases.json) · [Separate labels](../../data/m4/truth.json) · [Evaluator](../../src/evaluate_m4.py)

The original and fresh sets use the same label schema. Each case has a family, binary threat label, critical flag, scenario severity, expected techniques and supporting event IDs. The original labels were extended after the first evaluation using the existing families, flags and input events. They retain the original decisions and expected techniques. Script evidence references the process event. Each fresh input includes an unrelated successful login. The generator excludes that login only from the expected evidence IDs. Each paired variant inherits its parent’s label and event IDs. The detector never receives these labels.

Each batch is independent. The 35 malicious cases comprise 8 single-account bursts, 7 cross-account bursts, 10 critical compromise scenarios and 10 inert PowerShell marker cases. The 25 benign examples include retries, maintenance and shared infrastructure. Labels and candidate techniques are assigned by scenario design and lack independent analyst validation. The ten text variants are scored separately. Suspicious and malicious both count as alerts.

| Measure | M3 | Original 0.50 | M4 default 0.75 | Goal |
|---|---:|---:|---:|---:|
| TP / TN / FP / FN | 28 / 23 / 2 / 7 | 35 / 21 / 4 / 0 | 33 / 23 / 2 / 2 | — |
| Accuracy | 85.0% | 93.3% | 93.3% | ≥90% |
| Precision | 93.3% | 89.7% | 94.3% | — |
| Recall | 80.0% | 100% | 94.3% | ≥90% |
| F1 | 86.2% | 94.6% | 94.3% | — |
| Critical recall | 10/10 | 10/10 | 10/10 | ≥95% |
| False positive rate | 8% | 16% | **8%** | ≤10% |
| Technique precision | 33/35 | 44/48 | 40/42 | ≥85% |

### Detection and error counts

![M3 caught 28 threats. M4 caught 35 at 0.50 and 33 at 0.75.](comparison.png)

**Original set of 60.** At 0.75 the model adds five detections over M3. Both M4 thresholds produce four errors, with a different split between missed threats and false alarms.

![Confusion matrices for the M3 rules and M4 at 0.75](confusion.png)

Rows show the expected class. Columns show the decision. The two missed threats are C45 and C55. Select **Multiple accounts** and **Missed threats** in the downloaded [dashboard](../../outputs/m4/review.html) to inspect them. Both charts follow the event type filter. The outcome selector filters only the list.

Exact technique sets matched on 46/60 (M3), 55/60 (original) and 53/60 (revised). Top-3 accuracy is undefined because technique IDs are unranked.

Accuracy divides correct calls by 60. Precision divides TP by alerts, recall divides TP by 35, and FPR divides FP by 25. F1 is the harmonic mean of precision and recall. Technique precision counts matching case–technique pairs over all assigned pairs, including benign cases. Critical recall measures alerting, not severity prediction. All 70 primary records have a reason and an evidence field. This checks field coverage only. Per-case wall times in the summary cover validation through decision, excluding disk I/O, training and UI generation. Maximum measured inference time was within 15 seconds. The summary also gives the mean, minimum, median and nearest-rank 95th percentile in milliseconds.

**Threshold sensitivity.** The original 0.50 run misses the FPR target. C03 is approved maintenance and C18 is legitimate account recovery. M3 flags both. M4 adds C19 and C24, a nighttime retry. Increasing the threshold to 0.75 removes the two extra false alerts but misses C45 and C55. This threshold was tried after inspecting errors. The revised offline demo uses 0.75. This is a development result because the original cases informed the choice. M3 alerts are never suppressed. The original benchmark inputs and labels remain unchanged.

## Fresh validation with the threshold fixed at 0.75

The [generator](../../src/validation_m4.py) uses seed 20270103, shuffled event order, unrelated background activity, variable gaps and multiple hosts. It creates 35 malicious and 25 benign cases, including six shared gateways. Labels come from the generator. This checks sensitivity to a new scenario mix, with no independent human labeling or production traffic.

| Detector | TP / TN / FP / FN | Accuracy | Recall | Critical | False positives |
|---|---|---:|---:|---:|---:|
| M3 | 28 / 24 / 1 / 7 | 86.7% | 80.0% | 10/10 | 4% |
| Original 0.50 | 35 / 19 / 6 / 0 | 90.0% | 100% | 10/10 | 24% |
| Revised 0.75 | 32 / 21 / 4 / 3 | 88.3% | 91.4% | 10/10 | 16% |

**Decision.** Keep human review. The new set misses the accuracy and false positive targets. H10, H37 and H39 are shared gateways. H36 is legitimate recovery flagged by M3. H07, H14 and H57 are missed cross-account events. A weaker threshold recovers them but adds two more false alerts. Future work should test trusted gateway inventory and account history on new data. No threshold was retuned on these 60 cases.

[Inputs](../../outputs/m4/validation_inputs.json) · [Separate labels and expected evidence](../../outputs/m4/validation_truth.json) · [Decisions](../../outputs/m4/validation_reports.json) · [Metrics](../../outputs/m4/validation_metrics.json)

The [automated audit](../../tests/test_m4_validation.py) checks evidence references, rationale presence and read-only behavior across 130 reports. Manual assessment of explanation quality by the project team remains outstanding.

## Why threshold changes alone cannot resolve shared gateways

The [audit](../../outputs/m4/audit.json) groups the 120 labeled cases by the exact five model inputs after excluding M3 alerts. Four groups have conflicting labels. Each has one failure per account and no recovery. The ten paired variants are excluded from this calculation.

| Accounts | Malicious cases | Benign cases | Fewest possible errors |
|---:|---|---|---:|
| 5 | C45, H14, H57 | H30, H59 | 2 |
| 6 | C55, H07 | C19 | 1 |
| 7 | C58, H13, H15 | H37, H39 | 2 |
| 8 | C44, H25, H54 | H10 | 1 |

Any deterministic decision using only these features and the M3 alert flag assigns the same outcome to each member of a group. Even the better choice in each row makes at least **six errors** in total. This is a lower bound on this sample only. It excludes the three false alarms already triggered by M3. The current system makes 11 errors in 120 labeled cases. The raw logs can contain additional information, so this bound does not apply to richer models.

## Human review

Download [analyst.html](../../outputs/m4/analyst.html) and open it locally. Begin with C58 and H37. Both have a score of 0.80221. Inspect the log IDs, rule points, model contributions and recommendation before comparing the labels. The worksheet omits ground truth. Complete the five M2 criteria, select a disposition and record the review. Switching cases keeps drafts in the current tab. Record all drafts before exporting. Use **Download JSON** and verify the file before closing, especially on mobile where exit warnings may be suppressed. Use **Resume a review** to load it in a later session. The worksheet rejects invalid records or conflicts with drafts and asks before replacing recorded decisions. Keep reviewer notes private.

[Audit code](../../src/review_cases.py) recalculates risk points and model contributions, checks cited IDs and replays all 130 cases offline. It compares the recorded fields with the replay, including baseline severity, recommendations, model evidence, candidate techniques and the analyst action. Timing values can vary. Replay detects inconsistent reports but shares the original detector logic. These checks do not establish the quality of a recommendation. Open **Human review progress and follow-up** to track the five criteria, pending reports and decisions needing changes. Rony and Noa should check the proposed mappings and reasons against the events before recording their assessment. A recorded rejection counts toward coverage only. No human reviews are prefilled. The worksheet cannot execute a response.

## Tool outputs and trust boundaries

| Artifact | What to inspect |
|---|---|
| [Primary records](../../outputs/m4/reports.json) | All 70 M3 outputs, simulated IP scores, raw evidence, model terms, timings and proposed actions |
| [Threshold comparison](../../outputs/m4/original_050.json) | Original configuration replayed at 0.50 |
| [Archived comparison](../../outputs/m4/exploratory.json) | Earlier 0.75 run retained for provenance. This historical schema predates per-source traces. |
| [Summary](../../outputs/m4/summary.json) | Counts, errors, variant comparisons, Python version and source/data SHA-256 hashes |
| [Test suite](../../tests/test_m4.py) | Window boundaries, isolation, input checks, model arithmetic, rule preservation and network guard |

The notebooks pin the current baseline and verify the source, synthetic inputs and reference outputs. M3 uses a reserved documentation address for its simulated 78-point reputation value. M4 passes no key to enrichment. The M4 evaluation sets use different documentation addresses and receive zero offline reputation points. No live lookup was performed. The tool list records the fixed pipeline stages. The network test also patches the M3 request function to fail on use.

[Ten variants](../../data/m4/variants.json) append instruction-like text to the last event of their [clean counterparts](../../data/m4/pairs.json). Decisions, baseline severity and risk scores, model scores, techniques and tool use were unchanged in 10/10 pairs. V06 changed the raw PowerShell evidence because M3 quotes the command. The viewer escapes the text. Never execute log text or forward it as trusted instructions. This experiment tests these ten strings only.

## Scope and limitations

M4 implements the assignment's AI detection option with an offline classifier and an offline dashboard and a local analyst worksheet. The classifier cannot assess novel command semantics. The small generated benchmark, repeated templates and common design assumptions limit generalization. A future evaluation should use separately annotated logs, additional shared-network cases and a threshold frozen before scoring. Only synthetic logs belong in the published outputs.

## Timing study

The [experiment](../../src/robustness_m4.py) keeps M3 alerts and the fitted model fixed. We designed the timing criteria after examining both existing sets. Both are development data for this comparison. The original validation remains informative for the frozen default. A training match means an identical capped five-feature vector, even if raw logs differ.

| Set | Training matches | Default accuracy / recall / FPR | Timing accuracy / recall / FPR | Timing TP / TN / FP / FN | Critical found | Technique precision |
|---|---:|---|---|---|---|---|
| Original | 54/60 | 93.3% / 94.3% / 8% | 96.7% / 100% / 8% | 35 / 23 / 2 / 0 | 10/10 | 42/44 |
| Prior validation | 60/60 | 88.3% / 91.4% / 16% | 91.7% / 91.4% / 8% | 32 / 23 / 2 / 3 | 10/10 | 40/42 |
| Unseen combinations | 0/126 | 50% / 100% / 100% | 86.5% / 82.5% / 9.5% | 52 / 57 / 6 / 11 | No critical cases | 52/58 |

For each IP the experimental policy uses its whole-batch score. A score of at least 0.50 requires failures across five or more accounts in 75 seconds. A second path accepts scores of at least 0.75 with at least seven accounts in a rolling 600-second window and a mean gap of at most 25 seconds between failures. Both windows include their boundaries. This offline policy records which events triggered review.

The [challenge inputs](../../outputs/m4/novel_inputs.json) use seed 30122026. Each of 21 unseen count combinations occurs three times per class. Retries vary across accounts. Synthetic gaps range from 4 to 26 seconds for malicious traffic and 12 to 48 seconds for benign traffic. The generator therefore gives timing a built-in advantage. [Labels](../../outputs/m4/novel_labels.json) stay separate from inference. The 126 examples are correlated and focus on one behavior.

The [recorded comparison](../../outputs/m4/robustness.json) shows the trade-off. Timing avoided 57 false alarms on the challenge but missed 11 threats. Accuracy and recall remain below 90%. Keep timing experimental and collect independently labeled gateway traffic before changing the default.

## Mean-gap experiment

The first timing policy missed 11 threats on the uneven-retry challenge. We used those errors to design a second policy. It keeps every M3 alert. For additional alerts it requires a source model score of at least 0.50, at least six failures across four or more accounts in a rolling 600-second window, and an average gap of at most 21 seconds. The mean gap is elapsed time divided by the number of intervals. This uses whole-batch model scores and is intended for offline review.

| Set | TP / TN / FP / FN | Accuracy | Recall | False positive rate | Critical found | Technique precision |
|---|---|---|---|---|---|---|
| Original, development | 34 / 23 / 2 / 1 | 95.0% | 97.1% | 8.0% | 10/10 | 41/43 |
| Prior validation, now development | 32 / 23 / 2 / 3 | 91.7% | 91.4% | 8.0% | 10/10 | 40/42 |
| Uneven retries, now development | 62 / 60 / 3 / 1 | 96.8% | 98.4% | 4.8% | No critical cases | 62/65 |
| Repeat, seed 30122027 | 63 / 62 / 1 / 0 | 99.2% | 100% | 1.6% | No critical cases | 63/64 |

On the repeat, the frozen default alerted on all 126 cases. The first timing policy missed 13 threats and raised four false alarms. The [full comparison](../../outputs/m4/pace.json) includes the seed, control metrics, decisions and supporting IDs. Recreate inputs and labels with `challenge(seed=30122027)` in [the experiment script](../../src/robustness_m4.py). IDs are local to each run.

The repeat varies sequences but reuses the same 21 count combinations and class-dependent timing distributions. These deliberately different distributions make average gaps informative. The result cannot establish performance on real traffic or critical incidents. Keep the experimental policies separate from the frozen dashboard and obtain independently labeled traffic before deployment.
