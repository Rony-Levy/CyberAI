# M5 | End-to-end integration

**Group 09 · Rony Levy and Noa Cohen · 10 January 2027**

[Project](../../README.md) · [Executed notebook](../../notebooks/M5-End-to-End.ipynb) · [Open in Colab](https://colab.research.google.com/github/Rony-Levy/CyberAI/blob/main/Final-Project/notebooks/M5-End-to-End.ipynb) · [Case results](../../outputs/m5/evaluation.json) · [Five full reports](../../outputs/m5/walkthrough.json)

M4 flagged H15 and H37 with the same model score, 0.80221. H15 was a simulated attack and H37 was a legitimate shared gateway. Could the time between failures help tell them apart?

For this pair, timing alone was insufficient. M5 put both cases on watch. Across the full validation set, urgent false alerts fell from four to two, but reviewing the watch queue would add three cases. This is why the report tracks missed threats and analyst workload alongside accuracy.

## How M5 builds on M1–M4

The [M1 success criteria](../M1/M1-Scope-and-Kickoff.md) set a 10% false positive target. The [M2 evaluation plan](../M2/M2-Architecture-and-Data.md) counts suspicious and malicious decisions as alerts. M5 keeps those two classifications in the urgent queue. Watch cases are counted separately and a threat in watch counts as a miss.

M5 runs the [M3 rules](../M3/M3-Working-Baseline.md) and uses the [M4 classifier](../M4/M4-AI-Integration.md) without retraining. It adds timing to the routing decision. The M4 dashboard and worksheet still show M4 decisions. Use the [M5 case comparison](../../outputs/m5/evaluation.json) to see all three decisions side by side.

## Reproduce the handoff

Use Python 3.10+ from the repository's `Final-Project` directory. The CLI uses the standard library and needs no installation, account, key or network. The notebook uses pandas and Matplotlib for presentation. Its setup can fetch pinned files if local files are absent.

| Requirement | Run | Evidence of success |
|---|---|---|
| Complete workflow | `python m5/run.py --input data/m4/demo.json` | C58 returns an urgent review, five supporting IDs, T1110, pending reviewer and zero calls |
| Error handling | `python -m unittest discover -s m5 -v` | 15 tests including rejection, recovery, provider failures and repeated runs |
| Reproducible execution | `python m5/run.py` | Rebuilds and compares results and [SHA-256 manifest](../../outputs/m5/manifest.json) without writing files |

Run the verification command before changing anything. To intentionally replace the three generated artifacts in a working copy, run `python m5/run.py --write`, inspect the diff, then verify again. The prior suites run with `python -m unittest discover -s tests` and `python -m unittest discover -s checks` (58 + 6 checks). The M5 tests are isolated so the M4 notebook stays reproducible.

## Follow one case

1. [Read and validate](../../m5/pipeline.py) one JSON batch. Check the eight M3 fields, timestamps with offsets, IP syntax, supported event types and unique IDs. Normalize to UTC and sort. Both historical process event names are accepted.
2. Compute one M3 risk score for the batch. M4 scores each source IP separately and reports the highest score. The frozen model file is verified before use. The detector receives events only. Labels enter the [scoring step](../../m5/run.py) after decisions.
3. Keep every M3 alert. Use the previously documented [M4 timing experiment](../M4/M4-AI-Integration.md#timing-study) to prioritize additional alerts. A source score of at least 0.50 needs failures across at least five accounts within 75 seconds. A second path requires a score of at least 0.75, at least seven accounts within 600 seconds and a mean failure gap of at most 25 seconds. Boundaries are inclusive. Scores use the whole batch, so this is retrospective analysis.
4. Route alerts to **urgent**. Keep unconfirmed M4 hits in **watch** for a later check of gateway ownership and session history. Other cases are **routine**. The binary metric counts only urgent cases as alerts. A negative binary decision cannot establish safety.
5. Return the M3 risk and evidence, per-source scores, timed IDs, candidate techniques and recommendation. The analyst checks ownership, supporting events and business context before approving, amending or rejecting the recommendation. No approval is prefilled and no containment runs.

| Example | M3 risk | M4 model score | M5 queue | Evidence to review |
|---|---:|---:|---|---|
| M3 malicious sample | 100 | 0.93959 | Urgent | Three rule techniques and a simulated 15-point reputation bonus |
| M3 benign sample | 0 | 0.02556 | Routine | No matching risk rule |
| C58 | 0 | 0.80221 | Urgent | Five distinct accounts in the short window, e1–e5 |
| H37 | 0 | 0.80221 | Watch | Shared gateway, insufficient timing evidence |
| H15 | 0 | 0.80221 | Watch | Slower threat with the same score as H37 |

The M3 score measures rule risk. C58 shows why a zero rule score can still merit an urgent model-based review. M5 retains the M4 classifier and weights. The integration change is the routing decision and traceable handoff.

## Offline evaluation

Each set contains 35 malicious and 25 benign cases, including ten critical threats among the 35. Accuracy uses 60 cases, recall uses 35 and false positive rate uses 25. M3 and M4 are rerun on the same events as M5. No external lookup contributes to this table.

| Set | Detector | TP / TN / FP / FN | Accuracy | Recall | FPR |
|---|---|---|---:|---:|---:|
| Original | M3 | 28 / 23 / 2 / 7 | 85.0% | 80.0% | 8% |
| Original | M4 | 33 / 23 / 2 / 2 | 93.3% | 94.3% | 8% |
| Original | M5 | 35 / 23 / 2 / 0 | 96.7% | 100% | 8% |
| Prior validation | M3 | 28 / 24 / 1 / 7 | 86.7% | 80.0% | 4% |
| Prior validation | M4 | 32 / 21 / 4 / 3 | 88.3% | 91.4% | 16% |
| Prior validation | M5 | 32 / 23 / 2 / 3 | 91.7% | 91.4% | 8% |
| New stress set | M3 | 28 / 24 / 1 / 7 | 86.7% | 80.0% | 4% |
| New stress set | M4 | 33 / 19 / 6 / 2 | 86.7% | 94.3% | 24% |
| New stress set | M5 | 34 / 24 / 1 / 1 | 96.7% | 97.1% | 4% |

**Five recovered threats.** M4 caught C09, C15, C30, C44 and C58 where M3 missed them. M5 retains all five and adds C45 and C55. C03 and C18 remain false alerts.

**What changed on prior validation.** H37 and H39 move from false alerts to watch. H10 (gateway) and H36 (legitimate recovery) remain false alerts. H14 is recovered, while H15 moves to watch and counts as missed. H07 and H57 remain missed. M4 issued 36 alerts. M5 issues 34 alerts plus three watch cases. If analysts inspect both queues they handle 37 cases, including four benign cases. The urgent queue shrinks by two cases. The total number of cases to inspect increases by one if the analyst checks every watch case.

**Limits.** Both earlier sets informed the M4 timing study. The [new stress generator](../../m5/cohort.py) uses seed 5012027, shuffled events, background logins, eight gateways and overlapping timing distributions. Class-specific generation can favor timing. S22 is missed and S36 is a false alert. A single benign error changes FPR by four percentage points. M5 detects 10/10 critical cases in each set. Technique precision is 42/44, 40/42 and 44/45 respectively. All ten paired text variants preserve the tested decision fields. These synthetic checks do not establish production performance or human approval.

## Why four threats were missed

The [diagnostics](../../m5/diagnostics.py) inspect every false negative in the three cohorts. All four are distributed failures. No single source/account pair reached three failures, so M3 had no rule to preserve. All four scored at least 0.50. The missing condition was temporal corroboration. The original cohort had no misses.

| Case | Accounts | Score | Fastest five distinct accounts | What prevented an urgent alert |
|---|---:|---:|---:|---|
| H07 | 6 | 0.67148 | 81 s | The shortest span exceeds 75 s by six seconds. Six accounts cannot qualify for the seven-account path. Routine. |
| H57 | 5 | 0.50740 | 80 s | Five seconds outside the inclusive window. H14 reached five in exactly 75 s and did trigger. Routine. |
| H15 | 7 | 0.80221 | 126 s | The six gaps total 199 s, averaging 33.17 s against a 25 s ceiling. M4 alerted. M5 retains it in watch. |
| S22 | 5 | 0.50740 | 85 s | Ten seconds beyond the short window, with too few accounts for the sustained path. Routine. |

Only H15 appears in watch. H07, H57 and S22 would require a separate review of routine cases. H15 shares an M4 score with benign gateways H37 and H39. Before escalation, check whether the source is a known gateway and compare the affected accounts with their usual activity. Those context fields are unavailable in these samples.

### Sensitivity to the timing rules

Each row uses the same cases, weights, score thresholds and M3 rules. Entries show **threats detected out of 35 / false alerts out of 25**. The [evaluation file](../../outputs/m5/evaluation.json) records the event IDs, measured spans and changed decisions under `diagnostics`.

| Five-account limit | Mean gap limit | Prior validation | Stress |
|---:|---:|---:|---:|
| 75 s | 25 s | 32 / 2 | 34 / 1 |
| 80 s | 25 s | 33 / 3 | 34 / 1 |
| 85 s | 25 s | 34 / 3 | 35 / 1 |
| 75 s | 35 s | 33 / 4 | 34 / 5 |
| 85 s | 35 s | 35 / 4 | 35 / 5 |

At 85 s, H07 and H57 are recovered alongside a new false alert on H37. This raises validation FPR from 8% to 12%, above the 10% target. Raising the mean gap to 35 s recovers H15 but also alerts on both H37 and H39. Keep 75 s and 25 s for the submitted run. These comparisons use known errors and are exploratory. Freeze any proposed change before collecting a new test set.

## Local event stream

Run `python m5/diagnostics.py --demo-now`. Seven synthetic failures are created locally at roughly 0.2-second intervals using current UTC time. Each update is printed before the next event is read. On the recorded run the first urgent decision occurred on event five. No key or external service is involved. This exercises the handoff on incoming events, without measuring production latency or real-world accuracy.

For an ordered local JSON Lines feed, `python m5/diagnostics.py --stdin` reads one incident of up to 200 events. It recomputes each prefix, rejects late events and stops on invalid input. Earlier updates remain provisional. The deterministic replay remains separate because wall-clock timestamps vary.

## Live evaluation

**External provider evaluation is pending.** The local demonstration made zero external requests. A live lookup requires a credential and an authorized public IP address. Live accuracy, FPR and latency are unavailable. Mocked tests check the interface only. Repository fixtures use documentation addresses and are deliberately ineligible.

For a separately authorized run, supply the key through the local process environment as `ABUSEIPDB_API_KEY`. Use a private batch containing one eligible public source and pass its normalized address explicitly. Keep the batch, result and credential outside Git. The CLI never loads a .env file.

```bash
python m5/run.py --input "$PRIVATE_BATCH" --live --allow-ip "$AUTHORIZED_IP"
```

Only the approved IP and 90-day lookback are sent as query parameters to AbuseIPDB over HTTPS. The credential travels in the request header. Redirects are disabled. The model and timing logic stay local. Record the date, provider status, latency and risk changes separately. For a labeled live cohort, pair each run with an offline run on the same input. Report coverage and failures before computing accuracy on matched successful cases. Never pool these results with the synthetic table.

## Failure and recovery

| Condition | Observable outcome | Recovery |
|---|---|---|
| Missing input, invalid JSON or malformed event | INPUT_UNAVAILABLE, INVALID_JSON or INVALID_EVENT | Repair the input and rerun the batch |
| Over 2,000,000 bytes or 2,000 events | INPUT_TOO_LARGE or TOO_MANY_EVENTS | Use smaller independent incidents and preserve correlation windows |
| Duplicate ID or unsupported event | DUPLICATE_ID or UNKNOWN_EVENT_TYPE | Correct the upstream record |
| Missing or changed weights | MODEL_UNAVAILABLE or MODEL_MISMATCH | Restore the pinned model |
| Missing key or unapproved source | LIVE_KEY_MISSING or LIVE_SCOPE_DENIED | Check authorization and local configuration |
| Timeout, malformed score or mismatched provider IP | LIVE_UNAVAILABLE | Record the failed lookup, then retry separately |
| Regenerated evidence differs | REPLAY_MISMATCH | Inspect changed files against the pinned revision |

A stopped workflow emits a short JSON error on stderr, returns code 2 and produces no decision. The recorded recovery trace runs malformed JSON, an empty batch, repeated IDs and finally valid C58. The last batch succeeds without carrying over earlier state. Offline replay compares deterministic content after newline normalization. Machine-dependent timings stay outside the manifest.
