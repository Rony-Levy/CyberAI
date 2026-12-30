# M5 | End-to-end integration

**Group 09 · Rony Levy and Noa Cohen · 10 January 2027**

[Project](../../README.md) · [Executed notebook](../../notebooks/M5-End-to-End.ipynb) · [Open in Colab](https://colab.research.google.com/github/Rony-Levy/CyberAI/blob/main/Final-Project/notebooks/M5-End-to-End.ipynb) · [Case results](../../outputs/m5/evaluation.json) · [Five full reports](../../outputs/m5/walkthrough.json)

**Decision.** Use timing to prioritize analyst review in the offline demonstration. On the 60 prior validation cases, false alerts fall from four to two and 32 of 35 threats still trigger alerts. Three cases move to the watch queue, including a real threat within the simulation. Treat the change as a triage trade-off. Live performance is unmeasured.

## Reproduce the handoff

Use Python 3.10+ from the repository's `Final-Project` directory. The CLI uses the standard library and needs no installation, account, key or network. The notebook uses pandas and Matplotlib for presentation. Its setup can fetch pinned files if local files are absent.

| Requirement | Run | Evidence of success |
|---|---|---|
| Complete workflow | `python m5/run.py --input data/m4/demo.json` | C58 returns an urgent review, five supporting IDs, T1110, pending reviewer and zero calls |
| Error handling | `python -m unittest discover -s m5 -v` | 11 tests including rejection, recovery, provider failures and repeated runs |
| Reproducible execution | `python m5/run.py` | Rebuilds and compares results and [SHA-256 manifest](../../outputs/m5/manifest.json) without writing files |

Run the verification command before changing anything. To intentionally replace the three generated artifacts in a working copy, run `python m5/run.py --write`, inspect the diff, then verify again. The prior suites run with `python -m unittest discover -s tests` and `python -m unittest discover -s checks` (58 + 6 checks). The M5 tests are isolated so the M4 notebook stays reproducible.

## Follow one case

1. [Read and validate](../../m5/pipeline.py) one JSON batch. Check the eight M3 fields, timestamps with offsets, IP syntax, supported event types and unique IDs. Normalize to UTC and sort. Both historical process event names are accepted.
2. Compute M3 rule risk and M4 authentication scores per source. The frozen model file is verified before use. The detector receives events only. Labels enter the [scoring step](../../m5/run.py) after decisions.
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

**What changed on prior validation.** H37 and H39 move from false alerts to watch. H10 (gateway) and H36 (legitimate recovery) remain false alerts. H14 is recovered, while H15 moves to watch and counts as missed. H07 and H57 remain missed. M4 issued 36 alerts. M5 issues 34 alerts plus three watch cases. If analysts inspect both queues they handle 37 cases, including four benign cases. The benefit is fewer interruptions, not a demonstrated reduction in total analyst work.

**Limits.** Both earlier sets informed the M4 timing study. The [new stress generator](../../m5/cohort.py) uses seed 5012027, shuffled events, background logins, eight gateways and overlapping timing distributions. Class-specific generation can favor timing. S22 is missed and S36 is a false alert. A single benign error changes FPR by four percentage points. M5 detects 10/10 critical cases in each set. Technique precision is 42/44, 40/42 and 44/45 respectively. All ten paired text variants preserve the tested decision fields. These synthetic checks do not establish production performance or human approval.

## Live evaluation

**Status · Not run.** Zero live requests were made. No authorized public source and credential were supplied. Live accuracy, FPR and latency are unavailable. Mocked tests check the interface only. Repository fixtures use documentation addresses and are deliberately ineligible.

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
