# AI SOC Analyst | M3 Working Baseline

**Rony Levy and Noa Cohen** · 20 December 2026

[Project milestones](../../README.md#project-milestones) · [M3 notebook](../../notebooks/M3-Working-Baseline.ipynb) · [M4 integration](../M4/M4-AI-Integration.md) · [Setup guide](../../README.md#m3-setup) · [Python implementation](../../src/run_triage.py) · [Automated tests](../../tests/test_triage.py)

## 1. Project objective

A security operations center (SOC) analyst may see several failed logins, a successful sign-in and a PowerShell process in separate alerts. The order of these events matters. A successful sign-in shortly after repeated failures deserves closer inspection, especially when the same account then runs an unusual command.

M3 turns a set of synthetic log events into one investigation report. The analyst can trace each finding to an event ID, see how the system calculated the risk score and review suggested actions. The rule-based implementation provides a reproducible baseline for evaluating future AI-assisted analysis.

The [scope](../M1/M1-Scope-and-Kickoff.md) and [architecture](../M2/M2-Architecture-and-Data.md) describe the wider project. This milestone covers only the offline baseline and optional IP lookup.

## 2. Run the baseline

Use Python 3.10 or newer. The offline workflow requires only the standard library. It works without an API key or network access once the repository is available.

From the repository root, run the following commands in a terminal where `python` points to the selected interpreter. The [README](../../README.md) includes virtual environment instructions for macOS, Linux and Windows.

```bash
cd Final-Project
python src/run_triage.py --input data/samples/sample_malicious.json --out outputs/run/malicious_report.json
python src/run_triage.py --input data/samples/sample_benign.json --out outputs/run/benign_report.json
python -m unittest discover -s tests -p "test_triage.py" -v
python -m unittest discover -s checks -v
```

The runner creates `outputs/run/` automatically. Compare the generated files with the reference reports in Section 5. The elapsed time varies between runs.

## 3. Processing pipeline

```mermaid
flowchart TD
    A["Read JSON events"] --> B{"Valid input?"}
    B -->|No| C["Report input error and stop"]
    B -->|Yes| D["Normalize and sort by UTC time"]
    D --> E{"Live mode, API key and public IP?"}
    E -->|Yes| F["Query AbuseIPDB"]
    E -->|No| G["Use offline score or skip lookup"]
    F --> H["Correlate logins and inspect PowerShell"]
    G --> H
    H --> I["Map techniques and calculate risk"]
    I --> J["Write JSON report for analyst review"]
```

### Input and validation

Each input file represents one investigation. It must contain a nonempty JSON array of event objects. All eight fields are required strings. Only `command_line` may be empty.

| Fields | Purpose |
|---|---|
| `event_id`, `timestamp` | Identify evidence and establish event order. Use ISO 8601 with a UTC offset or `Z`. |
| `source_ip`, `user`, `hostname` | Identify the source address, account and affected host. |
| `process`, `command_line`, `event_type` | Describe the activity and supply the text inspected by detection rules. |

### Implementation

- **Normalization.** `validate_and_normalize()` validates IP addresses and timestamps, lowercases process names and event types, and sorts events chronologically. Events with equal timestamps retain their input order.
- **Enrichment.** `enrich_ip_abuseipdb()` runs once per unique IP. Offline mode assigns the supplied malicious scenario’s IP a synthetic confidence score of 78. The sample addresses are reserved for documentation. A live run with a key skips them, so the malicious sample scores 85 in that mode. Other offline addresses receive zero. These are demonstration values, not verified reputation data.
- **Correlation.** `analyze_events()` tracks failures separately for each IP and username pair. It discards failures older than ten minutes. A successful login clears that pair’s history after the off-hours check. The `WINDOW` constant controls the interval.
- **Reporting.** `main()` writes the classification, severity, score, evidence, candidate MITRE ATT&CK techniques, enrichment results, rationale and recommended actions to JSON.

## 4. Risk scoring

The score is a rule-based priority indicator on a 0–100 scale. It does not estimate the probability of compromise.

```text
risk = min(100, 30*F + 25*L + 30*P + bonus(C))
bonus(C) = 0 for C < 40, 8 for 40 <= C < 70, 15 for C >= 70
```

F, L and P equal 1 when the corresponding rule below fires at least once in the batch and 0 otherwise. F and L require the same source IP and user within an inclusive ten-minute window. L requires three failures before an off-hours success, so L implies F. P can fire independently. C is the maximum IP confidence in the batch, or zero with no results. Repeated hits and multiple IPs cannot stack bonuses.

| Detection rule | MITRE ATT&CK technique | Points |
|---|---|---:|
| F · At least three failed logins within ten minutes | T1110 · Brute Force | 30 |
| L · Successful login after at least three recent failures, from 22:00 until 06:00 UTC, excluding 06:00 | T1078 · Valid Accounts | 25 |
| P · PowerShell activity matching a suspicious command pattern | T1059.001 · PowerShell | 30 |
| Maximum confidence of 70 or higher | Enrichment | 15 |
| Maximum confidence of 40–69 | Enrichment | 8 |

The score is capped at 100. Confidence below 40 adds no points.

| Score | Classification | Severity |
|---|---|---|
| 0–29 | benign | Low |
| 30–54 | suspicious | Medium |
| 55–79 | malicious | High |
| 80–100 | malicious | Critical |

## 5. Observed offline results

| Sample input | Events | Successful logins | Suspicious PowerShell events | Classification | Score and reference report |
|---|---:|---:|---:|---|---|
| [Malicious](../../data/samples/sample_malicious.json) | 5 | 1 | 1 | malicious | [100 · Critical](../../outputs/samples/malicious_report.json) |
| [Benign](../../data/samples/sample_benign.json) | 2 | 1 | 0 | benign | [0 · Low](../../outputs/samples/benign_report.json) |

In the malicious scenario, `evt-003` completes the third failed login. The same account signs in at 02:12:45 UTC in `evt-004`. An encoded PowerShell command follows 25 seconds later in `evt-005`. The three rules contribute 85 points. Simulated enrichment adds 15, bringing the total to 100. Even without the enrichment bonus, the result remains Critical.

In the benign scenario, a daytime login precedes a routine PowerShell health check. The command matches none of the suspicious patterns. This example shows why the presence of PowerShell alone does not trigger the rule.

## 6. Testing and validation

**All 12 baseline tests passed.** The two command-line tests compare complete generated reports against the saved examples after excluding `elapsed_seconds`.

| Test | Behavior verified |
|---|---|
| `test_benign` | The benign report matches the reference and scores 0. |
| `test_malicious` | The malicious report matches the reference and scores 100. |
| `test_boundary` | A failure exactly ten minutes earlier counts. One second later it expires. |
| `test_reversed` | Reversing the sample input preserves the analysis. |
| `test_separate_accounts` | Failures from different accounts stay separate. |
| `test_success_clears_failures` | A subsequent success cannot reuse earlier failures. |
| `test_utc` | Offset conversion and the 06:00 UTC boundary work correctly. |
| `test_invalid_input` | Invalid records, addresses and timestamps are rejected. |
| `test_non_public` | Tested private and loopback addresses trigger no network request. |
| `test_unknown_address` | An unknown offline address contributes zero points. |
| `test_timeout` | A simulated timeout marks enrichment unavailable and adds no points. |
| `test_mock_live` | The runner reads the confidence score from a mocked API response. |

### Score verification

The [six additional checks](../../checks/test_m3.py) run locally with the second unittest command. All six passed. One check covers 36 combinations using confidence values 0, 39, 40, 69, 70 and 100. Each cell below gives the expected score for either value in the column.

| Active rules | 0 or 39 | 40 or 69 | 70 or 100 | Severity |
|---|---:|---:|---:|---|
| None | 0 | 8 | 15 | Low |
| F | 30 | 38 | 45 | Medium |
| P | 30 | 38 | 45 | Medium |
| F + L | 55 | 63 | 70 | High |
| F + P | 60 | 68 | 75 | High |
| F + L + P | 85 | 93 | 100 | Critical |

The remaining checks cover repeated detections, binary alert interpretation, network opt-in, the initial request and timeout behavior, and inert log text. In the single-IP malicious sample, a mocked timeout removes the 15-point bonus and leaves 85 points.

### Benchmark protocol

The two offline examples check reproducibility. Both matched the saved reports. The 36 combinations reuse sample events to test arithmetic. Neither set measures generalization. M4 ran the [M2 benchmark](../M2/M2-Architecture-and-Data.md) and reports [the comparison](../M4/M4-AI-Integration.md#evaluation-protocol-and-results). The protocol below records the plan at M3.

1. Freeze the rules before evaluation. Keep labels outside the inputs. Run each held-out scenario as one independent batch. Record the revision, mode, elapsed time, raw classification, score, evidence and techniques.
2. Use 35 malicious cases (15 brute force, 10 compromise, 10 PowerShell) and 25 benign cases. Count `suspicious` and `malicious` as alerts. A true positive (TP) is an alert on a malicious case. A true negative (TN) is no alert on a benign case. A false positive (FP) is an alert on a benign case.
3. Compute accuracy as (TP + TN) / 60, recall as TP / 35 and false positive rate as FP / 25. The respective targets require at least 54 correct decisions, at least 32 true positives and at most 2 false positives. For critical recall, divide detected critical cases by all ground-truth critical cases and target at least 95%. Report an empty denominator as undefined.
4. Evaluate the 10 adversarial variants separately against their clean counterparts. Report any changes to decisions, evidence or tool use. Keep offline and live results separate and report lookup failures.

### Tool permissions

M3 uses a deterministic CLI. There is no active LLM agent, tool registry or operating-system sandbox. The table describes application behavior under the permissions of the user running Python.

| Operation | Current behavior | Boundary |
|---|---|---|
| Read input and configuration | Read the selected JSON file and optional project `.env` | The operator supplies the input path. Use trusted paths. |
| Analyze logs | Parse strings and match rules in memory | Log text cannot select tools or execute shell commands. |
| Look up IP reputation | With `--live` and a key, send a GET request to AbuseIPDB for each distinct eligible IP | The initial query includes the IP and a 90-day window. The key goes in a header. No event body is sent. Tests mock the network. |
| Write a report | Create parent directories and write JSON to `--out` | The path is operator-controlled and an existing file can be overwritten. Choose a separate output path. |
| Respond to an incident | Return recommendations for analyst review | No blocking, account changes, credential resets or external remediation tools are implemented. |

The notebook separately downloads and verifies six pinned files when needed and launches the CLI and baseline tests. These setup operations are outside the triage rules.

## 7. Security, limitations and next steps

The runner treats command lines as data and never executes them. It recommends actions for human review. Both reference reports set `autonomous_containment_executed` to `false`.

Live enrichment requires both `--live` and an `ABUSEIPDB_API_KEY`. Keep the key in the local `.env` file. Only submit authorized public IP addresses. The tests simulate API responses and do not verify live service availability.

M3 demonstrates a working pipeline on two examples. It cannot establish detection accuracy. Unrelated events in one file may inflate the combined score, and missing intelligence cannot prove an address is safe.

### Handoff to M4

M4 reuses this runner, checks both reference cases and compares the rules with a trained authentication detector. It evaluates 60 original cases, ten paired variants and a separate set of 60 fresh cases. The [M4 report](../M4/M4-AI-Integration.md) includes the offline results, analyst worksheet and replay audit. The planned LLM and live enrichment comparison remain future work. The commands above isolate the 12 baseline tests and six independent checks. The [full suite](../../README.md#verify-m3-and-m4) also runs the M4 tests.

### Additional M4 evaluation

The [timing study](../M4/M4-AI-Integration.md#timing-study) adds 126 synthetic cases with feature combinations absent from training. The [mean-gap experiment](../M4/M4-AI-Integration.md#mean-gap-experiment) treats those cases as development data and repeats the test with 126 new sequences from the same generator. Neither set changes the original 60-case protocol, ten paired variants or second 60-case validation. The experiments do not replace human review.
