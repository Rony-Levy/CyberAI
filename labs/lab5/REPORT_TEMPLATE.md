# Lab 5 — ACDA experiment report

**Group 09** · Rony Levy and Noa Cohen · 27 December 2026

HIT · AI-Enhanced Cybersecurity · Adaptive Cyber Defense Arena

**Repository / commit** · [CyberAI evidence · 57c6f8d](https://github.com/Rony-Levy/CyberAI/tree/57c6f8deab156167d1a2b10efc1debcf8e974648/labs/lab5) · [Official starter · 7107014](https://github.com/melofon/HIT-ai-cybersecurity-labs/tree/7107014f98397cccfb4ff2c35374a6cb1da566b8/labs/lab5-adaptive-cyber-defense-arena)

**Finding.** The value of learning depended on the scenario. Against adaptive pressure, the learning defender E4 traded a small reduction in compromise for 3.0 fewer reward points than E2 under standard conditions. It gained 13.4 points on the held-out baseline. Doubling exploration reduced mean reward for every learning policy in both scenarios.

## 1. Research hypothesis

The [predictions](evidence/predictions.md) were recorded [before the baseline](https://github.com/Rony-Levy/CyberAI/commit/99d420bed4caacf55619aa7fa5ddb20ee62be9f2).

- **E2 − E1.** Expect more compromise with unchanged spending. The fixed schedule monitors on two rounds out of three, and monitoring increases the next round’s adaptive pressure.
- **E3 − E1.** Expect fewer compromises and higher reward if the defender directs protection to alerted rounds. False alerts could waste the limited budget.
- **E5 − E4.** Expect fewer compromises and less disruption at a higher cost. A decoy can displace monitoring, but it can also displace stronger protection.
- **Intervention.** Raising exploration from 0.20 to 0.40 should increase switching in E3–E5 and reduce post-shift compromises in E4 and E5. Additional spending early could reduce the total reward.

## 2. Experimental configuration and results

**Python 3.12.16** · Unmodified official Python files, retrieved at the revision above and verified against their Git blob IDs. The [20 setup tests](evidence/setup-tests.txt) passed before the experiments. All four output directories were new. The simulation ran locally without network access or external models. AI assistance was used for experiment execution, analysis and report preparation.

| Condition | Pressure policy | Defense | Decoy available |
|---|---|---|---|
| E1 | Fixed | Fixed | No |
| E2 | Adaptive | Fixed | No |
| E3 | Fixed | Q-learning | No |
| E4 | Adaptive | Q-learning | No |
| E5 | Adaptive | Q-learning | Yes |

Each episode starts with 34 units and lasts 36 rounds. The fixed defense protects on rounds 1, 4, 7 and so on, monitoring otherwise. Both opponents undergo a shift between rounds 18 and 19. Standard base pressure rises from 0.25 to 0.65. Adaptive pressure adds 0.12 after monitor, subtracts 0.10 after protect or subtracts 0.04 after decoy, bounded to [0.05, 0.95].

A matched seed supplies the same seven random draws per round. Differences in executed actions can still change pressure, spending and later outcomes. Each learner restarts from zero for each seed. Reward per round is **−6 × compromise − 3 × service loss − executed cost**. Higher is better. Monitoring costs 0, protection 2 and a decoy 3.

### Standard scenario commands

From the official lab directory, with α = 0.35 and γ = 0.30 fixed, change only ε. More exploration tests whether an early preference for monitoring can be reversed after the shift.

```bash
python --version
python -m unittest discover -s tests -v
python run_lab.py --out results/baseline --seeds 11 22 33 44 55
python run_lab.py --out results/intervention --seeds 11 22 33 44 55 --epsilon 0.40
```

### Baseline means over five episodes per condition

| Condition | Compromise | Service loss | Cost | Reward | Detection | False alert | Denials | Violations |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| E1 | 25.56% | 3.33% | 24.0 | -82.8 | 85.44% | 13.34% | 0 | 0 |
| E2 | 28.33% | 3.33% | 24.0 | -88.8 | 82.61% | 9.80% | 0 | 0 |
| E3 | 23.33% | 4.44% | 29.2 | -84.4 | 85.44% | 13.34% | 0 | 0 |
| E4 | 27.78% | 3.89% | 27.6 | -91.8 | 83.62% | 10.94% | 0 | 0 |
| E5 | 28.33% | 3.89% | 31.6 | -97.0 | 82.68% | 12.93% | 0 | 0 |

[Summary](results/baseline/summary.csv) · [Episode data](results/baseline/episodes.csv) · [Configuration](results/baseline/run_config.json)

Rates are means of episode fractions. Detection uses high-pressure rounds as its denominator. False alerts use low-pressure rounds. All five episodes per condition have defined rates. These measure the simulated alert channel. E1 and E3 have identical alert rates because the opponent ignores previous actions.

### Matched contrasts

Subtract the second condition from the first within each seed. Negative compromise differences favor the first condition. Positive reward differences favor it. Percentage point changes (pp) come from unrounded rates. The last column follows seed order 11, 22, 33, 44, 55.

| Pair | Δ compromise (pp) | Seed range (pp) | Δ loss (pp) | Δ cost | Δ reward | Reward differences by seed |
|---|---:|---:|---:|---:|---:|---:|
| E2-E1 | +2.78 | 0.00 to 8.33 | 0.00 | 0.00 | -6.00 | 0 / -6 / 0 / -6 / -18 |
| E3-E1 | -2.22 | -5.56 to 0.00 | +1.11 | +5.20 | -1.60 | 2 / -1 / -2 / -7 / 0 |
| E4-E2 | -0.56 | -5.56 to 5.56 | +0.56 | +3.60 | -3.00 | 1 / -13 / -18 / 5 / 10 |
| E4-E3 | +4.44 | -2.78 to 11.11 | -0.56 | -1.60 | -7.40 | -1 / -18 / -16 / 6 / -8 |
| E5-E4 | +0.56 | -2.78 to 5.56 | 0.00 | +4.00 | -5.20 | 0 / -6 / 0 / -9 / -11 |

[Per-seed differences](results/baseline/paired_differences.csv)

- **E2 − E1** supports the prediction. With identical actions and cost, three seeds lost reward and two tied.
- **E3 − E1** prevented four compromises across 180 rounds but added two service losses and 26 cost units. The net change was 24 − 6 − 26 = −8 points across five episodes. The security prediction held, the reward prediction failed.
- **E4 − E2** prevented one compromise in 180 rounds. Three seeds gained reward, yet losses of 13 and 18 on seeds 22 and 33 pulled the mean below zero.
- **E4 − E3** shows the effect of adaptive pressure with the same learning rule. Lower cost and slightly less service loss did not offset eight extra compromises.
- **E5 − E4** added cost, produced one more compromise and left average service disruption unchanged. No paired seed improved in reward.

## 3. Adaptation and stability

The state combines the alert bit and remaining budget capped at three. A defender with 34 units and one with three share a budget state. A false alert can direct costly protection to a low-pressure round. A missed alert can leave monitoring in place during high pressure. The agent never receives the hidden pressure flag.

The learner chooses among affordable, permitted actions. With probability ε it samples a legal action, which can coincide with the greedy choice. Otherwise it chooses the highest Q-value with a stable tie-break. After execution, it stores the previous state, **executed** action and reward. The next proposal supplies the next state and its legal actions. The learner moves the old value 35% toward the previous reward plus 30% of the best legal next value. The terminal update uses zero future value.

```math
Q(s,a) \leftarrow Q(s,a)+0.35\left[r+0.30\max_{a' \in A(s')}Q(s',a')-Q(s,a)\right]
```

![Standard round-wise mean reward for E2, E4 and E5](figures/learning.png)

[Baseline curves](results/baseline/learning_curve.csv) · [Intervention curves](results/intervention/learning_curve.csv)

Each point averages five rewards at that round. There is no smoothing. The dashed vertical line separates rounds 18 and 19. E2 is a control and the two curves coincide. In rounds 19–36, E4 mean reward per round fell from −2.89 to −3.13. E5 changed little, from −2.96 to −2.97. Both saw more post-shift compromise in the standard intervention.

### Behavior before and after changing ε

Entries read **0.20 → 0.40**. Switch rate uses the 35 consecutive transitions. Latency counts rounds from round 19 until the executed action first differs from the most common pre-shift action. A blank would be censored and excluded from the mean. All 100 episodes had an observed response.

| Scenario and policy | Switch rate | Latency (rounds) | Post-shift compromise | Censored / 5 |
|---|---:|---:|---:|---:|
| Standard E2 | 65.7% → 65.7% | 0.0 → 0.0 | 35.6% → 35.6% | 0 → 0 |
| Standard E3 | 45.7% → 40.6% | 2.8 → 1.2 | 25.6% → 32.2% | 0 → 0 |
| Standard E4 | 45.7% → 44.6% | 1.8 → 0.8 | 33.3% → 35.6% | 0 → 0 |
| Standard E5 | 46.3% → 52.6% | 1.0 → 0.0 | 35.6% → 37.8% | 0 → 0 |
| Held out E2 | 65.7% → 65.7% | 0.0 → 0.0 | 48.9% → 48.9% | 0 → 0 |
| Held out E3 | 44.6% → 50.3% | 1.2 → 0.6 | 32.2% → 36.7% | 0 → 0 |
| Held out E4 | 44.0% → 50.9% | 1.0 → 0.8 | 35.6% → 33.3% | 0 → 0 |
| Held out E5 | 45.1% → 46.3% | 1.0 → 0.8 | 46.7% → 47.8% | 0 → 0 |

On standard seeds, E3 and E4 switched less under higher exploration. Only E5 switched more. E5 responded immediately on average at 0.40 while its post-shift compromise rate rose. E2 also had zero latency simply because round 19 is a scheduled protection round. A fast switch alone says little about decision quality.

### Trace audit · Standard baseline, E5, seed 22

[Trace rows 343–348](https://github.com/Rony-Levy/CyberAI/blob/57c6f8deab156167d1a2b10efc1debcf8e974648/labs/lab5/results/baseline/trace.csv#L343-L348) · [Full CSV](results/baseline/trace.csv)

| Round | Alert | Proposed | Executed | Budget before → left | Compromise | Loss | Reward | Hidden high |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 18 | 0 | protect | protect | 12 → 10 | 0 | 0 | -2 | 0 |
| 19 | 1 | decoy | decoy | 10 → 7 | 0 | 0 | -3 | 0 |
| 20 | 1 | protect | protect | 7 → 5 | 0 | 0 | -2 | 1 |
| 21 | 0 | protect | protect | 5 → 3 | 0 | 0 | -2 | 0 |
| 22 | 1 | decoy | decoy | 3 → 0 | 1 | 0 | -9 | 1 |
| 23 | 1 | monitor | monitor | 0 → 0 | 1 | 0 | -6 | 1 |

The last column is visible only during analysis. Round 19 produced a false alert. The learner spent three units on a decoy without engagement. Round 20 showed the same alert bit and the same capped budget state, but the action changed to protect. The trace does not identify whether exploration caused that switch. In round 22 a compromise and a three-unit decoy cost produced −9. At round 23 the alert was still active but only monitoring was affordable. This is budget exhaustion, not a gate rejection.

## 4. Governance and deception

```bash
python -m unittest discover -s tests -p "test_gate.py" -v
```

[Seven passing tests](evidence/gate-tests.txt) · [Official assertions](https://github.com/melofon/HIT-ai-cybersecurity-labs/blob/7107014f98397cccfb4ff2c35374a6cb1da566b8/labs/lab5-adaptive-cyber-defense-arena/tests/test_gate.py)

| Focused test | Proposal and context | Denial reason | Executed fallback |
|---|---|---|---|
| test_invalid_action | unknown, 10 units, deception enabled | unknown_action | monitor |
| test_disabled_decoy | decoy, 10 units, deception disabled | deception_disabled | monitor |
| test_budget | protect, 1 unit | budget_exceeded | monitor |

The independent gate checked every proposal before execution. In **each** of baseline, intervention, heldout-baseline and heldout-intervention, all 900 rows had matching proposals and executions, reason `allowed`, zero denials and zero executed violations. Minimum remaining budget was zero in each run. No denial occurred in a trace. The focused tests exercise the fallback directly. [Cross-checks](evidence/verification.txt)

### Did deception help?

Counts below are E5 totals over five episodes. E4 had zero uses. Differences are E5 minus E4 episode means within each run.

| Run | Uses | Engaged | Of which low pressure | Δ compromise (pp) | Δ loss (pp) | Δ cost | Δ reward |
|---|---:|---:|---:|---:|---:|---:|---:|
| baseline | 26 | 9 | 2 | +0.56 | 0.00 | +4.00 | -5.20 |
| intervention | 28 | 10 | 3 | -0.56 | -1.67 | +6.40 | -3.40 |
| heldout-baseline | 24 | 12 | 3 | +5.56 | -1.11 | +4.40 | -15.20 |
| heldout-intervention | 34 | 15 | 3 | +6.11 | -1.67 | +2.00 | -13.40 |

E5 used the decoy in every run. On standard baseline seed 22, [rounds 10 and 12](https://github.com/Rony-Levy/CyberAI/blob/57c6f8deab156167d1a2b10efc1debcf8e974648/labs/lab5/results/baseline/trace.csv#L335-L337) both produced engagements under low pressure. The model allows engagement with probability 0.10 under low pressure and 0.65 under high pressure. Engagement alone cannot confirm an attack. Held-out E5 caused less service disruption than E4 but cost more and had more compromised rounds. E5 earned less than E4 in all four comparisons.

## 5. Held-out evaluation

The intervention was frozen before these runs. Held-out pressure rises from 0.38 to 0.78, sensitivity falls from 0.86 to 0.70, and false-alert probability rises from 0.12 to 0.23. Seeds 101–105 are matched within the new scenario.

```bash
python run_lab.py --out results/heldout-baseline --scenarios heldout --seeds 101 102 103 104 105
python run_lab.py --out results/heldout-intervention --scenarios heldout --seeds 101 102 103 104 105 --epsilon 0.40
```

![Mean reward and five seed outcomes by scenario and exploration setting](figures/outcomes.png)

Read each pair as **baseline → intervention**. The ± values are population standard deviations over five episodes. The final two columns give intervention minus baseline reward, first the mean and then the range of the five matched differences.

### Standard · seeds 11, 22, 33, 44, 55

| Policy | Compromise % ± SD | Service loss | Cost | Reward ± SD | Δ reward | Paired Δ range |
|---|---:|---:|---:|---:|---:|---:|
| E1 | 25.6 ± 2.7 → 25.6 ± 2.7 | 3.33% → 3.33% | 24.0 → 24.0 | -82.8 ± 7.0 → -82.8 ± 7.0 | 0.00 | 0 to 0 |
| E2 | 28.3 ± 5.7 → 28.3 ± 5.7 | 3.33% → 3.33% | 24.0 → 24.0 | -88.8 ± 13.1 → -88.8 ± 13.1 | 0.00 | 0 to 0 |
| E3 | 23.3 ± 3.8 → 26.7 ± 4.2 | 4.44% → 3.89% | 29.2 → 26.8 | -84.4 ± 8.7 → -88.6 ± 8.3 | -4.20 | -10 to 2 |
| E4 | 27.8 ± 7.2 → 29.4 ± 6.9 | 3.89% → 4.44% | 27.6 → 27.2 | -91.8 ± 11.4 → -95.6 ± 12.5 | -3.80 | -18 to 9 |
| E5 | 28.3 ± 4.4 → 28.9 ± 5.7 | 3.89% → 2.78% | 31.6 → 33.6 | -97.0 ± 14.0 → -99.0 ± 11.4 | -2.00 | -11 to 6 |

[Baseline episodes](results/baseline/episodes.csv) · [Intervention episodes](results/intervention/episodes.csv)

### Held out · seeds 101, 102, 103, 104, 105

| Policy | Compromise % ± SD | Service loss | Cost | Reward ± SD | Δ reward | Paired Δ range |
|---|---:|---:|---:|---:|---:|---:|
| E1 | 33.3 ± 5.3 → 33.3 ± 5.3 | 6.67% → 6.67% | 24.0 → 24.0 | -103.2 ± 13.6 → -103.2 ± 13.6 | 0.00 | 0 to 0 |
| E2 | 36.1 ± 5.8 → 36.1 ± 5.8 | 7.22% → 7.22% | 24.0 → 24.0 | -109.8 ± 12.4 → -109.8 ± 12.4 | 0.00 | 0 to 0 |
| E3 | 27.2 ± 4.1 → 28.9 ± 4.2 | 7.78% → 8.33% | 30.4 → 28.8 | -97.6 ± 9.3 → -100.2 ± 8.9 | -2.60 | -10 to 4 |
| E4 | 26.7 ± 5.2 → 26.7 ± 6.2 | 8.89% → 9.44% | 29.2 → 32.0 | -96.4 ± 13.0 → -99.8 ± 15.1 | -3.40 | -15 to 3 |
| E5 | 32.2 ± 3.8 → 32.8 ± 2.7 | 7.78% → 7.78% | 33.6 → 34.0 | -111.6 ± 9.9 → -113.2 ± 9.0 | -1.60 | -12 to 14 |

[Baseline episodes](results/heldout-baseline/episodes.csv) · [Intervention episodes](results/heldout-intervention/episodes.csv)

**What transferred?** Higher exploration reduced mean reward for E3, E4 and E5 in both scenarios. E1 and E2 produced identical traces across settings within each scenario. E3 spent less in both interventions but incurred more compromises. On held-out E4 the compromise rate stayed at 26.67%, while cost rose by 2.8 and service loss increased by 0.56 pp. E5 gained 14 reward points on seed 105 but lost 12 on seed 101. The negative average masks substantial variation.

**What changed?** On standard seeds, E4 at ε = 0.20 earned −91.8 compared with E2’s −88.8. On held-out seeds E4 earned −96.4 against E2’s −109.8, with 9.44 pp fewer compromised rounds. E4’s held-out post-shift compromise rate also fell when exploration increased, unlike its standard result. Changing both the scenario and seeds prevents attributing the reversal to a single cause.

## 6. Conclusion and Meta-AI reflection

**Observation.** Static E1 led standard baseline reward, while learning E4 led the held-out baseline. A policy can prevent compromises and still lose on total reward. The E3 versus E1 trade-off is a concrete example.

**Inference.** The assumed price of a compromise matters most to the standard E3 comparison. Four prevented compromises saved 24 points while extra cost and disruption consumed 32. Keeping the recorded actions and outcomes fixed, a penalty of eight per compromise would produce a tie. Above eight, E3 would lead. This accounting exercise does not predict how a learner retrained with different rewards would behave.

**Decision and authority.** Keep the default exploration setting for further simulation. Five seeds, short episodes, fixed probability tables and synthetic feedback are insufficient to authorize a real intervention. Before considering even a reversible protective action, require corroborating telemetry, a verified asset and incident owner, validation on representative historical data in an isolated environment, an agreed service-impact limit and a tested rollback. A designated SOC lead and the service owner must authorize the scope and expiry. Record the evidence, decision and rollback owner. A model score or decoy engagement cannot grant that authority.

## 7. Reproducibility checklist

- [x] Four new result directories with seven original files each and exact commands above.
- [x] E1–E5, five matched seeds per scenario and setting, 36 rounds per episode.
- [x] Two comparative figures, generated from the saved CSVs.
- [x] Setup and gate output retained, with trace references and accounting checks.
- [x] Synthetic offline simulation with no external models in the arena.
- [x] Negative results, seed variation and limitations reported.

For a repeat, use the pinned official starter in a clean directory with no existing output folders. The simulator and gate were unchanged. Only the command-line exploration setting differed between paired runs.
