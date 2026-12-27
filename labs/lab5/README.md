# Lab 5 · Adaptive Cyber Defense Arena

**Group 09 · Rony Levy and Noa Cohen**
HIT · AI-Enhanced Cybersecurity · 27 December 2026

[Read the completed report](REPORT_TEMPLATE.md) · [Pre-run predictions](evidence/predictions.md) · [Focused gate tests](evidence/gate-tests.txt) · [Verification](evidence/verification.txt)

**Does adaptation help?** Under adaptive pressure, E4 beat the fixed defender E2 on held-out mean reward but trailed it in the standard scenario. Raising exploration from 20% to 40% reduced mean reward for E3, E4 and E5 in both scenarios.

![Five-condition reward distributions](figures/outcomes.png)

## Experiment register

Each directory contains the seven original simulator outputs. In total, 100 episodes produced 3,600 synthetic decisions. No denied proposal, negative budget or executed policy violation appeared in those traces. The denial paths were exercised separately in the focused tests.

| Scenario | ε | Seeds | Evidence |
|---|---:|---|---|
| Standard | 0.20 | 11, 22, 33, 44, 55 | [Baseline](results/baseline) |
| Standard | 0.40 | 11, 22, 33, 44, 55 | [Intervention](results/intervention) |
| Held out | 0.20 | 101–105 | [Baseline](results/heldout-baseline) |
| Held out | 0.40 | 101–105 | [Intervention](results/heldout-intervention) |

[Learning dynamics](figures/learning.png) · [Setup test log](evidence/setup-tests.txt) · [Official instructions and starter](https://github.com/melofon/HIT-ai-cybersecurity-labs/tree/7107014f98397cccfb4ff2c35374a6cb1da566b8/labs/lab5-adaptive-cyber-defense-arena)

## Reproduction

Use the pinned course folder above with Python 3.10 or later. Follow the commands in Sections 2, 4 and 5 of the report in a fresh working directory. The official starter uses only the standard library. The figures summarize CSV output and are supplied as PNG files. No simulator source was changed or copied into the submission.
