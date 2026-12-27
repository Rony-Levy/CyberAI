# ACDA · Predictions before the baseline

27 December 2026 · [Official simulator revision](https://github.com/melofon/HIT-ai-cybersecurity-labs/tree/7107014f98397cccfb4ff2c35374a6cb1da566b8/labs/lab5-adaptive-cyber-defense-arena)

| Comparison | Prediction | Reason |
|---|---|---|
| E2 − E1 | More compromise and lower reward, same cost | The fixed schedule monitors twice as often as it protects. The adaptive pressure increase after monitoring should dominate the drop after protection. |
| E3 − E1 | Fewer compromises and higher reward | Conditioning protection on an alert could outperform a fixed schedule. A short learning window and false alerts could reverse the reward gain. |
| E5 − E4 | Fewer compromises, higher cost, less service loss | A decoy can replace monitoring and lower exposure or replace protection and cause less disruption. It also costs three units and can displace a stronger control. |

## One intervention

Raise exploration probability from 0.20 to 0.40. Predict more switching in E3–E5 and fewer post-shift compromises in E4 and E5 if exploration breaks an early preference for monitoring. Expect weaker total reward if extra spending leaves too little budget in rounds 19–36. E1 and E2 should be identical across settings.

Keep 36 rounds, 34 units, alpha 0.35, gamma 0.30, reward and gate fixed. Match seeds 11, 22, 33, 44, 55. Freeze this choice for held-out seeds 101–105. Compare seed-matched differences and report failures as well as gains.
