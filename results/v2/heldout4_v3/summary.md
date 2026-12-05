# Evaluation results (20 labeled synthetic alerts, model `gemini-3.5-flash-lite`, severity policy v3)

| Metric | Without Critic (first draft) | With Critic (final) |
|---|---|---|
| Severity exact match | 16/20 (80%), 95% CI 58%-92% | 18/20 (90%), 95% CI 70%-97% |
| Severity within one level | 19/20 (95%) | 20/20 (100%) |
| Escalate / don't-escalate correct | 19/20 (95%) | 20/20 (100%) |
| Missed escalations / false escalations | 0 / 1 | 0 / 0 |
| ATT&CK techniques (parent/sub match) | P 0.76 / R 1.00 / F1 0.87 | P 0.79 / R 1.00 / F1 0.88 |
| ATT&CK techniques (exact ID) | P 0.71 / R 0.92 / F1 0.80 | P 0.73 / R 0.92 / F1 0.81 |
| Claims citing only real evidence | 86/86 (100%) | 86/86 (100%) |
| Deterministic checker issues (reports affected) | 4 (3) | 1 (1) |

**Self-reflection loop:** 7 of 20 reports were sent back for revision. Checker issues 4 -> 1. Severity error improved on 2 alert(s) and worsened on 0 (sign test p = 0.50; n is small, so treat this as directional).

**Severity flip-flops** (a revision returned to a severity an earlier draft had left): 1 (HOLD4-07).

**Cost per alert:** 12.2 model calls on average (median 12), 36,212 tokens, 1326 s of model/tool time (1357 s wall clock including free-tier rate-limit waits), ~$0.0179 at paid-tier list prices ($0.36 for the whole set; $0 on the free tier). The self-reflection loop accounts for 2.0 calls and 13% of tokens per alert.

**Note on time:** HOLD4-01's run includes about 7 hours of laptop standby (05:22-12:38 CST), which inflates the per-alert times above. The other 19 alerts took about 52 s each, wall clock. Call and token counts are unaffected.

## Per alert (final report)

| Alert | Label | Predicted | Techniques (pred vs label) | Revisions | Calls | Checker issues |
|---|---|---|---|---|---|---|
| HOLD4-01 | low | informational ~ | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD4-02 | low | low | 1/1 correct, 1/1 found | 0 | 15 | 0 |
| HOLD4-03 | informational | informational | 0/2 correct, 0/0 found | 1 | 12 | 0 |
| HOLD4-04 | informational | informational | 0/1 correct, 0/0 found | 0 | 11 | 0 |
| HOLD4-05 | low | low | 4/4 correct, 4/4 found | 0 | 13 | 0 |
| HOLD4-06 | low | low | 2/2 correct, 2/2 found | 1 | 13 | 0 |
| HOLD4-07 | critical | critical | 2/2 correct, 2/2 found | 2 | 15 | 0 |
| HOLD4-08 | high | high | 2/2 correct, 2/2 found | 0 | 12 | 0 |
| HOLD4-09 | critical | critical | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD4-10 | critical | high ~ | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD4-11 | high | high | 3/3 correct, 3/3 found | 2 | 15 | 1 |
| HOLD4-12 | high | high | 1/2 correct, 1/1 found | 1 | 15 | 0 |
| HOLD4-13 | high | high | 1/1 correct, 1/1 found | 2 | 15 | 0 |
| HOLD4-14 | critical | critical | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD4-15 | high | high | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD4-16 | medium | medium | 1/1 correct, 1/1 found | 0 | 10 | 0 |
| HOLD4-17 | medium | medium | 3/3 correct, 3/3 found | 0 | 11 | 0 |
| HOLD4-18 | medium | medium | 1/2 correct, 1/1 found | 1 | 12 | 0 |
| HOLD4-19 | low | low | 0/2 correct, 0/0 found | 0 | 11 | 0 |
| HOLD4-20 | informational | informational | 0/0 correct, 0/0 found | 0 | 10 | 0 |

`~` = off by one severity level, `x` = off by two or more. Alerts and labels: `eval/`. Raw runs: `results/runs/`. Agent timelines: `results/timelines/`.
