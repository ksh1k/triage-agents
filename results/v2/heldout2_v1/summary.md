# Evaluation results (20 labeled synthetic alerts, model `gemini-3.5-flash-lite`, severity policy v1)

| Metric | Without Critic (first draft) | With Critic (final) |
|---|---|---|
| Severity exact match | 13/20 (65%), 95% CI 43%-82% | 13/20 (65%), 95% CI 43%-82% |
| Severity within one level | 19/20 (95%) | 19/20 (95%) |
| Escalate / don't-escalate correct | 17/20 (85%) | 17/20 (85%) |
| Missed escalations / false escalations | 0 / 3 | 0 / 3 |
| ATT&CK techniques (parent/sub match) | P 0.61 / R 0.92 / F1 0.73 | P 0.61 / R 0.92 / F1 0.73 |
| ATT&CK techniques (exact ID) | P 0.58 / R 0.88 / F1 0.70 | P 0.58 / R 0.88 / F1 0.70 |
| Claims citing only real evidence | 83/83 (100%) | 83/83 (100%) |
| Deterministic checker issues (reports affected) | 0 (0) | 0 (0) |

**Self-reflection loop:** 6 of 20 reports were sent back for revision. Checker issues 0 -> 0. Severity error improved on 1 alert(s) and worsened on 1 (sign test p = 1.00; n is small, so treat this as directional).

**Cost per alert:** 12.4 model calls on average (median 12), 37,489 tokens, 8 s of model/tool time (13 s wall clock including free-tier rate-limit waits), ~$0.0188 at paid-tier list prices ($0.38 for the whole set; $0 on the free tier). The self-reflection loop accounts for 2.2 calls and 14% of tokens per alert.

## Per alert (final report)

| Alert | Label | Predicted | Techniques (pred vs label) | Revisions | Calls | Checker issues |
|---|---|---|---|---|---|---|
| HOLD2-01 | critical | critical | 1/2 correct, 1/1 found | 0 | 12 | 0 |
| HOLD2-02 | critical | critical | 1/1 correct, 1/1 found | 2 | 16 | 0 |
| HOLD2-03 | critical | critical | 1/2 correct, 1/1 found | 2 | 15 | 0 |
| HOLD2-04 | critical | high ~ | 5/6 correct, 5/5 found | 0 | 11 | 0 |
| HOLD2-05 | high | high | 1/3 correct, 1/2 found | 2 | 15 | 0 |
| HOLD2-06 | high | high | 1/2 correct, 1/1 found | 0 | 10 | 0 |
| HOLD2-07 | high | high | 1/1 correct, 1/1 found | 0 | 14 | 0 |
| HOLD2-08 | high | high | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD2-09 | high | critical ~ | 2/3 correct, 2/2 found | 2 | 15 | 0 |
| HOLD2-10 | high | high | 1/3 correct, 1/1 found | 0 | 11 | 0 |
| HOLD2-11 | high | critical ~ | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD2-12 | medium | medium | 1/2 correct, 1/1 found | 0 | 10 | 0 |
| HOLD2-13 | medium | medium | 3/4 correct, 3/4 found | 0 | 12 | 0 |
| HOLD2-14 | medium | high ~ | 1/3 correct, 1/1 found | 0 | 15 | 0 |
| HOLD2-15 | low | medium ~ | 0/1 correct, 0/0 found | 0 | 10 | 0 |
| HOLD2-16 | low | critical x | 1/1 correct, 1/1 found | 2 | 15 | 0 |
| HOLD2-17 | low | medium ~ | 1/2 correct, 1/1 found | 2 | 15 | 0 |
| HOLD2-18 | informational | informational | 0/0 correct, 0/0 found | 0 | 11 | 0 |
| HOLD2-19 | informational | informational | 0/0 correct, 0/0 found | 0 | 10 | 0 |
| HOLD2-20 | informational | informational | 0/0 correct, 0/0 found | 0 | 10 | 0 |

`~` = off by one severity level, `x` = off by two or more. Alerts and labels: `eval/`. Raw runs: `results/runs/`. Agent timelines: `results/timelines/`.
