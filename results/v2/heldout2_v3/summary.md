# Evaluation results (20 labeled synthetic alerts, model `gemini-3.5-flash-lite`, severity policy v3)

Severity clamped by code after the revision rounds: HOLD2-14.

| Metric | Without Critic (first draft) | With Critic (final) |
|---|---|---|
| Severity exact match | 17/20 (85%), 95% CI 64%-95% | 17/20 (85%), 95% CI 64%-95% |
| Severity within one level | 19/20 (95%) | 19/20 (95%) |
| Escalate / don't-escalate correct | 19/20 (95%) | 18/20 (90%) |
| Missed escalations / false escalations | 0 / 1 | 1 / 1 |
| ATT&CK techniques (parent/sub match) | P 0.61 / R 0.92 / F1 0.73 | P 0.61 / R 0.92 / F1 0.73 |
| ATT&CK techniques (exact ID) | P 0.58 / R 0.88 / F1 0.70 | P 0.58 / R 0.88 / F1 0.70 |
| Claims citing only real evidence | 80/80 (100%) | 80/80 (100%) |
| Deterministic checker issues (reports affected) | 2 (2) | 3 (3) |

**Self-reflection loop:** 7 of 20 reports were sent back for revision. Checker issues 2 -> 3. Severity error improved on 1 alert(s) and worsened on 1 (sign test p = 1.00; n is small, so treat this as directional).

**Cost per alert:** 12.6 model calls on average (median 12), 38,244 tokens, 20 s of model/tool time (53 s wall clock including free-tier rate-limit waits), ~$0.0190 at paid-tier list prices ($0.38 for the whole set; $0 on the free tier). The self-reflection loop accounts for 2.3 calls and 15% of tokens per alert.

## Per alert (final report)

| Alert | Label | Predicted | Techniques (pred vs label) | Revisions | Calls | Checker issues |
|---|---|---|---|---|---|---|
| HOLD2-01 | critical | critical | 1/2 correct, 1/1 found | 0 | 12 | 0 |
| HOLD2-02 | critical | critical | 1/1 correct, 1/1 found | 0 | 12 | 0 |
| HOLD2-03 | critical | critical | 1/2 correct, 1/1 found | 2 | 15 | 0 |
| HOLD2-04 | critical | high ~ | 5/6 correct, 5/5 found | 0 | 11 | 0 |
| HOLD2-05 | high | high | 1/3 correct, 1/2 found | 0 | 11 | 0 |
| HOLD2-06 | high | high | 1/2 correct, 1/1 found | 0 | 10 | 0 |
| HOLD2-07 | high | high | 1/1 correct, 1/1 found | 0 | 14 | 0 |
| HOLD2-08 | high | high | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD2-09 | high | high | 2/3 correct, 2/2 found | 2 | 15 | 0 |
| HOLD2-10 | high | high | 1/3 correct, 1/1 found | 0 | 11 | 0 |
| HOLD2-11 | high | high | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD2-12 | medium | low ~ | 1/2 correct, 1/1 found | 2 | 14 | 1 |
| HOLD2-13 | medium | medium | 3/4 correct, 3/4 found | 0 | 12 | 0 |
| HOLD2-14 | medium | medium | 1/3 correct, 1/1 found | 2 | 19 | 1 |
| HOLD2-15 | low | low | 0/1 correct, 0/0 found | 0 | 10 | 0 |
| HOLD2-16 | low | low | 1/1 correct, 1/1 found | 2 | 15 | 1 |
| HOLD2-17 | low | high x | 1/2 correct, 1/1 found | 2 | 15 | 0 |
| HOLD2-18 | informational | informational | 0/0 correct, 0/0 found | 1 | 13 | 0 |
| HOLD2-19 | informational | informational | 0/0 correct, 0/0 found | 0 | 10 | 0 |
| HOLD2-20 | informational | informational | 0/0 correct, 0/0 found | 0 | 10 | 0 |

`~` = off by one severity level, `x` = off by two or more. Alerts and labels: `eval/`. Raw runs: `results/runs/`. Agent timelines: `results/timelines/`.
