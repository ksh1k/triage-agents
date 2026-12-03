# Evaluation results (9 labeled synthetic alerts, model `gemini-3.5-flash-lite`, severity policy v2)

| Metric | Without Critic (first draft) | With Critic (final) |
|---|---|---|
| Severity exact match | 7/9 (78%), 95% CI 45%-94% | 7/9 (78%), 95% CI 45%-94% |
| Severity within one level | 8/9 (89%) | 7/9 (78%) |
| Escalate / don't-escalate correct | 8/9 (89%) | 7/9 (78%) |
| Missed escalations / false escalations | 0 / 1 | 0 / 2 |
| ATT&CK techniques (parent/sub match) | P 0.54 / R 1.00 / F1 0.70 | P 0.54 / R 1.00 / F1 0.70 |
| ATT&CK techniques (exact ID) | P 0.54 / R 1.00 / F1 0.70 | P 0.54 / R 1.00 / F1 0.70 |
| Claims citing only real evidence | 37/37 (100%) | 37/37 (100%) |
| Deterministic checker issues (reports affected) | 1 (1) | 1 (1) |

**Self-reflection loop:** 6 of 9 reports were sent back for revision. Checker issues 1 -> 1. Severity error improved on 1 alert(s) and worsened on 1 (sign test p = 1.00; n is small, so treat this as directional).

**Cost per alert:** 13.4 model calls on average (median 14), 38,851 tokens, 20 s of model/tool time (25 s wall clock including free-tier rate-limit waits), ~$0.0198 at paid-tier list prices ($0.18 for the whole set; $0 on the free tier). The self-reflection loop accounts for 3.4 calls and 23% of tokens per alert.

## Per alert (final report)

| Alert | Label | Predicted | Techniques (pred vs label) | Revisions | Calls | Checker issues |
|---|---|---|---|---|---|---|
| FRESH-01 | informational | high x | 0/1 correct, 0/0 found | 2 | 14 | 0 |
| FRESH-02 | informational | informational | 0/0 correct, 0/0 found | 2 | 15 | 0 |
| FRESH-03 | informational | high x | 1/1 correct, 1/1 found | 2 | 15 | 0 |
| FRESH-04 | low | low | 0/1 correct, 0/0 found | 1 | 13 | 0 |
| FRESH-05 | high | high | 3/4 correct, 3/3 found | 0 | 11 | 0 |
| FRESH-06 | medium | medium | 1/2 correct, 1/1 found | 2 | 15 | 0 |
| FRESH-07 | high | high | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| FRESH-08 | critical | critical | 1/2 correct, 1/1 found | 2 | 15 | 1 |
| FRESH-09 | medium | medium | 0/1 correct, 0/0 found | 0 | 12 | 0 |

`~` = off by one severity level, `x` = off by two or more. Alerts and labels: `eval/`. Raw runs: `results/runs/`. Agent timelines: `results/timelines/`.
