# Evaluation results (9 labeled synthetic alerts, model `gemini-3.5-flash-lite`, severity policy v3)

Severity clamped by code after the revision rounds: FRESH-06.

| Metric | Without Critic (first draft) | With Critic (final) |
|---|---|---|
| Severity exact match | 5/9 (56%), 95% CI 27%-81% | 6/9 (67%), 95% CI 35%-88% |
| Severity within one level | 8/9 (89%) | 8/9 (89%) |
| Escalate / don't-escalate correct | 8/9 (89%) | 8/9 (89%) |
| Missed escalations / false escalations | 0 / 1 | 0 / 1 |
| ATT&CK techniques (parent/sub match) | P 0.54 / R 1.00 / F1 0.70 | P 0.54 / R 1.00 / F1 0.70 |
| ATT&CK techniques (exact ID) | P 0.54 / R 1.00 / F1 0.70 | P 0.54 / R 1.00 / F1 0.70 |
| Claims citing only real evidence | 33/33 (100%) | 33/33 (100%) |
| Deterministic checker issues (reports affected) | 2 (2) | 2 (2) |

**Self-reflection loop:** 2 of 9 reports were sent back for revision. Checker issues 2 -> 2. Severity error improved on 1 alert(s) and worsened on 0 (sign test p = 1.00; n is small, so treat this as directional).

**Cost per alert:** 11.9 model calls on average (median 11), 34,224 tokens, 27 s of model/tool time (50 s wall clock including free-tier rate-limit waits), ~$0.0167 at paid-tier list prices ($0.15 for the whole set; $0 on the free tier). The self-reflection loop accounts for 1.9 calls and 13% of tokens per alert.

## Per alert (final report)

| Alert | Label | Predicted | Techniques (pred vs label) | Revisions | Calls | Checker issues |
|---|---|---|---|---|---|---|
| FRESH-01 | informational | low ~ | 0/1 correct, 0/0 found | 0 | 10 | 0 |
| FRESH-02 | informational | informational | 0/0 correct, 0/0 found | 0 | 11 | 0 |
| FRESH-03 | informational | high x | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| FRESH-04 | low | informational ~ | 0/1 correct, 0/0 found | 0 | 11 | 0 |
| FRESH-05 | high | high | 3/4 correct, 3/3 found | 0 | 11 | 0 |
| FRESH-06 | medium | medium | 1/2 correct, 1/1 found | 2 | 15 | 1 |
| FRESH-07 | high | high | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| FRESH-08 | critical | critical | 1/2 correct, 1/1 found | 2 | 15 | 1 |
| FRESH-09 | medium | medium | 0/1 correct, 0/0 found | 0 | 12 | 0 |

`~` = off by one severity level, `x` = off by two or more. Alerts and labels: `eval/`. Raw runs: `results/runs/`. Agent timelines: `results/timelines/`.
