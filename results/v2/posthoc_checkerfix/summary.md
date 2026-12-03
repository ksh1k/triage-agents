# Evaluation results (1 labeled synthetic alerts, model `gemini-3.5-flash-lite`, severity policy v3)

| Metric | Without Critic (first draft) | With Critic (final) |
|---|---|---|
| Severity exact match | 0/1 (0%), 95% CI 0%-79% | 0/1 (0%), 95% CI 0%-79% |
| Severity within one level | 0/1 (0%) | 0/1 (0%) |
| Escalate / don't-escalate correct | 0/1 (0%) | 0/1 (0%) |
| Missed escalations / false escalations | 0 / 1 | 0 / 1 |
| ATT&CK techniques (parent/sub match) | P 0.50 / R 1.00 / F1 0.67 | P 0.50 / R 1.00 / F1 0.67 |
| ATT&CK techniques (exact ID) | P 0.50 / R 1.00 / F1 0.67 | P 0.50 / R 1.00 / F1 0.67 |
| Claims citing only real evidence | 4/4 (100%) | 4/4 (100%) |
| Deterministic checker issues (reports affected) | 0 (0) | 0 (0) |

**Self-reflection loop:** 1 of 1 reports were sent back for revision. Checker issues 0 -> 0. Severity error improved on 0 alert(s) and worsened on 0 (sign test p = 1.00; n is small, so treat this as directional).

**Cost per alert:** 15.0 model calls on average (median 15), 45,520 tokens, 8 s of model/tool time (8 s wall clock including free-tier rate-limit waits), ~$0.0248 at paid-tier list prices ($0.02 for the whole set; $0 on the free tier). The self-reflection loop accounts for 5.0 calls and 32% of tokens per alert.

## Per alert (final report)

| Alert | Label | Predicted | Techniques (pred vs label) | Revisions | Calls | Checker issues |
|---|---|---|---|---|---|---|
| HOLD2-17 | low | high x | 1/2 correct, 1/1 found | 2 | 15 | 0 |

`~` = off by one severity level, `x` = off by two or more. Alerts and labels: `eval/`. Raw runs: `results/runs/`. Agent timelines: `results/timelines/`.
