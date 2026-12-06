# Evaluation results (2 labeled synthetic alerts, model `gemini-3.5-flash-lite`, severity policy v6)

| Metric | Without Critic (first draft) | With Critic (final) |
|---|---|---|
| Severity exact match | 1/2 (50%), 95% CI 9%-91% | 1/2 (50%), 95% CI 9%-91% |
| Severity within one level | 1/2 (50%) | 1/2 (50%) |
| Escalate / don't-escalate correct | 1/2 (50%) | 1/2 (50%) |
| Missed escalations / false escalations | 0 / 1 | 0 / 1 |
| ATT&CK techniques (parent/sub match) | P 0.50 / R 1.00 / F1 0.67 | P 0.67 / R 1.00 / F1 0.80 |
| ATT&CK techniques (exact ID) | P 0.50 / R 1.00 / F1 0.67 | P 0.67 / R 1.00 / F1 0.80 |
| Claims citing only real evidence | 8/8 (100%) | 8/8 (100%) |
| Deterministic checker issues (reports affected) | 0 (0) | 0 (0) |

**Self-reflection loop:** 1 of 2 reports were sent back for revision. Checker issues 0 -> 0. Severity error improved on 0 alert(s) and worsened on 0 (sign test p = 1.00; n is small, so treat this as directional).

**Severity flip-flops** (a revision returned to a severity an earlier draft had left): 0.

**Cost per alert:** 14.0 model calls on average (median 14), 44,733 tokens, 10 s of model/tool time (10 s wall clock including free-tier rate-limit waits), ~$0.0226 at paid-tier list prices ($0.05 for the whole set; $0 on the free tier). The self-reflection loop accounts for 3.0 calls and 19% of tokens per alert.

## Per alert (final report)

| Alert | Label | Predicted | Techniques (pred vs label) | Revisions | Calls | Checker issues |
|---|---|---|---|---|---|---|
| HOLD4-01 | low | high x | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD4-12 | high | high | 1/2 correct, 1/1 found | 2 | 17 | 0 |

`~` = off by one severity level, `x` = off by two or more. Alerts and labels: `eval/`. Raw runs: `results/runs/`. Agent timelines: `results/timelines/`.
