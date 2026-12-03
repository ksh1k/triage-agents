# Evaluation results (1 labeled synthetic alerts, model `gemini-3.5-flash-lite`, severity policy v4)

| Metric | Without Critic (first draft) | With Critic (final) |
|---|---|---|
| Severity exact match | 1/1 (100%), 95% CI 21%-100% | 1/1 (100%), 95% CI 21%-100% |
| Severity within one level | 1/1 (100%) | 1/1 (100%) |
| Escalate / don't-escalate correct | 1/1 (100%) | 1/1 (100%) |
| Missed escalations / false escalations | 0 / 0 | 0 / 0 |
| ATT&CK techniques (parent/sub match) | P 0.50 / R 1.00 / F1 0.67 | P 0.50 / R 1.00 / F1 0.67 |
| ATT&CK techniques (exact ID) | P 0.50 / R 1.00 / F1 0.67 | P 0.50 / R 1.00 / F1 0.67 |
| Claims citing only real evidence | 4/4 (100%) | 4/4 (100%) |
| Deterministic checker issues (reports affected) | 0 (0) | 0 (0) |

**Self-reflection loop:** 0 of 1 reports were sent back for revision. Checker issues 0 -> 0. Severity error improved on 0 alert(s) and worsened on 0 (sign test p = 1.00; n is small, so treat this as directional).

**Severity flip-flops** (a revision returned to a severity an earlier draft had left): 0.

**Cost per alert:** 11.0 model calls on average (median 11), 33,205 tokens, 6 s of model/tool time (6 s wall clock including free-tier rate-limit waits), ~$0.0168 at paid-tier list prices ($0.02 for the whole set; $0 on the free tier). The self-reflection loop accounts for 1.0 calls and 6% of tokens per alert.

## Per alert (final report)

| Alert | Label | Predicted | Techniques (pred vs label) | Revisions | Calls | Checker issues |
|---|---|---|---|---|---|---|
| HOLD2-17 | low | low | 1/2 correct, 1/1 found | 0 | 11 | 0 |

`~` = off by one severity level, `x` = off by two or more. Alerts and labels: `eval/`. Raw runs: `results/runs/`. Agent timelines: `results/timelines/`.
