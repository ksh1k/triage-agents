# Evaluation results (1 labeled synthetic alerts, model `gemini-3.5-flash-lite`, severity policy v5)

| Metric | Without Critic (first draft) | With Critic (final) |
|---|---|---|
| Severity exact match | 1/1 (100%), 95% CI 21%-100% | 1/1 (100%), 95% CI 21%-100% |
| Severity within one level | 1/1 (100%) | 1/1 (100%) |
| Escalate / don't-escalate correct | 1/1 (100%) | 1/1 (100%) |
| Missed escalations / false escalations | 0 / 0 | 0 / 0 |
| ATT&CK techniques (parent/sub match) | P 1.00 / R 1.00 / F1 1.00 | P 1.00 / R 1.00 / F1 1.00 |
| ATT&CK techniques (exact ID) | P 1.00 / R 1.00 / F1 1.00 | P 1.00 / R 1.00 / F1 1.00 |
| Claims citing only real evidence | 4/4 (100%) | 4/4 (100%) |
| Deterministic checker issues (reports affected) | 0 (0) | 0 (0) |

**Self-reflection loop:** 1 of 1 reports were sent back for revision. Checker issues 0 -> 0. Severity error improved on 0 alert(s) and worsened on 0 (sign test p = 1.00; n is small, so treat this as directional).

**Severity flip-flops** (a revision returned to a severity an earlier draft had left): 0.

**Cost per alert:** 16.0 model calls on average (median 16), 46,955 tokens, 16 s of model/tool time (16 s wall clock including free-tier rate-limit waits), ~$0.0208 at paid-tier list prices ($0.02 for the whole set; $0 on the free tier). The self-reflection loop accounts for 3.0 calls and 15% of tokens per alert.

## Per alert (final report)

| Alert | Label | Predicted | Techniques (pred vs label) | Revisions | Calls | Checker issues |
|---|---|---|---|---|---|---|
| HOLD3-10 | high | high | 1/1 correct, 1/1 found | 1 | 16 | 0 |

`~` = off by one severity level, `x` = off by two or more. Alerts and labels: `eval/`. Raw runs: `results/runs/`. Agent timelines: `results/timelines/`.
