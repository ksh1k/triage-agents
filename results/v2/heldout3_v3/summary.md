# Evaluation results (20 labeled synthetic alerts, model `gemini-3.5-flash-lite`, severity policy v3)

| Metric | Without Critic (first draft) | With Critic (final) |
|---|---|---|
| Severity exact match | 15/20 (75%), 95% CI 53%-89% | 18/20 (90%), 95% CI 70%-97% |
| Severity within one level | 18/20 (90%) | 19/20 (95%) |
| Escalate / don't-escalate correct | 17/20 (85%) | 19/20 (95%) |
| Missed escalations / false escalations | 0 / 3 | 0 / 1 |
| ATT&CK techniques (parent/sub match) | P 0.74 / R 0.96 / F1 0.83 | P 0.74 / R 0.96 / F1 0.83 |
| ATT&CK techniques (exact ID) | P 0.68 / R 0.92 / F1 0.78 | P 0.68 / R 0.92 / F1 0.78 |
| Claims citing only real evidence | 80/80 (100%) | 79/79 (100%) |
| Deterministic checker issues (reports affected) | 3 (3) | 1 (1) |

**Self-reflection loop:** 8 of 20 reports were sent back for revision. Checker issues 3 -> 1. Severity error improved on 3 alert(s) and worsened on 0 (sign test p = 0.25; n is small, so treat this as directional).

**Severity flip-flops** (a revision returned to a severity an earlier draft had left): 2 (HOLD3-10, HOLD3-14).

**Cost per alert:** 12.8 model calls on average (median 12), 38,007 tokens, 49 s of model/tool time (62 s wall clock including free-tier rate-limit waits), ~$0.0187 at paid-tier list prices ($0.37 for the whole set; $0 on the free tier). The self-reflection loop accounts for 2.1 calls and 13% of tokens per alert.

## Per alert (final report)

| Alert | Label | Predicted | Techniques (pred vs label) | Revisions | Calls | Checker issues |
|---|---|---|---|---|---|---|
| HOLD3-01 | critical | high ~ | 2/2 correct, 2/2 found | 0 | 12 | 0 |
| HOLD3-02 | critical | critical | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD3-03 | critical | critical | 4/6 correct, 4/5 found | 0 | 11 | 0 |
| HOLD3-04 | critical | critical | 1/1 correct, 1/1 found | 2 | 16 | 0 |
| HOLD3-05 | high | high | 3/3 correct, 3/3 found | 0 | 11 | 0 |
| HOLD3-06 | high | high | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD3-07 | high | high | 2/3 correct, 1/1 found | 0 | 11 | 0 |
| HOLD3-08 | high | high | 1/1 correct, 1/1 found | 1 | 13 | 0 |
| HOLD3-09 | high | high | 1/1 correct, 1/1 found | 0 | 22 | 0 |
| HOLD3-10 | high | high | 1/1 correct, 1/1 found | 2 | 18 | 0 |
| HOLD3-11 | medium | medium | 1/1 correct, 1/1 found | 1 | 13 | 0 |
| HOLD3-12 | medium | medium | 3/4 correct, 3/3 found | 0 | 11 | 0 |
| HOLD3-13 | low | low | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD3-14 | low | low | 1/1 correct, 1/1 found | 2 | 15 | 1 |
| HOLD3-15 | low | low | 1/2 correct, 1/1 found | 0 | 10 | 0 |
| HOLD3-16 | low | high x | 1/1 correct, 1/1 found | 0 | 12 | 0 |
| HOLD3-17 | low | low | 0/2 correct, 0/0 found | 1 | 12 | 0 |
| HOLD3-18 | informational | informational | 0/1 correct, 0/0 found | 1 | 13 | 0 |
| HOLD3-19 | informational | informational | 0/1 correct, 0/0 found | 1 | 12 | 0 |
| HOLD3-20 | informational | informational | 0/0 correct, 0/0 found | 0 | 10 | 0 |

`~` = off by one severity level, `x` = off by two or more. Alerts and labels: `eval/`. Raw runs: `results/runs/`. Agent timelines: `results/timelines/`.
