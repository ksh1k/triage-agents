# Evaluation results (20 labeled synthetic alerts, model `gemini-3.5-flash-lite`, severity policy v4)

| Metric | Without Critic (first draft) | With Critic (final) |
|---|---|---|
| Severity exact match | 18/20 (90%), 95% CI 70%-97% | 17/20 (85%), 95% CI 64%-95% |
| Severity within one level | 20/20 (100%) | 17/20 (85%) |
| Escalate / don't-escalate correct | 19/20 (95%) | 17/20 (85%) |
| Missed escalations / false escalations | 0 / 1 | 1 / 2 |
| ATT&CK techniques (parent/sub match) | P 0.74 / R 0.96 / F1 0.83 | P 0.74 / R 0.96 / F1 0.83 |
| ATT&CK techniques (exact ID) | P 0.68 / R 0.92 / F1 0.78 | P 0.68 / R 0.92 / F1 0.78 |
| Claims citing only real evidence | 76/76 (100%) | 77/77 (100%) |
| Deterministic checker issues (reports affected) | 4 (4) | 0 (0) |

**Self-reflection loop:** 8 of 20 reports were sent back for revision. Checker issues 4 -> 0. Severity error improved on 2 alert(s) and worsened on 3 (sign test p = 1.00; n is small, so treat this as directional).

**Severity flip-flops** (a revision returned to a severity an earlier draft had left): 1 (HOLD3-09).

**Cost per alert:** 12.7 model calls on average (median 11), 38,554 tokens, 13 s of model/tool time (16 s wall clock including free-tier rate-limit waits), ~$0.0186 at paid-tier list prices ($0.37 for the whole set; $0 on the free tier). The self-reflection loop accounts for 2.0 calls and 14% of tokens per alert.

## Per alert (final report)

| Alert | Label | Predicted | Techniques (pred vs label) | Revisions | Calls | Checker issues |
|---|---|---|---|---|---|---|
| HOLD3-01 | critical | critical | 2/2 correct, 2/2 found | 0 | 12 | 0 |
| HOLD3-02 | critical | critical | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD3-03 | critical | critical | 4/6 correct, 4/5 found | 0 | 11 | 0 |
| HOLD3-04 | critical | critical | 1/1 correct, 1/1 found | 2 | 16 | 0 |
| HOLD3-05 | high | high | 3/3 correct, 3/3 found | 0 | 11 | 0 |
| HOLD3-06 | high | high | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD3-07 | high | high | 2/3 correct, 1/1 found | 0 | 11 | 0 |
| HOLD3-08 | high | high | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD3-09 | high | high | 1/1 correct, 1/1 found | 2 | 26 | 0 |
| HOLD3-10 | high | informational x | 1/1 correct, 1/1 found | 1 | 16 | 0 |
| HOLD3-11 | medium | medium | 1/1 correct, 1/1 found | 1 | 13 | 0 |
| HOLD3-12 | medium | medium | 3/4 correct, 3/3 found | 0 | 11 | 0 |
| HOLD3-13 | low | low | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD3-14 | low | critical x | 1/1 correct, 1/1 found | 1 | 13 | 0 |
| HOLD3-15 | low | low | 1/2 correct, 1/1 found | 1 | 12 | 0 |
| HOLD3-16 | low | high x | 1/1 correct, 1/1 found | 1 | 14 | 0 |
| HOLD3-17 | low | low | 0/2 correct, 0/0 found | 1 | 12 | 0 |
| HOLD3-18 | informational | informational | 0/1 correct, 0/0 found | 0 | 11 | 0 |
| HOLD3-19 | informational | informational | 0/1 correct, 0/0 found | 0 | 10 | 0 |
| HOLD3-20 | informational | informational | 0/0 correct, 0/0 found | 0 | 10 | 0 |

`~` = off by one severity level, `x` = off by two or more. Alerts and labels: `eval/`. Raw runs: `results/runs/`. Agent timelines: `results/timelines/`.
