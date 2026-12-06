# Evaluation results (23 labeled synthetic alerts, model `gemini-3.5-flash-lite`, severity policy v3)

| Metric | Without Critic (first draft) | With Critic (final) |
|---|---|---|
| Severity exact match | 16/23 (70%), 95% CI 49%-84% | 20/23 (87%), 95% CI 68%-95% |
| Severity within one level | 19/23 (83%) | 20/23 (87%) |
| Escalate / don't-escalate correct | 19/23 (83%) | 20/23 (87%) |
| Missed escalations / false escalations | 3 / 1 | 3 / 0 |
| ATT&CK techniques (parent/sub match) | P 0.61 / R 0.85 / F1 0.71 | P 0.63 / R 0.85 / F1 0.72 |
| ATT&CK techniques (exact ID) | P 0.61 / R 0.85 / F1 0.71 | P 0.63 / R 0.85 / F1 0.72 |
| Claims citing only real evidence | 97/97 (100%) | 99/99 (100%) |
| Deterministic checker issues (reports affected) | 6 (5) | 5 (4) |

**Self-reflection loop:** 11 of 23 reports were sent back for revision. Checker issues 6 -> 5. Severity error improved on 4 alert(s) and worsened on 0 (sign test p = 0.12; n is small, so treat this as directional).

**Severity flip-flops** (a revision returned to a severity an earlier draft had left): 2 (HOLD5-03, HOLD5-10).

**Cost per alert:** 13.5 model calls on average (median 12), 43,142 tokens, 22 s of model/tool time (57 s wall clock including free-tier rate-limit waits), ~$0.0210 at paid-tier list prices ($0.48 for the whole set; $0 on the free tier). The self-reflection loop accounts for 2.7 calls and 18% of tokens per alert.

## Per alert (final report)

| Alert | Label | Predicted | Techniques (pred vs label) | Revisions | Calls | Checker issues |
|---|---|---|---|---|---|---|
| HOLD5-01 | high | high | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD5-02 | critical | critical | 0/1 correct, 0/1 found | 2 | 26 | 1 |
| HOLD5-03 | high | low x | 1/1 correct, 1/1 found | 2 | 15 | 1 |
| HOLD5-04 | high | high | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD5-05 | high | high | 1/3 correct, 1/1 found | 0 | 10 | 0 |
| HOLD5-06 | informational | informational | 0/1 correct, 0/0 found | 0 | 10 | 0 |
| HOLD5-07 | medium | medium | 0/0 correct, 0/0 found | 0 | 11 | 0 |
| HOLD5-08 | high | high | 2/2 correct, 2/2 found | 0 | 12 | 0 |
| HOLD5-09 | critical | low x | 2/2 correct, 2/2 found | 2 | 21 | 0 |
| HOLD5-10 | low | low | 1/2 correct, 1/2 found | 2 | 15 | 0 |
| HOLD5-11 | low | low | 1/1 correct, 1/1 found | 2 | 15 | 1 |
| HOLD5-12 | low | low | 1/2 correct, 1/1 found | 2 | 14 | 0 |
| HOLD5-13 | high | high | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD5-14 | high | high | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD5-15 | low | low | 0/1 correct, 0/0 found | 1 | 14 | 0 |
| HOLD5-16 | critical | low x | 4/5 correct, 4/5 found | 0 | 11 | 0 |
| HOLD5-17 | informational | informational | 0/0 correct, 0/0 found | 1 | 13 | 0 |
| HOLD5-18 | low | low | 1/1 correct, 1/1 found | 2 | 15 | 0 |
| HOLD5-19 | critical | critical | 0/2 correct, 0/1 found | 2 | 17 | 0 |
| HOLD5-20 | high | high | 2/2 correct, 2/2 found | 0 | 12 | 0 |
| HOLD5-21 | informational | informational | 0/2 correct, 0/0 found | 2 | 14 | 2 |
| HOLD5-22 | high | high | 1/2 correct, 1/1 found | 0 | 11 | 0 |
| HOLD5-24 | critical | critical | 1/1 correct, 1/1 found | 0 | 11 | 0 |

`~` = off by one severity level, `x` = off by two or more. Alerts and labels: `eval/`. Raw runs: `results/runs/`. Agent timelines: `results/timelines/`.
