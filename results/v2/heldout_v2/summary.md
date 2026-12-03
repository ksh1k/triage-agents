# Evaluation results (14 labeled synthetic alerts, model `gemini-3.5-flash-lite`, severity policy v2)

| Metric | Without Critic (first draft) | With Critic (final) |
|---|---|---|
| Severity exact match | 14/14 (100%), 95% CI 78%-100% | 13/14 (93%), 95% CI 69%-99% |
| Severity within one level | 14/14 (100%) | 14/14 (100%) |
| Escalate / don't-escalate correct | 14/14 (100%) | 13/14 (93%) |
| Missed escalations / false escalations | 0 / 0 | 0 / 1 |
| ATT&CK techniques (parent/sub match) | P 0.75 / R 0.91 / F1 0.82 | P 0.75 / R 0.91 / F1 0.82 |
| ATT&CK techniques (exact ID) | P 0.71 / R 0.91 / F1 0.80 | P 0.71 / R 0.91 / F1 0.80 |
| Claims citing only real evidence | 53/53 (100%) | 53/53 (100%) |
| Deterministic checker issues (reports affected) | 3 (2) | 0 (0) |

**Self-reflection loop:** 6 of 14 reports were sent back for revision. Checker issues 3 -> 0. Severity error improved on 0 alert(s) and worsened on 1 (sign test p = 1.00; n is small, so treat this as directional).

**Cost per alert:** 12.6 model calls on average (median 12), 38,155 tokens, 11 s of model/tool time (13 s wall clock including free-tier rate-limit waits), ~$0.0188 at paid-tier list prices ($0.26 for the whole set; $0 on the free tier). The self-reflection loop accounts for 2.4 calls and 15% of tokens per alert.

## Per alert (final report)

| Alert | Label | Predicted | Techniques (pred vs label) | Revisions | Calls | Checker issues |
|---|---|---|---|---|---|---|
| HOLD-01 | high | high | 2/3 correct, 2/2 found | 0 | 11 | 0 |
| HOLD-02 | critical | critical | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| HOLD-03 | critical | critical | 5/5 correct, 5/5 found | 0 | 11 | 0 |
| HOLD-04 | critical | critical | 2/3 correct, 2/2 found | 2 | 16 | 0 |
| HOLD-05 | high | high | 2/2 correct, 2/3 found | 1 | 13 | 0 |
| HOLD-06 | high | high | 1/2 correct, 1/1 found | 0 | 11 | 0 |
| HOLD-07 | high | high | 2/2 correct, 1/2 found | 1 | 12 | 0 |
| HOLD-08 | medium | medium | 3/4 correct, 3/3 found | 2 | 17 | 0 |
| HOLD-09 | low | medium ~ | 0/1 correct, 0/0 found | 2 | 15 | 0 |
| HOLD-10 | informational | informational | 0/1 correct, 0/0 found | 0 | 12 | 0 |
| HOLD-11 | informational | informational | 0/0 correct, 0/0 found | 2 | 15 | 0 |
| HOLD-12 | low | low | 0/0 correct, 0/0 found | 0 | 11 | 0 |
| HOLD-13 | critical | critical | 1/2 correct, 1/1 found | 0 | 11 | 0 |
| HOLD-14 | high | high | 2/2 correct, 2/2 found | 0 | 11 | 0 |

`~` = off by one severity level, `x` = off by two or more. Alerts and labels: `eval/`. Raw runs: `results/runs/`. Agent timelines: `results/timelines/`.
