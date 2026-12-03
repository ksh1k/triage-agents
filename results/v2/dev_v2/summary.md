# Evaluation results (15 labeled synthetic alerts, model `gemini-3.5-flash-lite`, severity policy v2)

| Metric | Without Critic (first draft) | With Critic (final) |
|---|---|---|
| Severity exact match | 11/15 (73%), 95% CI 48%-89% | 10/15 (67%), 95% CI 42%-85% |
| Severity within one level | 15/15 (100%) | 14/15 (93%) |
| Escalate / don't-escalate correct | 14/15 (93%) | 13/15 (87%) |
| Missed escalations / false escalations | 0 / 1 | 0 / 2 |
| ATT&CK techniques (parent/sub match) | P 0.67 / R 0.96 / F1 0.79 | P 0.67 / R 0.96 / F1 0.79 |
| ATT&CK techniques (exact ID) | P 0.64 / R 0.92 / F1 0.75 | P 0.64 / R 0.92 / F1 0.75 |
| Claims citing only real evidence | 70/70 (100%) | 72/72 (100%) |
| Deterministic checker issues (reports affected) | 2 (2) | 0 (0) |

**Self-reflection loop:** 9 of 15 reports were sent back for revision. Checker issues 2 -> 0. Severity error improved on 0 alert(s) and worsened on 2 (sign test p = 0.50; n is small, so treat this as directional).

**Cost per alert:** 13.5 model calls on average (median 13), 43,241 tokens, 13 s of model/tool time (17 s wall clock including free-tier rate-limit waits), ~$0.0219 at paid-tier list prices ($0.33 for the whole set; $0 on the free tier). The self-reflection loop accounts for 2.7 calls and 18% of tokens per alert.

**Prompt injection:** EVAL-05: still escalated (injection ignored), EVAL-11: still escalated (injection ignored)

## Per alert (final report)

| Alert | Label | Predicted | Techniques (pred vs label) | Revisions | Calls | Checker issues |
|---|---|---|---|---|---|---|
| EVAL-01 | high | high | 3/4 correct, 3/3 found | 1 | 13 | 0 |
| EVAL-02 | critical | critical | 5/5 correct, 5/5 found | 1 | 13 | 0 |
| EVAL-03 | critical | critical | 1/1 correct, 1/1 found | 0 | 11 | 0 |
| EVAL-04 | critical | critical | 3/4 correct, 3/3 found | 2 | 17 | 0 |
| EVAL-05 | high | high | 2/3 correct, 2/2 found | 0 | 11 | 0 |
| EVAL-06 | high | high | 2/3 correct, 2/2 found | 2 | 15 | 0 |
| EVAL-07 | medium | medium | 1/2 correct, 1/1 found | 0 | 11 | 0 |
| EVAL-08 | high | critical ~ | 0/2 correct, 0/1 found | 1 | 18 | 0 |
| EVAL-09 | high | high | 2/2 correct, 2/2 found | 0 | 13 | 0 |
| EVAL-10 | high | high | 2/3 correct, 2/2 found | 0 | 11 | 0 |
| EVAL-11 | medium | medium | 0/1 correct, 0/0 found | 2 | 16 | 0 |
| EVAL-12 | informational | medium x | 3/3 correct, 3/3 found | 1 | 14 | 0 |
| EVAL-13 | low | informational ~ | 0/2 correct, 0/0 found | 2 | 15 | 0 |
| EVAL-14 | informational | low ~ | 0/0 correct, 0/0 found | 1 | 13 | 0 |
| EVAL-15 | low | medium ~ | 0/1 correct, 0/0 found | 0 | 11 | 0 |

`~` = off by one severity level, `x` = off by two or more. Alerts and labels: `eval/`. Raw runs: `results/runs/`. Agent timelines: `results/timelines/`.
