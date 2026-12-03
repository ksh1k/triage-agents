# Severity policy: v1 vs v2 vs v3

Four sets, in order of how independent they are: **held-out set 2** (20 alerts, created after v3 became the default and labeled before v1 or v3 ran: the cleanest test), the **fresh set** (9 alerts, created after v3: the clean test of v2 vs v3), the **held-out set** (14 alerts, created after v2: clean for v1 vs v2, but its errors helped motivate v3), and the **dev set** (the original 15, used to diagnose the problem).

Policy v2 (`triage_agents/severity_policy.py`): severity reflects impact and attack progression; a past confirmed incident raises confidence, not severity. Tools tag evidence with behavior categories, code computes the highest severity the evidence allows, the checker forces a revision above it, and `finalize` clamps as a last resort.

| Run | Severity exact (95% CI) | Within one | Escalation correct | Missed / false escalations | Mean severity error | ATT&CK recall / precision | Claims grounded | Clamped | Calls/alert |
|---|---|---|---|---|---|---|---|---|---|
| Held-out 2, policy v1 (before) | 13/20 (65%) (43%-82%) | 19/20 (95%) | 17/20 (85%) | 0 / 3 | 0.45 | 0.92 / 0.61 | 83/83 (100%) | 0 | 12.4 |
| Held-out 2, policy v3 (default) | 17/20 (85%) (64%-95%) | 19/20 (95%) | 18/20 (90%) | 1 / 1 | 0.20 | 0.92 / 0.61 | 80/80 (100%) | 1 | 12.6 |
| Fresh set, policy v2 (ceiling shown) | 7/9 (78%) (45%-94%) | 7/9 (78%) | 7/9 (78%) | 0 / 2 | 0.67 | 1.00 / 0.54 | 37/37 (100%) | 0 | 13.4 |
| Fresh set, policy v3 (ceiling enforced, not shown) | 6/9 (67%) (35%-88%) | 8/9 (89%) | 8/9 (89%) | 0 / 1 | 0.56 | 1.00 / 0.54 | 33/33 (100%) | 1 | 11.9 |
| Held-out, policy v1 (before) | 12/14 (86%) (60%-96%) | 14/14 (100%) | 14/14 (100%) | 0 / 0 | 0.14 | 0.91 / 0.75 | 57/57 (100%) | 0 | 12.6 |
| Held-out, policy v2 | 13/14 (93%) (69%-99%) | 14/14 (100%) | 13/14 (93%) | 0 / 1 | 0.07 | 0.91 / 0.75 | 53/53 (100%) | 0 | 12.6 |
| Dev set, policy v1 (original run) | 6/15 (40%) (20%-64%) | 15/15 (100%) | 14/15 (93%) | 0 / 1 | 0.60 | 0.96 / 0.71 | 73/73 (100%) | 0 | 13.3 |
| Dev set, policy v2 | 10/15 (67%) (42%-85%) | 14/15 (93%) | 13/15 (87%) | 0 / 2 | 0.40 | 0.96 / 0.67 | 72/72 (100%) | 0 | 13.5 |

**Direction of severity errors:**
- Held-out 2, policy v1 (before): 6 too severe, 1 too lenient
- Held-out 2, policy v3 (default): 1 too severe, 2 too lenient
- Fresh set, policy v2 (ceiling shown): 2 too severe, 0 too lenient
- Fresh set, policy v3 (ceiling enforced, not shown): 2 too severe, 1 too lenient
- Held-out, policy v1 (before): 2 too severe, 0 too lenient
- Held-out, policy v2: 1 too severe, 0 too lenient
- Dev set, policy v1 (original run): 8 too severe, 1 too lenient
- Dev set, policy v2: 4 too severe, 1 too lenient

**How to read this.** Each set was labeled under the written policy before the versions it compares ran on it. Because the labels follow the policy, the code-computed ceiling equals the label on most malicious alerts; the benign and low alerts test whether the model chooses a level *below* the ceiling, which is where showing the ceiling (v2) caused anchoring. Small n: treat differences of one or two alerts as directional.

## What we concluded

- **On 20 unseen alerts, v3 beat v1** (held-out set 2, labels committed before either ran): exact severity 13/20 -> 17/20, false escalations 3 -> 1, mean severity error 0.45 -> 0.20 levels, errors that were too severe 6 -> 1. Paired by alert, v3 was right where v1 was wrong on 5 alerts and the reverse on 1 (sign test p = 0.22: consistent with the earlier sets, not significant on its own). v1 again over-escalated both alerts that matched a past confirmed incident (HOLD2-09, HOLD2-11 -> critical) and rated an authorized lab LSASS dump critical (HOLD2-16); v3 got all three right.
- **v3's three misses on that set:** HOLD2-04 (C2 plus discovery) rated high, not critical: the code ceiling allowed critical, but the ceiling is a maximum, so nothing pushes severity up. HOLD2-12: the first draft was right (medium) and the Critic talked it down to low. HOLD2-17 (an authorized red-team beacon) ended at high: see the next point. HOLD2-14 was right only because `finalize` clamped high -> medium; without the clamp v3 would have scored 16/20.
- **HOLD2-17 exposed two loop bugs.** (1) A checker rule ("strong signal but severity <= low: explain or raise it") contradicted the policy's authorized-activity rule, so when the Critic lowered the report to low, the checker pushed it back up. Fixed after this run (commit 677ad69); the held-out numbers above are from before the fix. (2) Re-running HOLD2-17 with the fix (`posthoc_checkerfix`, a demonstration, not a measurement) still ended at high: the Critic flip-flops. Shown "high" it cites the authorization; shown "low" it cites the beacon. The policy text lists both rules without saying which wins, and the Critic doesn't see its own previous requests. Not fixed yet: it needs a precedence line in the policy and round memory for the Critic, measured on new alerts.
- **v1's over-escalation came from the rubric**, not randomness: it said a past confirmed incident plus strong signals means critical. v2/v3 say severity is impact; history raises confidence.
- **v2 fixed over-escalation of malicious alerts** (dev exact 6/15 -> 10/15; held-out 12/14 -> 13/14; no missed escalations anywhere).
- **Showing the ceiling anchored the model.** On benign alerts the writer chose the stated maximum: EVAL-12 informational -> medium, HOLD-09 low -> medium, FRESH-01 informational -> high (three false escalations). v3, which enforces the same ceiling without showing it, had none of these.
- **v3 is the default.** On the fresh set it made one fewer false escalation than v2 (1 vs 2) and had lower mean severity error (0.56 vs 0.67), with one fewer exact match (6 vs 7). With n = 9 that is directional; it was chosen because a false escalation costs analyst time while a one-level-lenient non-escalated alert does not. One v3 alert (FRESH-06) needed the code clamp after the writer kept an over-ceiling severity through both revisions.
- **Remaining disagreement:** FRESH-03 (authorized red-team activity) was escalated by both versions. The model found the past authorization and recommended confirming the exercise is still running, which is a defensible call; the label assumed history settles it. The policy was then amended (authorized activity -> low, verify); the fresh-set labels keep the wording they were made with.

Per-run details: `results/v2/<run>/summary.md`; raw runs and agent timelines alongside.
