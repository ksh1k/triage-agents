# Severity policy: v1 vs v2 vs v3

Three sets, in order of how independent they are: the **fresh set** (9 alerts, created after v3 and labeled before v2 or v3 ran: the clean test of v3), the **held-out set** (14 alerts, created after v2: clean for v1 vs v2, but its errors helped motivate v3), and the **dev set** (the original 15, used to diagnose the problem).

Policy v2 (`triage_agents/severity_policy.py`): severity reflects impact and attack progression; a past confirmed incident raises confidence, not severity. Tools tag evidence with behavior categories, code computes the highest severity the evidence allows, the checker forces a revision above it, and `finalize` clamps as a last resort.

| Run | Severity exact (95% CI) | Within one | Escalation correct | Missed / false escalations | Mean severity error | ATT&CK recall / precision | Claims grounded | Clamped | Calls/alert |
|---|---|---|---|---|---|---|---|---|---|
| Fresh set, policy v2 (ceiling shown) | 7/9 (78%) (45%-94%) | 7/9 (78%) | 7/9 (78%) | 0 / 2 | 0.67 | 1.00 / 0.54 | 37/37 (100%) | 0 | 13.4 |
| Fresh set, policy v3 (ceiling enforced, not shown) | 6/9 (67%) (35%-88%) | 8/9 (89%) | 8/9 (89%) | 0 / 1 | 0.56 | 1.00 / 0.54 | 33/33 (100%) | 1 | 11.9 |
| Held-out, policy v1 (before) | 12/14 (86%) (60%-96%) | 14/14 (100%) | 14/14 (100%) | 0 / 0 | 0.14 | 0.91 / 0.75 | 57/57 (100%) | 0 | 12.6 |
| Held-out, policy v2 | 13/14 (93%) (69%-99%) | 14/14 (100%) | 13/14 (93%) | 0 / 1 | 0.07 | 0.91 / 0.75 | 53/53 (100%) | 0 | 12.6 |
| Dev set, policy v1 (original run) | 6/15 (40%) (20%-64%) | 15/15 (100%) | 14/15 (93%) | 0 / 1 | 0.60 | 0.96 / 0.71 | 73/73 (100%) | 0 | 13.3 |
| Dev set, policy v2 | 10/15 (67%) (42%-85%) | 14/15 (93%) | 13/15 (87%) | 0 / 2 | 0.40 | 0.96 / 0.67 | 72/72 (100%) | 0 | 13.5 |

**Direction of severity errors:**
- Fresh set, policy v2 (ceiling shown): 2 too severe, 0 too lenient
- Fresh set, policy v3 (ceiling enforced, not shown): 2 too severe, 1 too lenient
- Held-out, policy v1 (before): 2 too severe, 0 too lenient
- Held-out, policy v2: 1 too severe, 0 too lenient
- Dev set, policy v1 (original run): 8 too severe, 1 too lenient
- Dev set, policy v2: 4 too severe, 1 too lenient

**How to read this.** Each set was labeled under the written policy before the versions it compares ran on it. Because the labels follow the policy, the code-computed ceiling equals the label on most malicious alerts; the benign and low alerts test whether the model chooses a level *below* the ceiling, which is where showing the ceiling (v2) caused anchoring. Small n: treat differences of one or two alerts as directional.

## What we concluded

- **v1's over-escalation came from the rubric**, not randomness: it said a past confirmed incident plus strong signals means critical. v2/v3 say severity is impact; history raises confidence.
- **v2 fixed over-escalation of malicious alerts** (dev exact 6/15 -> 10/15; held-out 12/14 -> 13/14; no missed escalations anywhere).
- **Showing the ceiling anchored the model.** On benign alerts the writer chose the stated maximum: EVAL-12 informational -> medium, HOLD-09 low -> medium, FRESH-01 informational -> high (three false escalations). v3, which enforces the same ceiling without showing it, had none of these.
- **v3 is the default.** On the fresh set it made one fewer false escalation than v2 (1 vs 2) and had lower mean severity error (0.56 vs 0.67), with one fewer exact match (6 vs 7). With n = 9 that is directional; it was chosen because a false escalation costs analyst time while a one-level-lenient non-escalated alert does not. One v3 alert (FRESH-06) needed the code clamp after the writer kept an over-ceiling severity through both revisions.
- **Remaining disagreement:** FRESH-03 (authorized red-team activity) was escalated by both versions. The model found the past authorization and recommended confirming the exercise is still running, which is a defensible call; the label assumed history settles it.

Per-run details: `results/v2/<run>/summary.md`; raw runs and agent timelines alongside.
