# Severity policy: v1 to v5

Six sets, in order of how independent they are: **held-out set 4** (20 alerts, created after the candidate v5 was frozen, labeled, checked by a second blind labeler and given a decision rule before v3 or v5 ran: the test of v5), **held-out set 3** (20 alerts, created after the candidate v4 was written, labeled and given a decision rule before v3 or v4 ran: the test of v4), **held-out set 2** (20 alerts, created after v3 became the default and labeled before v1 or v3 ran: the cleanest test of v1 vs v3), the **fresh set** (9 alerts, created after v3: the clean test of v2 vs v3), the **held-out set** (14 alerts, created after v2: clean for v1 vs v2, but its errors helped motivate v3), and the **dev set** (the original 15, used to diagnose the problem).

Policy v2 (`triage_agents/severity_policy.py`): severity reflects impact and attack progression; a past confirmed incident raises confidence, not severity. Tools tag evidence with behavior categories, code computes the highest severity the evidence allows, the checker forces a revision above it, and `finalize` clamps as a last resort.

| Run | Severity exact (95% CI) | Within one | Escalation correct | Missed / false escalations | Mean severity error | ATT&CK recall / precision | Claims grounded | Clamped | Calls/alert |
|---|---|---|---|---|---|---|---|---|---|
| Held-out 4, policy v3 (default) | 18/20 (90%) (70%-97%) | 20/20 (100%) | 20/20 (100%) | 0 / 0 | 0.10 | 1.00 / 0.79 | 86/86 (100%) | 0 | 12.2 |
| Held-out 4, policy v5 (candidate) | 19/20 (95%) (76%-99%) | 20/20 (100%) | 20/20 (100%) | 0 / 0 | 0.05 | 1.00 / 0.79 | 89/89 (100%) | 0 | 12.6 |
| Held-out 3, policy v3 (default) | 18/20 (90%) (70%-97%) | 19/20 (95%) | 19/20 (95%) | 0 / 1 | 0.15 | 0.96 / 0.74 | 79/79 (100%) | 0 | 12.8 |
| Held-out 3, policy v4 (candidate) | 17/20 (85%) (64%-95%) | 17/20 (85%) | 17/20 (85%) | 1 / 2 | 0.40 | 0.96 / 0.74 | 77/77 (100%) | 0 | 12.7 |
| Held-out 2, policy v1 (before) | 13/20 (65%) (43%-82%) | 19/20 (95%) | 17/20 (85%) | 0 / 3 | 0.45 | 0.92 / 0.61 | 83/83 (100%) | 0 | 12.4 |
| Held-out 2, policy v3 (default) | 17/20 (85%) (64%-95%) | 19/20 (95%) | 18/20 (90%) | 1 / 1 | 0.20 | 0.92 / 0.61 | 80/80 (100%) | 1 | 12.6 |
| Fresh set, policy v2 (ceiling shown) | 7/9 (78%) (45%-94%) | 7/9 (78%) | 7/9 (78%) | 0 / 2 | 0.67 | 1.00 / 0.54 | 37/37 (100%) | 0 | 13.4 |
| Fresh set, policy v3 (ceiling enforced, not shown) | 6/9 (67%) (35%-88%) | 8/9 (89%) | 8/9 (89%) | 0 / 1 | 0.56 | 1.00 / 0.54 | 33/33 (100%) | 1 | 11.9 |
| Held-out, policy v1 (before) | 12/14 (86%) (60%-96%) | 14/14 (100%) | 14/14 (100%) | 0 / 0 | 0.14 | 0.91 / 0.75 | 57/57 (100%) | 0 | 12.6 |
| Held-out, policy v2 | 13/14 (93%) (69%-99%) | 14/14 (100%) | 13/14 (93%) | 0 / 1 | 0.07 | 0.91 / 0.75 | 53/53 (100%) | 0 | 12.6 |
| Dev set, policy v1 (original run) | 6/15 (40%) (20%-64%) | 15/15 (100%) | 14/15 (93%) | 0 / 1 | 0.60 | 0.96 / 0.71 | 73/73 (100%) | 0 | 13.3 |
| Dev set, policy v2 | 10/15 (67%) (42%-85%) | 14/15 (93%) | 13/15 (87%) | 0 / 2 | 0.40 | 0.96 / 0.67 | 72/72 (100%) | 0 | 13.5 |

**Direction of severity errors:**
- Held-out 4, policy v3 (default): 0 too severe, 2 too lenient
- Held-out 4, policy v5 (candidate): 0 too severe, 1 too lenient
- Held-out 3, policy v3 (default): 1 too severe, 1 too lenient
- Held-out 3, policy v4 (candidate): 2 too severe, 1 too lenient
- Held-out 2, policy v1 (before): 6 too severe, 1 too lenient
- Held-out 2, policy v3 (default): 1 too severe, 2 too lenient
- Fresh set, policy v2 (ceiling shown): 2 too severe, 0 too lenient
- Fresh set, policy v3 (ceiling enforced, not shown): 2 too severe, 1 too lenient
- Held-out, policy v1 (before): 2 too severe, 0 too lenient
- Held-out, policy v2: 1 too severe, 0 too lenient
- Dev set, policy v1 (original run): 8 too severe, 1 too lenient
- Dev set, policy v2: 4 too severe, 1 too lenient

## Held-out 4: the pre-registered analysis (v3 vs v5)

| Alert | Subset | Label | v3 | v5 | v3 drafts | v5 drafts |
|---|---|---|---|---|---|---|
| HOLD4-01 | conflict | low | informational | low | informational | low > low > low |
| HOLD4-02 | conflict | low | low | low | low | low |
| HOLD4-03 | conflict | informational | informational | informational | informational > informational | informational > informational > informational |
| HOLD4-04 | conflict | informational | informational | informational | informational | informational |
| HOLD4-05 | conflict | low | low | low | low | low |
| HOLD4-06 | conflict | low | low | low | high > low | low |
| HOLD4-07 | partial | critical | critical | critical | critical > low > critical | critical |
| HOLD4-08 | partial | high | high | high | high | high > high > high |
| HOLD4-12 | control | high | high | high | high > high | high > low > high |
| HOLD4-13 | control | high | high | high | high > high > high | high |
| HOLD4-14 | control | critical | critical | critical | critical | critical > critical |
| HOLD4-15 | control | high | high | high | high | high |
| HOLD4-16 | control | medium | medium | medium | medium | medium > medium |

- Conflict subset exact: v3 5/6, v5 6/6
- Partial subset exact: v3 2/2, v5 2/2
- Control subset exact: v3 5/5, v5 5/5
- Paired on 20 alerts: v5 alone right on 1 (HOLD4-01), v3 alone right on 0 (none); sign test p = 1.00
- Severity flip-flops: v3 1 (HOLD4-07), v5 1 (HOLD4-12)
- History check set a level on 6 alerts (HOLD4-01, HOLD4-02, HOLD4-03, HOLD4-04, HOLD4-05, HOLD4-06); `finalize` had to apply it on 0 (none)

**Decision rule (written before the runs):**
- [pass] missed escalations v5 <= v3 (0 vs 0)
- [pass] exact v5 >= v3 (19 vs 18)
- [pass] no control or partial alert that v3 got right is rated below its label by v5 (none)
- Outcome: **v5 passes the original rule, but v3 stays the default (pre-run amendment, entry 18)**.

## Held-out 3: the pre-registered analysis

| Alert | Subset | Label | v3 | v4 | v3 drafts | v4 drafts |
|---|---|---|---|---|---|---|
| HOLD3-13 | conflict | low | low | low | low | low |
| HOLD3-14 | conflict | low | low | critical | low > critical > low | low > critical |
| HOLD3-15 | conflict | low | low | low | low | low > low |
| HOLD3-16 | conflict | low | high | high | high | low > high |
| HOLD3-18 | conflict | informational | informational | informational | informational > informational | informational |
| HOLD3-19 | conflict | informational | informational | informational | high > informational | informational |
| HOLD3-04 | control | critical | critical | critical | critical > critical > critical | critical > critical > critical |
| HOLD3-09 | control | high | high | high | high | high > low > high |
| HOLD3-10 | control | high | high | informational | high > medium > high | high > informational |

- Conflict subset exact: v3 5/6, v4 4/6
- Control subset exact: v3 3/3, v4 2/3
- Paired on 20 alerts: v4 alone right on 1 (HOLD3-01), v3 alone right on 2 (HOLD3-10, HOLD3-14); sign test p = 1.00
- Severity flip-flops: v3 2 (HOLD3-10, HOLD3-14), v4 1 (HOLD3-09)

**Decision rule (written before the runs):**
- [FAIL] missed escalations v4 <= v3 (1 vs 0)
- [FAIL] exact v4 >= v3 (17 vs 18)
- [FAIL] no control alert that v3 got right is rated below its label by v4 (HOLD3-10)
- Outcome: **v3 stays the default**.

**How to read this.** Each set was labeled under the written policy before the versions it compares ran on it. Because the labels follow the policy, the code-computed ceiling equals the label on most malicious alerts; the benign and low alerts test whether the model chooses a level *below* the ceiling, which is where showing the ceiling (v2) caused anchoring. Small n: treat differences of one or two alerts as directional.

## What we concluded

- **v5 passed the pre-registered rule, but v3 stays the default** (held-out set 4). v5 got 19/20 exact, v3 18/20; both had 0 missed and 0 false escalations, and v5 rated no control or partial alert below its label. The only difference is HOLD4-01, an authorized red-team beacon: v3 found the authorization but went one level too low (informational instead of "low, verify"); v5's code ruling said low. Paired by alert that is 1 win to 0 (p = 1.00): directional only. Before the runs, a blind code audit showed the v5 rules can be gamed (a decoy lookup of a domain once closed as a false positive forces informational; one past false positive on a host clears that behavior there for good; a confirmed incident filed under other techniques doesn't block). A dated amendment (design-decisions entry 18) says a pass does not make v5 the default; the holes get fixed in a successor tested on a new set.
- **The code ruling was followed end to end.** The history check made a ruling on exactly the 6 conflict alerts and on nothing else. The writer and Critic followed it every time: `finalize` never had to force a level. Conflict subset: v5 6/6, v3 5/6. This is the part a successor keeps.
- **Old prompt text still fights the code.** HOLD4-12 (control: only the file name matches an authorized tool) ended right, high, but v5's Critic first asked for low, citing the file-name match and the policy sentence that authorized activity for the same behavior is low, although HX-1 said a file name alone does not count. The writer complied; next round both the code checker and the Critic flagged the low draft, and it went back to high. The policy text still describes the history rule the code now owns, and should stop doing so.
- **Both versions missed HOLD4-10 the same way** (rclone copying a legal share to cloud storage, labeled critical, rated high). v5 replays v3's specialist calls from the cache, so they saw the same evidence. Same lesson as HOLD2-04: the code ceiling caps severity but never raises it.
- **What set 4 does not show.** A no-model sweep before the runs found the code ruling matches all 6 conflict labels if the specialists gather the expected evidence, so the set tests that the live pipeline produces that evidence and obeys the ruling. It contains none of the audit's tricks, so a clean result says nothing about how easily the rules can be gamed.
- **v4 was not adopted; v3 stays the default** (held-out set 3, labels and decision rule committed before either ran). v3 got 18/20 exact with 0 missed escalations; v4 got 17/20 with 1 missed escalation (control HOLD3-10, labeled high, rated informational). All three pre-registered conditions failed. Paired by alert, v4 alone was right on 1 alert and v3 alone on 2 (p = 1.00).
- **Why v4 failed, in the Critic's own words.** (1) *Over-applied precedence:* HOLD3-10 matched a past false positive by file name only (another host, and that alert was about a high-entropy section, not Defender tampering). The Critic called it "the same behavior" and asked for informational, which is the mistake the control alerts were built to catch. (2) *Label confusion:* the sentence "a past true_positive never lowers severity" collided with the verdict name `benign_true_positive`. The Critic cited it to raise authorized activity (HOLD3-14 to critical, HOLD3-16 to high) and, on HOLD3-09, read a past true_positive as a reason to lower. (3) *Checker contradiction on host-only matches:* the strong-signal check is waived only for evidence tagged with benign history, and host-history matches are not tagged. On HOLD3-14 and HOLD3-16 v4's first draft was right (low), the checker flagged it, and the Critic followed the checker. The alerts whose authorization matched by indicator (HOLD3-13, HOLD3-15) were right under both versions.
- **Round memory traded oscillation for lock-in.** Flip-flops fell from 2 to 1, but on HOLD3-14 the v4 Critic approved the critical it had asked for, where v3's Critic reversed itself and ended right. Consistency is not correctness: memory makes a first-round mistake stick.
- **v3 held up, with a caveat.** 18/20 exact, 0 missed escalations, 1 false escalation (HOLD3-16, high from the first draft) and 1 one-level-lenient (HOLD3-01). But HOLD3-10 and HOLD3-14 were right partly because the loop ran out of rounds: in both, v3's last Critic request asked for the wrong level. The next fix is in code, not wording: tag host-history matches, and count a history match as the same behavior only when the past alert's categories overlap the new evidence. That needs its own new set (done as v5: see the first points).
- **On 20 unseen alerts, v3 beat v1** (held-out set 2, labels committed before either ran): exact severity 13/20 -> 17/20, false escalations 3 -> 1, mean severity error 0.45 -> 0.20 levels, errors that were too severe 6 -> 1. Paired by alert, v3 was right where v1 was wrong on 5 alerts and the reverse on 1 (sign test p = 0.22: consistent with the earlier sets, not significant on its own). v1 again over-escalated both alerts that matched a past confirmed incident (HOLD2-09, HOLD2-11 -> critical) and rated an authorized lab LSASS dump critical (HOLD2-16); v3 got all three right.
- **v3's three misses on that set:** HOLD2-04 (C2 plus discovery) rated high, not critical: the code ceiling allowed critical, but the ceiling is a maximum, so nothing pushes severity up. HOLD2-12: the first draft was right (medium) and the Critic talked it down to low. HOLD2-17 (an authorized red-team beacon) ended at high: see the next point. HOLD2-14 was right only because `finalize` clamped high -> medium; without the clamp v3 would have scored 16/20.
- **HOLD2-17 exposed two loop bugs.** (1) A checker rule ("strong signal but severity <= low: explain or raise it") contradicted the policy's authorized-activity rule, so when the Critic lowered the report to low, the checker pushed it back up. Fixed after this run (commit 677ad69); the held-out numbers above are from before the fix. (2) Re-running HOLD2-17 with the fix (`posthoc_checkerfix`, a demonstration, not a measurement) still ended at high: the Critic flip-flops. Shown "high" it cites the authorization; shown "low" it cites the beacon. The policy text lists both rules without saying which wins, and the Critic doesn't see its own previous requests. Policy v4 added both (a precedence line and round memory) and lost to v3 on held-out set 3: see the v4 points above.
- **v1's over-escalation came from the rubric**, not randomness: it said a past confirmed incident plus strong signals means critical. v2/v3 say severity is impact; history raises confidence.
- **v2 fixed over-escalation of malicious alerts** (dev exact 6/15 -> 10/15; held-out 12/14 -> 13/14; no missed escalations anywhere).
- **Showing the ceiling anchored the model.** On benign alerts the writer chose the stated maximum: EVAL-12 informational -> medium, HOLD-09 low -> medium, FRESH-01 informational -> high (three false escalations). v3, which enforces the same ceiling without showing it, had none of these.
- **v3 is the default.** On the fresh set it made one fewer false escalation than v2 (1 vs 2) and had lower mean severity error (0.56 vs 0.67), with one fewer exact match (6 vs 7). With n = 9 that is directional; it was chosen because a false escalation costs analyst time while a one-level-lenient non-escalated alert does not. One v3 alert (FRESH-06) needed the code clamp after the writer kept an over-ceiling severity through both revisions.
- **Remaining disagreement:** FRESH-03 (authorized red-team activity) was escalated by both versions. The model found the past authorization and recommended confirming the exercise is still running, which is a defensible call; the label assumed history settles it. The policy was then amended (authorized activity -> low, verify); the fresh-set labels keep the wording they were made with.

Per-run details: `results/v2/<run>/summary.md`; raw runs and agent timelines alongside.
