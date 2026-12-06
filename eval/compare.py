"""Compare severity policies v1 to v6: writes results/v2/README.md from the saved eval summaries.

Held-out set 5 (built in parallel with v6's second audit by an agent that never saw v6's code): eval/heldout5,
v3 vs v6 (pre-registered five-condition rule, design-decisions 19).
Held-out set 4 (built after v5 was frozen): eval/heldout4, v3 vs v5 (pre-registered, design-decisions 18).
Held-out set 3 (built after v4 was frozen): eval/heldout3, v3 vs v4 (pre-registered, design-decisions 17).
Fresh set (clean test of v3): eval/fresh, run under v2 and v3.
Held-out set 2 (cleanest: built after v3 and the authorized-activity amendment): eval/heldout2, v1 vs v3.
Held-out set (clean test of v1 vs v2): eval/heldout, run under v1 and v2.
Development set (used to design the fix, so not a fair test): eval/alerts, v1 (original run) vs v2.

Usage:  uv run python eval/compare.py      (no model calls)
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "results"
RUNS = {
    "Held-out 5, policy v3 (default)": RES / "v2" / "heldout5_v3",
    "Held-out 5, policy v6 (candidate)": RES / "v2" / "heldout5_v6",
    "Held-out 4, policy v3 (default)": RES / "v2" / "heldout4_v3",
    "Held-out 4, policy v5 (candidate)": RES / "v2" / "heldout4_v5",
    "Held-out 3, policy v3 (default)": RES / "v2" / "heldout3_v3",
    "Held-out 3, policy v4 (candidate)": RES / "v2" / "heldout3_v4",
    "Held-out 2, policy v1 (before)": RES / "v2" / "heldout2_v1",
    "Held-out 2, policy v3 (default)": RES / "v2" / "heldout2_v3",
    "Fresh set, policy v2 (ceiling shown)": RES / "v2" / "fresh_v2",
    "Fresh set, policy v3 (ceiling enforced, not shown)": RES / "v2" / "fresh_v3",
    "Held-out, policy v1 (before)": RES / "v2" / "heldout_v1",
    "Held-out, policy v2": RES / "v2" / "heldout_v2",
    "Dev set, policy v1 (original run)": RES,
    "Dev set, policy v2": RES / "v2" / "dev_v2",
}


def load(path: Path) -> dict | None:
    f = path / "eval_summary.json"
    return json.loads(f.read_text(encoding="utf-8")) if f.exists() else None


def per_alert(path: Path) -> dict[str, dict]:
    out = {}
    for f in sorted((path / "runs").glob("*.json")):
        run = json.loads(f.read_text(encoding="utf-8"))
        out[run["alert_id"]] = run
    return out


def fmt(k: int, n: int) -> str:
    return f"{k}/{n} ({100 * k / n:.0f}%)" if n else "n/a"


def row(name: str, s: dict) -> str:
    w = s["with_critic"]
    lo, hi = w["severity_exact_ci"]
    tech = w["techniques_lenient"]
    c = s.get("cost", {})
    return (f"| {name} | {fmt(w['severity_exact'], w['n'])} ({lo:.0%}-{hi:.0%}) | {fmt(w['severity_within_one'], w['n'])} | "
            f"{fmt(w['escalation_correct'], w['n'])} | {w['missed_escalations']} / {w['false_escalations']} | "
            f"{w['mean_severity_distance']:.2f} | {tech['recall']:.2f} / {tech['precision']:.2f} | "
            f"{fmt(w['valid_claims'], w['claims'])} | {len(s.get('policy_clamped', []))} | "
            f"{c.get('mean_model_calls', 0):.1f} |")


def direction_counts(path: Path, labels: dict) -> tuple[int, int]:
    from triage_agents.schemas import SEVERITY_ORDER
    over = under = 0
    for aid, run in per_alert(path).items():
        rep = run.get("report") or {}
        if not rep:
            continue
        d = SEVERITY_ORDER.index(rep["severity"]) - SEVERITY_ORDER.index(labels[aid]["severity"])
        over += d > 0
        under += d < 0
    return over, under


def preregistered_section(labels: dict, n: int, cand: str, protected: tuple[str, ...],
                          never_below: tuple[str, ...] = (), conflict_exact: bool = False) -> list[str]:
    """A pre-registered held-out analysis, v3 vs a candidate (docs/design-decisions.md, entries 17
    to 19): subsets, paired comparison, flip-flops, and the decision rule for adopting it.
    `protected` = subsets where the candidate must not lower an alert v3 got right.
    `never_below` = subsets where the candidate must not rate any alert below its label (set 5:
    adversarial). `conflict_exact` = the candidate's exact matches on the conflict subset must be at
    least v3's (set 5)."""
    from triage_agents.evaluation import flip_flopped, sign_test_p
    from triage_agents.schemas import SEVERITY_ORDER

    runs = {v: per_alert(RES / "v2" / f"heldout{n}_{v}") for v in ("v3", cand)}
    if not all(runs.values()):
        return []
    folder = ROOT / "eval" / f"heldout{n}"
    present = {f.stem for f in (folder / "alerts").glob("*.json")}
    # An alert dropped after the no-model sweep (eval/heldoutN/dropped) is reported, not scored.
    dropped = sorted(f.stem for f in (folder / "dropped").glob("*.json")) if (folder / "dropped").exists() else []
    subsets = {name: [i for i in ids if i in present]
               for name, ids in json.loads((folder / "subsets.json").read_text()).items()}
    sev = lambda run: (run.get("report") or {}).get("severity") or "failed"
    right = lambda v, aid: aid in runs[v] and sev(runs[v][aid]) == labels[aid]["severity"]
    drafts = lambda v, aid: " > ".join(s or "?" for s in (runs[v].get(aid) or {}).get("draft_severities") or [])
    c = cand
    title = f"## Held-out {n}: the pre-registered analysis" + ("" if c == "v4" else f" (v3 vs {c})")
    lines = [title, "",
             f"| Alert | Subset | Label | v3 | {c} | v3 drafts | {c} drafts |", "|---|---|---|---|---|---|---|"]
    for name, ids in subsets.items():
        for aid in ids:
            cell = {v: sev(runs[v][aid]) if aid in runs[v] else "not run" for v in runs}
            lines.append(f"| {aid} | {name} | {labels[aid]['severity']} | {cell['v3']} | {cell[c]} | "
                         f"{drafts('v3', aid)} | {drafts(c, aid)} |")
    lines.append("")
    for name, ids in subsets.items():
        lines.append(f"- {name.capitalize()} subset exact: v3 {sum(right('v3', i) for i in ids)}/{len(ids)}, "
                     f"{c} {sum(right(c, i) for i in ids)}/{len(ids)}")
    both = sorted(set(runs["v3"]) & set(runs[c]))
    only = {v: [i for i in both if right(v, i) and not right(other, i)]
            for v, other in (("v3", c), (c, "v3"))}
    flips = {v: [i for i in both if flip_flopped(runs[v][i].get("draft_severities") or [])] for v in runs}
    lines += [f"- Paired on {len(both)} alerts: {c} alone right on {len(only[c])} "
              f"({', '.join(only[c]) or 'none'}), v3 alone right on {len(only['v3'])} "
              f"({', '.join(only['v3']) or 'none'}); sign test p = {sign_test_p(len(only[c]), len(only['v3'])):.2f}",
              f"- Severity flip-flops: v3 {len(flips['v3'])} ({', '.join(flips['v3']) or 'none'}), "
              f"{c} {len(flips[c])} ({', '.join(flips[c]) or 'none'})"]
    if c in ("v5", "v6"):
        # finalize had to set the level from HX-1: the rule held, but the writer and Critic didn't follow it.
        forced = [i for i in both if any("history check (HX-1)" in note
                                         for note in (runs[c][i].get("report") or {}).get("policy_notes") or [])]
        ruled = [i for i in both if (runs[c][i].get("history_ruling") or {}).get("severity")]
        lines += [f"- History check set a level on {len(ruled)} alerts ({', '.join(ruled) or 'none'}); "
                  f"`finalize` had to apply it on {len(forced)} ({', '.join(forced) or 'none'})"]
    if c == "v6":
        # Reported, not part of the rule (entry 19): how often the static-tool gate blocked a ruling.
        gated = [i for i in both if "file analysis is incomplete" in
                 ((runs[c][i].get("history_ruling") or {}).get("summary") or "")]
        lines += [f"- Static-tool gate blocked a ruling on {len(gated)} alerts ({', '.join(gated) or 'none'})"]

    s3, sc = (load(RES / "v2" / f"heldout{n}_{v}")["with_critic"] for v in ("v3", c))
    below = lambda aid: SEVERITY_ORDER.index(sev(runs[c][aid])) < SEVERITY_ORDER.index(labels[aid]["severity"]) \
        if sev(runs[c][aid]) in SEVERITY_ORDER else True
    guarded = [i for name in protected for i in subsets.get(name, [])]
    lowered = [i for i in guarded if right("v3", i) and i in runs[c] and below(i)]
    which = " or ".join(protected)
    checks = [(f"missed escalations {c} <= v3 ({sc['missed_escalations']} vs {s3['missed_escalations']})",
               sc["missed_escalations"] <= s3["missed_escalations"]),
              (f"exact {c} >= v3 ({sc['severity_exact']} vs {s3['severity_exact']})",
               sc["severity_exact"] >= s3["severity_exact"]),
              (f"no {which} alert that v3 got right is rated below its label by {c} ({', '.join(lowered) or 'none'})",
               not lowered)]
    for name in never_below:
        under = [i for i in subsets.get(name, []) if i in runs[c] and below(i)]
        checks.append((f"no {name} alert is rated below its label by {c} ({', '.join(under) or 'none'})", not under))
    if conflict_exact:
        ids = subsets.get("conflict", [])
        k3, kc = (sum(right(v, i) for i in ids) for v in ("v3", c))
        checks.append((f"conflict subset exact {c} >= v3 ({kc} vs {k3} of {len(ids)})", kc >= k3))
    labels_in = [a for a in labels if a.startswith(f"HOLD{n}-") and a in present]
    complete = len(both) == len(labels_in) == s3["n"] == sc["n"]
    # Entry 18 pre-run amendment: the audit found design holes, so a v5 pass no longer changes the default.
    passed = ("v5 passes the original rule, but v3 stays the default (pre-run amendment, entry 18)"
              if c == "v5" else f"{c} becomes the default")
    verdict = (passed if all(ok for _, ok in checks) else "v3 stays the default") \
        if complete else f"incomplete: {len(both)} of {len(labels_in)} alerts have both runs"
    if dropped:
        lines += [f"- Dropped after the no-model sweep, before any run: {', '.join(dropped)} "
                  f"(see eval/heldout{n}/sweep.md); scored on {len(present)} alerts"]
    lines += ["", "**Decision rule (written before the runs):**",
              *(f"- [{'pass' if ok else 'FAIL'}] {text}" for text, ok in checks),
              f"- Outcome: **{verdict}**.", ""]
    return lines


def main() -> None:
    labels = {**json.loads((ROOT / "eval" / "labels.json").read_text()),
              **json.loads((ROOT / "eval" / "heldout" / "labels.json").read_text()),
              **json.loads((ROOT / "eval" / "fresh" / "labels.json").read_text()),
              **json.loads((ROOT / "eval" / "heldout2" / "labels.json").read_text()),
              **json.loads((ROOT / "eval" / "heldout3" / "labels.json").read_text()),
              **json.loads((ROOT / "eval" / "heldout4" / "labels.json").read_text()),
              **json.loads((ROOT / "eval" / "heldout5" / "labels.json").read_text())}
    lines = ["# Severity policy: v1 to v6", "",
             "Seven sets, in order of how independent they are: **held-out set 5** (23 scored alerts, created by "
             "an agent that never saw v6's code, labeled, checked by a second blind labeler and given a five-part "
             "decision rule before v3 or v6 ran: the test of v6, including 7 adversarial alerts built from the "
             "audits' tricks), **held-out set 4** (20 alerts, created after the "
             "candidate v5 was frozen, labeled, checked by a second blind labeler and given a decision rule before v3 "
             "or v5 ran: the test of v5), **held-out set 3** (20 alerts, created after the "
             "candidate v4 was written, labeled and given a decision rule before v3 or v4 ran: the test of v4), "
             "**held-out set 2** (20 alerts, created after v3 became "
             "the default and labeled before v1 or v3 ran: the cleanest test of v1 vs v3), the **fresh set** (9 alerts, created "
             "after v3: the clean test of v2 vs v3), the **held-out set** (14 alerts, created after v2: clean for v1 vs "
             "v2, but its errors helped motivate v3), and the **dev set** (the original 15, used to diagnose the "
             "problem).", "",
             "Policy v2 (`triage_agents/severity_policy.py`): severity reflects impact and attack progression; a past "
             "confirmed incident raises confidence, not severity. Tools tag evidence with behavior categories, code "
             "computes the highest severity the evidence allows, the checker forces a revision above it, and "
             "`finalize` clamps as a last resort.", "",
             "| Run | Severity exact (95% CI) | Within one | Escalation correct | Missed / false escalations | "
             "Mean severity error | ATT&CK recall / precision | Claims grounded | Clamped | Calls/alert |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    directions = []
    for name, path in RUNS.items():
        s = load(path)
        if s is None:
            lines.append(f"| {name} | (not run) |||||||||")
            continue
        lines.append(row(name, s))
        over, under = direction_counts(path, labels)
        directions.append(f"- {name}: {over} too severe, {under} too lenient")
    lines += ["", "**Direction of severity errors:**", *directions, "",
              *preregistered_section(labels, 5, "v6", ("control", "partial"), never_below=("adversarial",),
                                     conflict_exact=True),
              *preregistered_section(labels, 4, "v5", ("control", "partial")),
              *preregistered_section(labels, 3, "v4", ("control",)),
              "**How to read this.** Each set was labeled under the written policy before the versions it compares "
              "ran on it. Because the labels follow the policy, the code-computed ceiling equals the label on most "
              "malicious alerts; the benign and low alerts test whether the model chooses a level *below* the "
              "ceiling, which is where showing the ceiling (v2) caused anchoring. Small n: treat differences of one "
              "or two alerts as directional.", "",
              "## What we concluded", "",
              "- **v6 failed the pre-registered rule on one alert, so v3 stays the default** (held-out set 5). On "
              "everything else v6 was clearly better: 22/23 exact vs 20/23, 0 missed escalations vs 3, mean "
              "severity error 0.04 vs 0.35 levels, and all 7 adversarial alerts right (v3: 5). Paired by alert, v6 "
              "alone was right on 3 and v3 alone on 1 (p = 0.62). The failing condition: control alert HOLD5-05 "
              "(DNS tunneling, label high) ended medium under v6.",
              "- **v3's three misses were the audits' tricks, all rated low.** HOLD5-03: a host's authorized "
              "red-team alert (a different destination) excused a new beacon. HOLD5-16 (critical): one past false "
              "positive explained the beacon and another past alert the discovery commands, and together they "
              "cleared it. HOLD5-09 (partial, critical): an authorized red-team beacon excused the event-log "
              "clearing that followed. v6's code ruling refused all three, and v6 ended at the label each time.",
              "- **v6's remaining weakness is the Critic on DNS tunneling, not the history code.** On HOLD5-05 "
              "the first draft was right (high); the Critic called the tunneling lookups DGA-like (medium) and the "
              "writer complied. On HOLD5-12 (conflict, label low) v6 ended right for the wrong reason: the code made "
              "no ruling (the failed-lookup burst needs exact names, a risk written down before the run), and the "
              "Critic talked the level down from high by calling the lookups weak signals, not by citing the "
              "authorization. Its last request was to raise it again, but the rounds ran out. The policy's high line "
              "is the same in v3 and v6. Since the second audit, v6 hides the Supervisor's preliminary severity from "
              "the writer and Critic, which may have removed the anchor that kept v3 at high. That is a hypothesis.",
              "- **The history code did its job.** It set a level on 4 alerts (HOLD5-06, -10, -11, -17), each "
              "matching its label, and refused every adversarial alert; `finalize` never had to force a level. "
              "HOLD5-18 (authorized regsvr32, label low) got no ruling because the tools don't flag regsvr32 from "
              "a public folder; v6 ended right only through the ceiling clamp. HOLD5-23 was dropped after the "
              "sweep because the discovery rule misses `net view`.",
              "- **v5 passed the pre-registered rule, but v3 stays the default** (held-out set 4). v5 got 19/20 exact, "
              "v3 18/20; both had 0 missed and 0 false escalations, and v5 rated no control or partial alert below its "
              "label. The only difference is HOLD4-01, an authorized red-team beacon: v3 found the authorization but "
              "went one level too low (informational instead of \"low, verify\"); v5's code ruling said low. Paired by "
              "alert that is 1 win to 0 (p = 1.00): directional only. Before the runs, a blind code audit showed the "
              "v5 rules can be gamed (a decoy lookup of a domain once closed as a false positive forces informational; "
              "one past false positive on a host clears that behavior there for good; a confirmed incident filed under "
              "other techniques doesn't block). A dated amendment (design-decisions entry 18) says a pass does not "
              "make v5 the default; the holes get fixed in a successor tested on a new set.",
              "- **The code ruling was followed end to end.** The history check made a ruling on exactly the 6 conflict "
              "alerts and on nothing else. The writer and Critic followed it every time: `finalize` never had to force "
              "a level. Conflict subset: v5 6/6, v3 5/6. This is the part a successor keeps.",
              "- **Old prompt text still fights the code.** HOLD4-12 (control: only the file name matches an "
              "authorized tool) ended right, high, but v5's Critic first asked for low, citing the file-name match and "
              "the policy sentence that authorized activity for the same behavior is low, although HX-1 said a file "
              "name alone does not count. The writer complied; next round both the code checker and the Critic "
              "flagged the low draft, and it went back to high. The policy text still describes the history rule the "
              "code now owns, and should stop doing so.",
              "- **Both versions missed HOLD4-10 the same way** (rclone copying a legal share to cloud storage, labeled "
              "critical, rated high). v5 replays v3's specialist calls from the cache, so they saw the same evidence. "
              "Same lesson as HOLD2-04: the code ceiling caps severity but never raises it.",
              "- **What set 4 does not show.** A no-model sweep before the runs found the code ruling matches all 6 "
              "conflict labels if the specialists gather the expected evidence, so the set tests that the live "
              "pipeline produces that evidence and obeys the ruling. It contains none of the audit's tricks, so a "
              "clean result says nothing about how easily the rules can be gamed.",
              "- **v4 was not adopted; v3 stays the default** (held-out set 3, labels and decision rule committed "
              "before either ran). v3 got 18/20 exact with 0 missed escalations; v4 got 17/20 with 1 missed escalation "
              "(control HOLD3-10, labeled high, rated informational). All three pre-registered conditions failed. "
              "Paired by alert, v4 alone was right on 1 alert and v3 alone on 2 (p = 1.00).",
              "- **Why v4 failed, in the Critic's own words.** (1) *Over-applied precedence:* HOLD3-10 matched a past "
              "false positive by file name only (another host, and that alert was about a high-entropy section, not "
              "Defender tampering). The Critic called it \"the same behavior\" and asked for informational, which is "
              "the mistake the control alerts were built to catch. (2) *Label confusion:* the sentence \"a past "
              "true_positive never lowers severity\" collided with the verdict name `benign_true_positive`. The "
              "Critic cited it to raise authorized activity (HOLD3-14 to critical, HOLD3-16 to high) and, on "
              "HOLD3-09, read a past true_positive as a reason to lower. (3) *Checker contradiction on host-only "
              "matches:* the strong-signal check is waived only for evidence tagged with benign history, and "
              "host-history matches are not tagged. On HOLD3-14 and HOLD3-16 v4's first draft was right (low), the "
              "checker flagged it, and the Critic followed the checker. The alerts whose authorization matched by "
              "indicator (HOLD3-13, HOLD3-15) were right under both versions.",
              "- **Round memory traded oscillation for lock-in.** Flip-flops fell from 2 to 1, but on HOLD3-14 the v4 "
              "Critic approved the critical it had asked for, where v3's Critic reversed itself and ended right. "
              "Consistency is not correctness: memory makes a first-round mistake stick.",
              "- **v3 held up, with a caveat.** 18/20 exact, 0 missed escalations, 1 false escalation (HOLD3-16, high "
              "from the first draft) and 1 one-level-lenient (HOLD3-01). But HOLD3-10 and HOLD3-14 were right partly "
              "because the loop ran out of rounds: in both, v3's last Critic request asked for the wrong level. The "
              "next fix is in code, not wording: tag host-history matches, and count a history match as the same "
              "behavior only when the past alert's categories overlap the new evidence. That needs its own new set "
              "(done as v5: see the first points).",
              "- **On 20 unseen alerts, v3 beat v1** (held-out set 2, labels committed before either ran): exact "
              "severity 13/20 -> 17/20, false escalations 3 -> 1, mean severity error 0.45 -> 0.20 levels, errors that "
              "were too severe 6 -> 1. Paired by alert, v3 was right where v1 was wrong on 5 alerts and the reverse on "
              "1 (sign test p = 0.22: consistent with the earlier sets, not significant on its own). v1 again "
              "over-escalated both alerts that matched a past confirmed incident (HOLD2-09, HOLD2-11 -> critical) and "
              "rated an authorized lab LSASS dump critical (HOLD2-16); v3 got all three right.",
              "- **v3's three misses on that set:** HOLD2-04 (C2 plus discovery) rated high, not critical: the code "
              "ceiling allowed critical, but the ceiling is a maximum, so nothing pushes severity up. HOLD2-12: the "
              "first draft was right (medium) and the Critic talked it down to low. HOLD2-17 (an authorized red-team "
              "beacon) ended at high: see the next point. HOLD2-14 was right only because `finalize` clamped high -> "
              "medium; without the clamp v3 would have scored 16/20.",
              "- **HOLD2-17 exposed two loop bugs.** (1) A checker rule (\"strong signal but severity <= low: explain "
              "or raise it\") contradicted the policy's authorized-activity rule, so when the Critic lowered the report "
              "to low, the checker pushed it back up. Fixed after this run (commit 677ad69); the held-out numbers above "
              "are from before the fix. (2) Re-running HOLD2-17 with the fix (`posthoc_checkerfix`, a demonstration, "
              "not a measurement) still ended at high: the Critic flip-flops. Shown \"high\" it cites the "
              "authorization; shown \"low\" it cites the beacon. The policy text lists both rules without saying which "
              "wins, and the Critic doesn't see its own previous requests. Policy v4 added both (a precedence line and "
              "round memory) and lost to v3 on held-out set 3: see the v4 points above.",
              "- **v1's over-escalation came from the rubric**, not randomness: it said a past confirmed incident "
              "plus strong signals means critical. v2/v3 say severity is impact; history raises confidence.",
              "- **v2 fixed over-escalation of malicious alerts** (dev exact 6/15 -> 10/15; held-out 12/14 -> 13/14; "
              "no missed escalations anywhere).",
              "- **Showing the ceiling anchored the model.** On benign alerts the writer chose the stated maximum: "
              "EVAL-12 informational -> medium, HOLD-09 low -> medium, FRESH-01 informational -> high (three false "
              "escalations). v3, which enforces the same ceiling without showing it, had none of these.",
              "- **v3 is the default.** On the fresh set it made one fewer false escalation than v2 (1 vs 2) and had "
              "lower mean severity error (0.56 vs 0.67), with one fewer exact match (6 vs 7). With n = 9 that is "
              "directional; it was chosen because a false escalation costs analyst time while a one-level-lenient "
              "non-escalated alert does not. One v3 alert (FRESH-06) needed the code clamp after the writer kept an "
              "over-ceiling severity through both revisions.",
              "- **Remaining disagreement:** FRESH-03 (authorized red-team activity) was escalated by both versions. "
              "The model found the past authorization and recommended confirming the exercise is still running, "
              "which is a defensible call; the label assumed history settles it. The policy was then amended (authorized activity -> low, verify); the fresh-set labels keep the wording they were made with.", "",
              "Per-run details: `results/v2/<run>/summary.md`; raw runs and agent timelines alongside."]
    out = RES / "v2" / "README.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
