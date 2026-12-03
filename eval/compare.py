"""Compare severity policies v1, v2 and v3: writes results/v2/README.md from the saved eval summaries.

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


def main() -> None:
    labels = {**json.loads((ROOT / "eval" / "labels.json").read_text()),
              **json.loads((ROOT / "eval" / "heldout" / "labels.json").read_text()),
              **json.loads((ROOT / "eval" / "fresh" / "labels.json").read_text()),
              **json.loads((ROOT / "eval" / "heldout2" / "labels.json").read_text())}
    lines = ["# Severity policy: v1 vs v2 vs v3", "",
             "Four sets, in order of how independent they are: **held-out set 2** (20 alerts, created after v3 became "
             "the default and labeled before v1 or v3 ran: the cleanest test), the **fresh set** (9 alerts, created "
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
              "**How to read this.** Each set was labeled under the written policy before the versions it compares "
              "ran on it. Because the labels follow the policy, the code-computed ceiling equals the label on most "
              "malicious alerts; the benign and low alerts test whether the model chooses a level *below* the "
              "ceiling, which is where showing the ceiling (v2) caused anchoring. Small n: treat differences of one "
              "or two alerts as directional.", "",
              "## What we concluded", "",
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
              "wins, and the Critic doesn't see its own previous requests. Not fixed yet: it needs a precedence line "
              "in the policy and round memory for the Critic, measured on new alerts.",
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
