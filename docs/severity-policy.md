# Severity policy (v2 text, enforced as v3)

**Severity reflects impact and how far an attack has progressed. A match with a past
confirmed incident raises *confidence*, not severity.**

The source of truth is [triage_agents/severity_policy.py](../triage_agents/severity_policy.py).
This page explains it.

## Levels

| Level | Evidence required (any of) |
|---|---|
| **critical** | Credential theft (e.g. LSASS dumping), shadow-copy or backup deletion, event-log clearing, data exfiltration, or C2 beaconing combined with discovery commands (hands-on activity) |
| **high** | C2 beaconing, process injection, a LOLBin running code from a user-writable folder or a remote script, a document launching a shell, a payload downloaded then executed or decoded, persistence for an untrusted binary, masquerading as a system binary, DNS tunneling, disabling security tools |
| **medium** | Suspicious but no strong behavior: DGA-like lookups, obfuscated/encoded commands, text aimed at AI analysts, packing, discovery commands on their own |
| **low** | Weak signals only: unsigned file, dynamic API resolution, indicator-like strings. Also activity that matches a past *authorized* exercise or admin task for the same behavior: still confirm the authorization is current |
| **informational** | Benign: a past false positive for the same behavior, or a signed system file, with no strong new evidence |

## How it's enforced

1. **Tools tag evidence.** Each tool tags its evidence with behavior categories taken from
   its *structured* detections (rule IDs, beacon verdicts, import combinations, section
   anomalies), never from LLM text. For example, `lsass_dump` → `credential_theft`, and a
   `likely_beacon` verdict → `c2_beacon`. The tags stay out of what the model sees.
2. **Code computes the ceiling.** `severity_ceiling()` turns the categories into the highest
   severity the evidence allows, with a reason. History tags (past true or false positives)
   are context only. They never raise the ceiling.
3. **The checker enforces it.** It flags any draft above the ceiling, which forces a
   revision. The revision request names the ceiling, so the writer learns the limit only
   when it has exceeded it.
4. **`finalize` clamps as a last resort.** If a draft is still above the ceiling after the
   revision rounds, code lowers it and records a visible `policy_notes` entry.

**The ceiling is not shown up front (v3, the default).** Version v2 stated the ceiling in
the writer's and Critic's requests ("a maximum, not a target"). On benign alerts the model
anchored to it: EVAL-12 went from informational to medium, HOLD-09 from low to medium, and
FRESH-01 from informational to high. v3 enforces exactly the same ceiling but keeps it out
of the requests unless a draft exceeds it.

**Authorized activity is low, not informational** (amended 2026-12-03). FRESH-03, an
authorized red-team action, was escalated by both v2 and v3: the model found the past
authorization but would not close the alert without confirming the exercise was still
running. That is what a careful analyst does, so the policy now says the same thing: a
match with past authorized activity is **low** with a "verify the authorization" step.
Results in `results/v2/` before the `heldout2` set used the earlier wording.

`TRIAGE_SEVERITY_POLICY` selects the version:
- `v3` is the default.
- `v2` shows the ceiling up front.
- `v1` restores the original rubric and prompts byte-for-byte, for before/after measurement.

## Why v2 exists

The first 15-alert eval found that 8 of 9 severity misses were one level too severe. In 5
of the 6 "high rated as critical" cases, the report cited a past confirmed incident. The v1
rubric said "several strong signals *together with a past true-positive match* → critical",
so the model was following the rubric. The rubric and the eval labels encoded different
policies. v2 makes the policy explicit and enforceable, and v3 removes the anchoring.
Both were measured on sets created after each change and labeled before it ran:
[results/v2/README.md](../results/v2/README.md). On the largest of these, 20 alerts built
after v3 was chosen, v3 scored 17/20 exact vs v1's 13/20, with 1 false escalation vs 3.

**Known gap:** the policy lists "C2 beaconing → high" and "authorized activity → low"
without saying which wins when both apply. On authorized red-team alerts the Critic
alternates between them (design log entry 16). The intended rule is that history of
authorized activity for the same behavior decides the level. That sentence will be
added together with a measurement on new alerts.
