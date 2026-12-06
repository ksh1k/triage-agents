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
alternates between them (design log entry 16). Adding a precedence sentence (v4, below)
did not fix it on new alerts, so the gap is still open in v3.

## Candidate v4: precedence and Critic round memory

v4 (`TRIAGE_SEVERITY_POLICY=v4`) is v3 plus a paragraph that settles the gap above,
shown to the writer and the Critic:

> When behavior and history point different ways, history for the SAME behavior
> decides: authorized activity (benign_true_positive) is low, and a past false_positive
> is informational, even if that behavior alone would be high or critical. Same behavior
> means the past alert showed this kind of activity and either shares an indicator
> (file, hash, IP or domain) or was on the same host. History covers only the behavior
> it describes: a strong behavior the past alert did not show is new evidence. A past
> true_positive never lowers severity.

The full text is `SEVERITY_PRECEDENCE` in `triage_agents/severity_policy.py`. From the
second review on, the Critic also sees its own earlier reviews and must stay consistent
with them, unless it names the evidence that shows it was wrong. The code ceiling, checker
and clamp are the same as v3.

**Result: not adopted.** On held-out set 3 (`eval/heldout3`, 20 alerts with labels and a
decision rule committed before the runs), v4 scored 17/20 exact vs v3's 18/20, and it
rated a control alert informational that should have been high (one missed escalation).
It failed all three conditions of the rule, so v3 stays the default. The Critic's recorded
requests show why (design log entry 17):
- it called a file-name-only match "the same behavior";
- it confused "a past true_positive never lowers severity" with `benign_true_positive`;
- the checker still flags authorized activity matched only by host history, because those
  matches aren't tagged, and the Critic sided with the checker.

The lesson is to move "same behavior" into code instead of adding more prompt text.
`TRIAGE_SEVERITY_POLICY=v4` stays available so the result can be reproduced.

## Candidate v5: history decided in code

v5 (`TRIAGE_SEVERITY_POLICY=v5`) is v3 plus a history check written in plain Python
([triage_agents/history_check.py](../triage_agents/history_check.py)). The model no longer
decides whether a past alert is "the same behavior"; code does, with these rules:

1. **Which past alerts count.** Past alerts that share a file hash, an external IP address
   or a domain with this alert (a queried name under a past alert's domain counts too, since
   DNS tunneling uses random subdomains), or that were on the same host. **A file name alone
   never counts:** an attacker chooses file names, so a matching name would let malware
   borrow an authorized tool's history.
2. **Same behavior.** A counted past alert shows the same behavior when its ATT&CK techniques
   cover at least one of this alert's suspicious behaviors (medium level or above in the table
   above). A behavior is a category, not a single command or technique: "discovery commands"
   is one behavior whether the commands were `whoami` or `systeminfo`. The code also treats
   remote execution through WMI as a high-level behavior; the table above doesn't list it.
3. **Confirmed incidents never lower severity.** If any same-behavior past alert was confirmed
   malicious (`true_positive`), history does not lower the level.
4. **History decides only when it explains everything.** If the authorized
   (`benign_true_positive`) and false-alarm (`false_positive`) past alerts together cover
   **every** suspicious behavior in this alert, the level is **low** if any of them was
   authorized activity (still confirm the authorization is current), otherwise
   **informational**. If any suspicious behavior is left unexplained, it is new evidence: history
   does not lower the level, and severity comes from the behavior evidence as in the table.

The result is recorded as evidence `HX-1`, so the report can cite it. The report checker
flags a draft whose severity differs from the level history set, and `finalize` sets that
level as a last resort with a visible note. Only `HX-1` can excuse a low level for strong
behavior: a history tag from a file-name match no longer does. The writer and Critic prompts
add one paragraph (`HISTORY_IN_CODE`) that spells out the verdict names (`true_positive` =
confirmed malicious, `benign_true_positive` = authorized, `false_positive` = false alarm) and
says HX-1 alone decides. There is no Critic round memory in v5.

**Status: candidate, not adopted.** On held-out set 4 (`eval/heldout4`, 20 alerts built
after v5 was frozen, labels and decision rule committed before either policy ran) v5
passed the pre-registered rule: 19/20 exact vs v3's 18/20, no missed escalations, no
control or partial alert lowered, and the writer and Critic followed HX-1 on every
alert. But an audit before the run found that the rules can be gamed:
- a decoy lookup of a past false-positive domain;
- host-only history;
- confirmed incidents that block only when their techniques overlap.

A pre-run amendment (design log entry 18) keeps v3 as the default until a successor fixes
these and passes a new held-out set.

## Candidate v6: history tied to the behavior it explains

v6 (`TRIAGE_SEVERITY_POLICY=v6`) keeps v5's enforcement (evidence HX-1, the checker, `finalize`)
and replaces its matching rules (`triage_agents/history_check_v6.py`):

1. **Every suspicious behavior has a subject.** Code recomputes the network and process
   detections from the alert:
   - a beacon or upload is about its destination: always the IP, and the domain only if the
     alert's own DNS answers resolve it to that IP;
   - a DNS anomaly is about the name that was looked up (plus its parent domain for tunneling and
     DGA), whether or not it got an answer;
   - a burst of failed lookups needs one past alert listing every failed name exactly (no parent
     domains);
   - a process detection is about the host; the file hash only if the process is the file; and,
     for network-type rules only (download cradles, remote scripts), what that same process
     contacted;
   - a file behavior is about the file hash.
2. **History counts only through that subject**, for the same behavior. Parent domains count only
   for DNS tunneling and DGA, never a shared suffix such as `github.io`.
3. **Host history is limited:** it explains only process behavior, only authorized activity, and
   only within 90 days. A past alert closed after this alert never counts.
4. **A confirmed incident blocks lowering** if it shares any hash, IP or domain, whatever its
   techniques, or if it was on the same host with any of the alert's behaviors, whatever its date.
5. **One past alert must explain everything.** Then low for authorized activity (confirm it's still
   current), informational for a false positive.
6. **No ruling on a file alert** unless every required static tool ran.

The writer and Critic get a policy text without the history clauses in the low and informational
lines. They see HX-1 but not the raw past-alert lookups. With no ruling, the checker asks once, on
the first draft, for a reason when it is low on evidence the code rates high or critical; nothing
is forced.

**Residual risk (accepted):**
- An attacker who really uses a destination that was closed as a false positive.
- Process-only behavior on a host with authorized activity for it in the last 90 days. This ends
  at "low, confirm", never informational.

**Status: candidate, not adopted.** Chosen from an options round, then hardened after a second
blind audit (design log entry 19). On held-out set 5 it beat v3 (22 vs 20 exact of 23, 0 vs 3
missed escalations, all 7 adversarial alerts right) but failed one of the five pre-registered
conditions: on control alert HOLD5-05 its Critic argued DNS tunneling down to medium. v3 stays
the default.
