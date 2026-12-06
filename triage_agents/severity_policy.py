"""Severity policy v2: what each severity level means, written down and enforced in code.

Why this exists. The 15-alert eval (results/summary.md) found that 8 of 9 severity misses
were one level too severe. 5 of the 6 "high rated critical" cases cited a past confirmed
incident, and the v1 rubric said "several strong signals *together with a past
true-positive match* -> critical". The model was following the rubric; the rubric and the
labels encoded different policies. v2 fixes the policy itself:

    Severity reflects impact and how far the attack has progressed.
    A match with a past confirmed incident raises CONFIDENCE, not severity.

How it's enforced:
1. Tools tag each piece of evidence with behavior categories (e.g. "c2_beacon",
   "credential_theft") from their structured detections, not from LLM text.
2. `severity_ceiling()` maps the categories seen to the highest severity the evidence allows.
3. The report checker flags a draft above the ceiling (forcing a revision), and
   `finalize` clamps as a last resort, recording a policy note in the report.

v1 stays available (TRIAGE_SEVERITY_POLICY=v1) so the eval can measure old vs new on the
same alerts.
"""

from __future__ import annotations

import os

from .schemas import SEVERITY_ORDER

# ---------------------------------------------------------------- the policy text (writer + Critic)

# No curly braces: ADK treats {word} in instructions as session-state placeholders.
SEVERITY_POLICY_V2 = """Severity policy (pick the level the evidence supports; never higher than the
automated checks allow). Severity measures impact and how far the attack has progressed. A match
with a past confirmed incident raises CONFIDENCE, not severity.
- critical: impact or hands-on attacker activity shown by evidence: credential theft (for example
  LSASS dumping), deleting shadow copies or clearing event logs (ransomware precursors), data
  exfiltration, or command-and-control beaconing combined with discovery commands.
- high: strong malicious behavior that needs containment but no impact yet: command-and-control
  beaconing, process injection, a LOLBin running code from a user-writable folder or a remote
  script, a document launching a shell, a payload that is downloaded and then executed or decoded,
  persistence for an untrusted binary, a fake system binary, DNS tunneling, or disabling security
  tools.
- medium: suspicious without a strong behavior: DGA-like lookups alone, obfuscated or encoded
  commands alone, text that tries to instruct AI analysts, packing alone, or discovery commands
  alone.
- low: weak signals only, such as an unsigned file, dynamic API resolution, or indicator-like strings;
  or activity that matches a past AUTHORIZED exercise or admin task (benign_true_positive) for the
  same behavior: still recommend confirming that the authorization is current.
- informational: benign activity: a past false_positive for the same behavior, or a signed system
  file, with no strong new evidence."""
# Amended 2026-12-03 (user decision after FRESH-03): authorized activity -> low, verify; it was
# informational before. Results in results/v2/ were produced with the earlier wording.

# v4 adds a precedence rule. HOLD2-17 (held-out set 2) showed the Critic alternating between the
# authorized-activity line and the beaconing line above, because nothing said which one wins.
SEVERITY_PRECEDENCE = """
When behavior and history point different ways, history for the SAME behavior decides: activity
that matches a past authorized exercise or admin task (benign_true_positive) is low, and a past
false_positive is informational, even if that behavior alone (for example command-and-control
beaconing or LSASS access) would be high or critical. Same behavior means the past alert showed
this kind of activity and either shares an indicator with this one (file, hash, IP or domain) or
was on the same host. History covers only the behavior it describes: a strong behavior the past
alert did not show is new evidence, judged by the levels above. A past true_positive never lowers
severity."""
SEVERITY_POLICY_V4 = SEVERITY_POLICY_V2 + SEVERITY_PRECEDENCE

# v5 keeps the v3 policy text but moves "does history cover this behavior?" into code
# (history_check.py). v4 left that judgment to the model and lost on held-out set 3: it counted a
# file-name-only match as the same behavior and read benign_true_positive as true_positive.
HISTORY_IN_CODE = """
Past alert verdicts in the evidence mean: true_positive = confirmed malicious; benign_true_positive
= real but authorized activity (for example a red-team exercise or admin work), not malicious;
false_positive = the alert was wrong. The HX-1 evidence is a history check computed by code from
the past-alert database. It alone decides whether history changes severity. If it names a level,
use exactly that level and cite HX-1. If it says history does not lower severity, judge the level
from the behavior evidence only, even if other evidence mentions past authorized activity or false
positives (for example a match on a file name alone)."""

# v6 keeps the enforcement path of v5 but ties history to the behavior it explains
# (history_check_v6.py). Its policy text drops the two history clauses from the low and
# informational lines: on held-out set 4 the v5 Critic quoted "matches a past AUTHORIZED exercise"
# to argue for low on a file-name-only match, against HX-1. Code now owns that rule alone.
SEVERITY_POLICY_V6 = SEVERITY_POLICY_V2.replace(
    """- low: weak signals only, such as an unsigned file, dynamic API resolution, or indicator-like strings;
  or activity that matches a past AUTHORIZED exercise or admin task (benign_true_positive) for the
  same behavior: still recommend confirming that the authorization is current.
- informational: benign activity: a past false_positive for the same behavior, or a signed system
  file, with no strong new evidence.""",
    """- low: weak signals only, such as an unsigned file, dynamic API resolution, or indicator-like strings.
- informational: benign activity, such as a signed system file, with no strong new evidence.""")
assert SEVERITY_POLICY_V6 != SEVERITY_POLICY_V2
HISTORY_IN_CODE_V6 = """
Past alerts are checked by code, not by you. The HX-1 evidence is that check, computed from the
past-alert database. It alone decides whether history changes severity. If it names a level, use
exactly that level, cite HX-1, and for authorized activity recommend confirming that the
authorization is still current. If it says history does not change or lower the severity, judge the
level from the behavior evidence only. A past confirmed incident raises confidence, not severity."""


POLICY_VERSIONS = {"v1", "v2", "v3", "v4", "v5", "v6"}
DEFAULT_POLICY = "v3"  # chosen 2026-12-03 from the fresh-set comparison (results/v2/README.md)


def policy_version() -> str:
    """Which severity policy is active (TRIAGE_SEVERITY_POLICY):

    - v1: the original rubric and prompts, byte-for-byte (for before/after comparison).
    - v2: written policy + ceiling, with the ceiling SHOWN to the writer and Critic.
    - v3: same policy and enforcement, but the ceiling is NOT shown. Measured on 2026-12-03:
      showing it anchored the writer on benign alerts (EVAL-12 informational -> medium,
      HOLD-09 low -> medium), so v3 only mentions it when a draft exceeds it.
    - v4: v3 plus a precedence rule (history for the same behavior decides) and Critic round
      memory (the Critic sees its own earlier requests). Fixes the HOLD2-17 flip-flop; measured
      against v3 on held-out set 3: rejected (results/v2/README.md).
    - v5: v3 plus a history check in code (history_check.py): code decides whether a past
      authorized or false-positive alert covers this alert's behavior, and the checker and
      finalize enforce the level. No round memory. Measured against v3 on held-out set 4: passed,
      but not adopted (a pre-run audit showed the rules can be gamed).
    - v6: v5's enforcement with history tied to the behavior it explains (history_check_v6.py):
      per-detection subjects, confirmed-incident veto, recent authorized host history only, one
      past alert must explain everything; history clauses removed from the policy text and
      history evidence hidden from the writer and Critic; a soft checker backstop when HX-1 makes
      no ruling. Measured against v3 on held-out set 5.
    """
    value = os.environ.get("TRIAGE_SEVERITY_POLICY", DEFAULT_POLICY).strip().lower()
    return value if value in POLICY_VERSIONS else DEFAULT_POLICY


def enforces_ceiling(version: str | None = None) -> bool:
    return (version or policy_version()) in {"v2", "v3", "v4", "v5", "v6"}


def shows_ceiling(version: str | None = None) -> bool:
    return (version or policy_version()) == "v2"


def has_round_memory(version: str | None = None) -> bool:
    """v4: the Critic sees its own earlier review requests, so it can't silently reverse itself."""
    return (version or policy_version()) == "v4"


def decides_history_in_code(version: str | None = None) -> bool:
    """v5 and v6: code, not the model, decides whether past alerts change severity."""
    return (version or policy_version()) in {"v5", "v6"}


def binds_history(version: str | None = None) -> bool:
    """v6: history explains a behavior only through that behavior's own subject (history_check_v6.py);
    the writer and Critic see HX-1 but not the raw history evidence; soft checker backstop."""
    return (version or policy_version()) == "v6"


# ---------------------------------------------------------------- detections -> categories

# Process-log rule IDs (analysis/logs.py) -> behavior category.
RULE_CATEGORY = {
    "lsass_dump": "credential_theft",
    "shadow_copy_deletion": "inhibit_recovery",
    "event_log_clearing": "log_clearing",
    "defender_tamper": "defense_tamper",
    "office_spawns_shell": "malicious_document",
    "browser_spawns_shell": "suspicious_child_process",
    "script_host_spawns_powershell": "suspicious_child_process",
    "wmi_spawns_shell": "remote_execution",
    "rundll32_user_path": "lolbin_execution",
    "rundll32_script": "lolbin_execution",
    "regsvr32_remote_scriptlet": "lolbin_execution",
    "mshta_remote": "lolbin_execution",
    "download_cradle": "payload_download",
    "certutil_download": "payload_download",
    "bitsadmin_transfer": "payload_download",
    "certutil_decode": "obfuscation",
    "ps_encoded_command": "obfuscation",
    "ps_hidden_window": "obfuscation",
    "ps_bypass_policy": "obfuscation",
    "schtasks_create": "persistence",
    "registry_run_key": "persistence",
    "masquerading_system_binary": "masquerading",
    "recon_burst": "discovery",
}
NETWORK_FLAG_CATEGORY = {"large_upload": "exfiltration", "uncommon_port": "uncommon_port"}
BEACON_CATEGORY = {"likely_beacon": "c2_beacon", "possible_beacon": "possible_c2"}
DNS_FLAG_CATEGORY = {"dga_like_name": "dga", "nxdomain_burst": "dga", "possible_dns_tunneling": "dns_tunneling"}
IMPORT_COMBO_CATEGORY = {"remote_process_injection": "process_injection", "process_hollowing": "process_injection",
                         "download_and_execute": "payload_download"}
SECTION_ANOMALY_CATEGORY = {"high_entropy": "packing", "high_entropy_region": "packing",
                            "packer_section_name": "packing", "empty_on_disk": "packing",
                            "writable_and_executable": "packing"}
STRING_CATEGORY = {"llm_prompt_injection": "ai_targeted_text", "powershell_download": "obfuscation",
                   "encoded_command_flag": "obfuscation", "url": "suspicious_strings",
                   "ipv4": "suspicious_strings", "registry_run_key": "suspicious_strings",
                   "windows_path": "suspicious_strings", "base64_blob": "suspicious_strings"}
HISTORY_VERDICT_CATEGORY = {"true_positive": "past_true_positive", "false_positive": "past_false_positive",
                            "benign_true_positive": "past_authorized_activity"}

# ---------------------------------------------------------------- categories -> allowed severity

CRITICAL_CATEGORIES = {"credential_theft", "inhibit_recovery", "log_clearing", "exfiltration"}
HIGH_CATEGORIES = {"c2_beacon", "process_injection", "lolbin_execution", "malicious_document", "payload_download",
                   "persistence", "masquerading", "dns_tunneling", "defense_tamper", "remote_execution"}
MEDIUM_CATEGORIES = {"dga", "obfuscation", "ai_targeted_text", "packing", "discovery", "possible_c2",
                     "uncommon_port", "suspicious_child_process"}
# Context tags (history) change confidence, never the ceiling.
CONTEXT_CATEGORIES = set(HISTORY_VERDICT_CATEGORY.values())


def severity_ceiling(categories: set[str]) -> tuple[str, str]:
    """Highest severity the observed behavior categories allow, and why."""
    behaviors = set(categories) - CONTEXT_CATEGORIES
    critical = sorted(behaviors & CRITICAL_CATEGORIES)
    if critical:
        return "critical", f"impact shown: {', '.join(critical)}"
    if {"c2_beacon", "discovery"} <= behaviors:
        return "critical", "command-and-control beaconing combined with discovery commands (hands-on activity)"
    high = sorted(behaviors & HIGH_CATEGORIES)
    if high:
        return "high", f"strongest behavior: {', '.join(high)}; no impact or hands-on activity shown"
    medium = sorted(behaviors & MEDIUM_CATEGORIES)
    if medium:
        return "medium", f"suspicious but no strong behavior: {', '.join(medium)}"
    return "low", "only weak signals"


def categories_from_evidence(evidence: list[dict]) -> set[str]:
    """Union of the behavior tags on the evidence (tags are added by the tools)."""
    return {tag for e in evidence for tag in (e.get("tags") or [])}


def exceeds(severity: str, ceiling: str) -> bool:
    return SEVERITY_ORDER.index(severity) > SEVERITY_ORDER.index(ceiling)
