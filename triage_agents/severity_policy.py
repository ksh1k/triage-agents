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


POLICY_VERSIONS = {"v1", "v2", "v3"}
DEFAULT_POLICY = "v3"  # chosen 2026-12-03 from the fresh-set comparison (results/v2/README.md)


def policy_version() -> str:
    """Which severity policy is active (TRIAGE_SEVERITY_POLICY):

    - v1: the original rubric and prompts, byte-for-byte (for before/after comparison).
    - v2: written policy + ceiling, with the ceiling SHOWN to the writer and Critic.
    - v3: same policy and enforcement, but the ceiling is NOT shown. Measured on 2026-12-03:
      showing it anchored the writer on benign alerts (EVAL-12 informational -> medium,
      HOLD-09 low -> medium), so v3 only mentions it when a draft exceeds it.
    """
    value = os.environ.get("TRIAGE_SEVERITY_POLICY", DEFAULT_POLICY).strip().lower()
    return value if value in POLICY_VERSIONS else DEFAULT_POLICY


def enforces_ceiling(version: str | None = None) -> bool:
    return (version or policy_version()) in {"v2", "v3"}


def shows_ceiling(version: str | None = None) -> bool:
    return (version or policy_version()) == "v2"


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
