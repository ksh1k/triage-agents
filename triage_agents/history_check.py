"""Policy v5: decide in code whether past alerts explain this alert's behavior.

Why. The written policy says history for the SAME behavior decides the level: a past authorized
exercise or admin task (benign_true_positive) means low, a past false positive means
informational. v4 left "same behavior" to the model, and on held-out set 3 the model got it
wrong both ways: it lowered a control alert because a file NAME matched a past false positive
(HOLD3-10), and it mixed up true_positive with benign_true_positive. This module makes that call
with fixed rules, so the model only writes the report around it.

The rules:
1. Candidates: past alerts that share a file hash, an external IP or a domain with this alert
   (a queried name under a past domain counts too: DNS tunneling uses random subdomains), or
   were on the same host. A file name alone never counts: an attacker chooses file names, so a
   matching name would let malware borrow an authorized tool's history.
2. A candidate shows the same behavior when its ATT&CK techniques map to at least one of this
   alert's suspicious behavior categories (medium or above, from the tools' tags).
3. A same-behavior candidate that was confirmed malicious (true_positive) blocks any lowering:
   a past incident raises confidence, never lowers severity.
4. Otherwise, if the authorized / false-positive candidates together explain EVERY suspicious
   behavior here, history decides: low if any was authorized activity, else informational.
   If some behavior is left unexplained, that behavior is new evidence, and history does not
   lower the level at all; the model judges it from the behavior evidence as in v3.

The result is recorded as evidence HX-1 (so the report can cite it) and enforced by the report
checker and finalize. Everything here is deterministic and reads the database read-only.
"""

from __future__ import annotations

from functools import lru_cache

from .analysis.history import PastAlertsDB
from .schemas import AlertBundle
from .severity_policy import CONTEXT_CATEGORIES, CRITICAL_CATEGORIES, HIGH_CATEGORIES, MEDIUM_CATEGORIES
from .tools.intel_tools import alert_indicators

# Which behavior categories (severity_policy.py) a past alert's ATT&CK techniques show.
# Sub-techniques fall back to their parent. Techniques not listed explain nothing, which errs
# toward NOT lowering severity.
TECHNIQUE_CATEGORIES: dict[str, set[str]] = {
    "T1071": {"c2_beacon", "possible_c2"}, "T1071.001": {"c2_beacon", "possible_c2"},
    "T1071.004": {"dns_tunneling"}, "T1572": {"dns_tunneling"},
    "T1218": {"lolbin_execution"},
    "T1003": {"credential_theft"},
    "T1033": {"discovery"}, "T1482": {"discovery"}, "T1087": {"discovery"}, "T1016": {"discovery"},
    "T1082": {"discovery"}, "T1069": {"discovery"}, "T1018": {"discovery"},
    "T1204": {"malicious_document"}, "T1566": {"malicious_document"},
    "T1027": {"obfuscation"}, "T1140": {"obfuscation"}, "T1027.002": {"packing"},
    "T1053": {"persistence"}, "T1547": {"persistence"}, "T1543": {"persistence"},
    "T1568": {"dga"},
    "T1490": {"inhibit_recovery"},
    "T1685": {"defense_tamper"}, "T1685.005": {"log_clearing"}, "T1685.001": {"log_clearing"},
    "T1036": {"masquerading"},
    "T1105": {"payload_download"},
    "T1041": {"exfiltration"}, "T1048": {"exfiltration"}, "T1567": {"exfiltration"},
    "T1055": {"process_injection"},
    "T1047": {"remote_execution"}, "T1021": {"remote_execution"},
}
SUSPICIOUS = CRITICAL_CATEGORIES | HIGH_CATEGORIES | MEDIUM_CATEGORIES
MATCH_TYPES = ("sha256", "md5", "ip", "domain")  # file names deliberately left out
PLAIN_VERDICT = {"true_positive": "confirmed malicious", "benign_true_positive": "authorized activity",
                 "false_positive": "false alarm"}


def technique_categories(technique_id: str) -> set[str]:
    tid = technique_id.strip().upper()
    return TECHNIQUE_CATEGORIES.get(tid) or TECHNIQUE_CATEGORIES.get(tid.split(".")[0], set())


@lru_cache(maxsize=1)
def default_db() -> PastAlertsDB:
    return PastAlertsDB()


def _parents(domain: str) -> list[str]:
    """Parent domains down to two labels: a.b.c.example -> b.c.example, c.example."""
    labels = domain.strip(".").lower().split(".")
    return [".".join(labels[i:]) for i in range(1, len(labels) - 1)]


def _past(m: dict) -> str:
    return f"{m['alert_id']} ({PLAIN_VERDICT.get(m['verdict'], m['verdict'])}: {m['title']})"


def history_ruling(alert: AlertBundle, categories: set[str], db: PastAlertsDB | None = None) -> dict:
    """Decide whether past alerts set this alert's severity.

    Returns {"severity": level or None, "summary": text for HX-1, "matches": [...], "explained": [...],
    "unexplained": [...]}. severity is None when history must not change the level.
    """
    db = db or default_db()
    suspicious = (set(categories) - CONTEXT_CATEGORIES) & SUSPICIOUS
    candidates: dict[str, dict] = {}
    indicators = alert_indicators(alert)
    lookups = {(kind, value, value) for kind in MATCH_TYPES for value in indicators.get(kind, [])}
    lookups |= {("domain", parent, value) for value in indicators.get("domain", []) for parent in _parents(value)}
    for kind, value, seen in sorted(lookups):
        for row in db.lookup_indicator(kind, value)["matches"]:
            via = f"{kind} {value}" + (" (parent of a queried name)" if seen != value else "")
            vias = candidates.setdefault(row["alert_id"], {**row, "via": []})["via"]
            if via not in vias:
                vias.append(via)
    for row in (db.host_history(alert.host)["alerts"] if alert.host else []):
        candidates.setdefault(row["alert_id"], {**row, "via": []})["via"].append(f"host {alert.host}")

    matches = []
    for aid, c in sorted(candidates.items()):
        shown = set().union(*(technique_categories(t) for t in db.techniques_of(aid)))
        same = sorted(shown & suspicious)
        if same:
            matches.append({"alert_id": aid, "verdict": c["verdict"], "title": c["title"],
                            "via": c["via"], "same_behavior": same})

    base = {"matches": matches, "explained": [], "unexplained": sorted(suspicious)}
    head = "History check (computed by code from the past-alert database): "
    if not matches:
        why = ("no past alert with the same file hash, IP address, domain or host showed this alert's "
               "behavior. A matching file name alone does not count." if suspicious else
               "the tools found no suspicious behavior for history to explain.")
        return {**base, "severity": None, "summary": head + why + " History does not change the severity."}

    confirmed = [m for m in matches if m["verdict"] == "true_positive"]
    if confirmed:
        m = confirmed[0]
        return {**base, "severity": None, "summary": head + (
            f"past alert {_past(m)} showed the same behavior ({', '.join(m['same_behavior'])}), matched by "
            f"{', '.join(m['via'])}. A past confirmed incident raises confidence, not severity; history does "
            "not lower the severity.")}

    explained = set().union(*(m["same_behavior"] for m in matches))
    unexplained = sorted(suspicious - explained)
    shown = "; ".join(f"{_past(m)} showed {', '.join(m['same_behavior'])} (matched by {', '.join(m['via'])})"
                      for m in matches)
    if unexplained:
        return {**base, "explained": sorted(explained), "unexplained": unexplained, "severity": None,
                "summary": head + f"{shown}. But this alert also shows {', '.join(unexplained)}, which no past "
                f"alert explains. That is new evidence, so history does not lower the severity."}

    authorized = any(m["verdict"] == "benign_true_positive" for m in matches)
    level = "low" if authorized else "informational"
    rule = ("authorized activity for the same behavior is low; recommend confirming the authorization is "
            "still current" if authorized else "a past false alarm for the same behavior is informational")
    return {**base, "explained": sorted(explained), "unexplained": [], "severity": level,
            "summary": head + f"{shown}. Past alerts explain every suspicious behavior in this alert, so the "
            f"severity is {level} (policy: {rule})."}


def history_issue(severity: str, ruling: dict | None) -> dict | None:
    """A checker issue when the draft's severity differs from the level history decided (v5)."""
    if not ruling or not ruling.get("severity") or severity == ruling["severity"]:
        return None
    return {"kind": "severity_mismatch",
            "detail": f"Severity is {severity}, but the history check (HX-1) sets it to {ruling['severity']}: "
                      "past alerts explain every suspicious behavior in this alert. Use that level and cite HX-1."}
