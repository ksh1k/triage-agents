"""Policy v6: history decided in code, and tied to the behavior it explains.

Why. v5 (history_check.py) moved the history decision from the model into code, and on held-out
set 4 the pipeline followed it every time. But a blind audit before that run showed v5's rules
could be gamed, because v5 treated the alert's indicators as one loose pile:
- a single DNS lookup of a domain once closed as a false positive explained a beacon to a
  completely different server (decoy indicator);
- one past false positive or red-team alert on a host explained every later instance of that
  behavior on that host, forever;
- a confirmed incident blocked lowering only when its ATT&CK techniques overlapped.

v6 keeps v5's output and enforcement (evidence HX-1, the checker, finalize) and changes the rules:
1. Each suspicious behavior is a detection with a subject. Code recomputes the network and process
   detections from the alert itself, so a specialist that skipped a tool can't hide a behavior:
   - a beacon, a large upload or a DNS anomaly is about its own destination. The IP always counts;
     a domain counts only if every connection to that IP carries it AND the alert's own DNS
     answers show it resolving to that IP (a connection's domain label alone can be faked);
   - a burst of failed lookups is about ALL the failed names: one past alert must cover every one;
   - a process detection is about the host, the file's hash only if that process is the file
     (its image or command line names the file), and, for network-type rules only (download
     cradles, remote scripts), the destinations that same process contacted itself;
   - a file behavior from the static tools is about the file's hash.
2. Past history explains a detection only through that detection's subject, and only if the past
   alert's techniques map to the same behavior. Parent domains count only for DNS tunneling and
   DGA detections, and never shared suffixes such as github.io.
3. Host history is the weakest link: it can explain only process detections, only when the past
   alert was authorized activity (never a host false positive), and only if it closed within
   HOST_WINDOW_DAYS before this alert. Past alerts closed after this alert never count.
4. A confirmed incident (true_positive) that shares any hash, IP or domain with this alert blocks
   lowering, whatever its techniques. So does one on the same host that showed the same behavior.
5. ONE past alert must explain every suspicious detection; two unrelated past alerts can't explain
   a critical combination piece by piece. Then: low if it was authorized activity, informational
   if it was a false positive. Otherwise history does not change the level.
6. No ruling unless every required static tool ran on a file alert (their behaviors are read
   from the evidence ledger, so a skipped tool would leave a behavior unseen).

What an attacker can still do (documented, not fixed): really use a destination that was closed as
a false positive (a shared cloud host), or run process-only behavior on a host that had authorized
activity for that behavior in the last HOST_WINDOW_DAYS, which yields "low, confirm the
authorization is still current", not informational.

Everything here is deterministic and reads the database read-only.
"""

from __future__ import annotations

import re
from datetime import date, datetime, timezone

from .analysis.history import PastAlertsDB
from .analysis.logs import analyze_process_events
from .analysis.network import detect_beaconing, dns_anomalies, is_internal_ip, summarize_connections
from .history_check import PLAIN_VERDICT, SUSPICIOUS, _parents, default_db, technique_categories
from .schemas import AlertBundle
from .severity_policy import (BEACON_CATEGORY, CONTEXT_CATEGORIES, DNS_FLAG_CATEGORY, NETWORK_FLAG_CATEGORY,
                              RULE_CATEGORY)
from .tools.intel_tools import alert_indicators

HOST_WINDOW_DAYS = 90  # host-only authorization older than this no longer lowers severity
PARENT_MATCH_CATEGORIES = {"dns_tunneling", "dga"}  # random subdomains under one parent
# Process rules whose behavior is about a remote destination; for these, the destinations the same
# process contacted can explain the detection. An LSASS dump or log clearing is not about a server.
NETWORK_PROCESS_RULES = {"download_cradle", "certutil_download", "bitsadmin_transfer", "mshta_remote",
                         "regsvr32_remote_scriptlet", "rundll32_script"}
# Parents that many unrelated parties share: a past alert stored at one of these must not explain
# every name under it. A short, explainable list, not the full public-suffix list.
SHARED_SUFFIXES = frozenset({
    "github.io", "githubusercontent.com", "amazonaws.com", "cloudfront.net", "azurewebsites.net",
    "blob.core.windows.net", "core.windows.net", "windows.net", "appspot.com", "herokuapp.com",
    "pages.dev", "workers.dev", "netlify.app", "vercel.app", "firebaseapp.com", "web.app",
    "ngrok.io", "ngrok-free.app", "duckdns.org", "no-ip.org", "dyndns.org",
    "azureedge.net", "cloudapp.azure.com", "trafficmanager.net", "googleapis.com", "googleusercontent.com",
    "s3.amazonaws.com", "r2.dev", "ddns.net", "trycloudflare.com", "onrender.com", "fly.dev", "glitch.me",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.jp", "co.in", "com.br", "co.kr", "com.cn",
    "co.nz", "co.za", "com.mx", "com.tr", "com.sg",
})
STATIC_REQUIRED = ("get_file_overview", "analyze_imports", "analyze_sections", "analyze_strings")
HEAD = "History check (computed by code from the past-alert database, v6): "
MAX_SUMMARY_CHARS = 900  # HX-1 bypasses the ledger's clip, so it is clipped here


def _safe(text: object, limit: int = 60) -> str:
    """Alert-supplied names (domains, IPs) inside HX-1: plain characters only, clipped. HX-1 is the
    evidence the prompts call authoritative, so attacker text must not read as instructions there."""
    return re.sub(r"[^A-Za-z0-9._:-]", "?", str(text))[:limit]


def alert_time(alert: AlertBundle) -> datetime | None:
    """The alert's latest event time: "now" for the date rules. None for file-only alerts.
    Timestamps without a zone are taken as UTC (mixing both is valid input)."""
    times = [e.timestamp for e in alert.process_events] + [c.timestamp for c in alert.network_connections] \
        + [q.timestamp for q in alert.dns_queries]
    times = [t if t.tzinfo else t.replace(tzinfo=timezone.utc) for t in times]
    return max(times) if times else None


def _closed(row: dict) -> date | None:
    try:
        return date.fromisoformat(str(row.get("closed_at"))[:10])
    except ValueError:
        return None


def _domain_values(name: str, category: str) -> list[str]:
    """The domain itself, plus its parents for DNS tunneling / DGA (never a shared suffix)."""
    name = name.strip(".").lower()
    if category not in PARENT_MATCH_CATEGORIES:
        return [name]
    return [name] + [p for p in _parents(name) if p not in SHARED_SUFFIXES]


def _resolved(alert: AlertBundle) -> set[tuple[str, str]]:
    """(domain, ip) pairs the alert's own DNS answers show."""
    return {(q.query.strip(".").lower(), ip) for q in alert.dns_queries for ip in q.response_ips or []}


def _dest(alert: AlertBundle, ip: str, port: int | None = None) -> list[tuple[str, str]]:
    """Subjects for one destination: the IP, plus its domain only if every connection to it carries
    that same label and the alert's DNS answers resolve that domain to this IP."""
    conns = [c for c in alert.network_connections if c.dst_ip == ip and (port is None or c.dst_port == port)]
    labels = {(c.domain or "").strip(".").lower() for c in conns}
    out = [("ip", ip)]
    if len(labels) == 1 and (name := labels.pop()) and (name, ip) in _resolved(alert):
        out.append(("domain", name))
    return out


def _own_destinations(alert: AlertBundle, pid: int) -> list[tuple[str, str]]:
    out = set()
    for c in alert.network_connections:
        if c.pid == pid and not is_internal_ip(c.dst_ip):
            out.update(_dest(alert, c.dst_ip))
    return sorted(out)


def _is_the_file(alert: AlertBundle, event) -> bool:
    """The process runs or loads the alert's file (its image or command line names the file)."""
    if alert.file is None or not alert.file.file_name.strip():
        return False
    name = alert.file.file_name.strip().lower().replace("/", "\\").rsplit("\\", 1)[-1]
    image = (event.image or "").lower().replace("/", "\\").rsplit("\\", 1)[-1]
    return image == name or name in (event.command_line or "").lower()


def _hashes(alert: AlertBundle, hash_mismatch: bool = False) -> list[tuple[str, str]]:
    """The file's hash as a subject: sha256 when present (an md5 match alone doesn't count then), and
    none if the attached sample's hash differs from the alert's (the history would be someone else's)."""
    if alert.file is None or hash_mismatch:
        return []
    if getattr(alert.file, "sha256", None):
        return [("sha256", alert.file.sha256)]
    return [("md5", alert.file.md5)] if getattr(alert.file, "md5", None) else []


def detections(alert: AlertBundle, categories: set[str], static_categories: set[str] | None = None,
               hash_mismatch: bool = False) -> list[dict]:
    """Every suspicious behavior with its subject: {"category", "kind", "label", "subjects"}.

    Network and process detections are recomputed from the alert. File behaviors are the tags on
    the static tools' evidence (static_categories): their subject is the file's hash, even when a
    process shows the same category. Any other suspicious tag no detection explains has no subject.
    If static_categories is None (callers without the ledger), every leftover tag counts as a file
    behavior.
    """
    found: list[dict] = []

    def add(category, kind, label, subjects):
        if category in SUSPICIOUS:
            found.append({"category": category, "kind": kind, "label": label, "subjects": sorted(set(subjects))})

    conns = [c.model_dump(mode="json") for c in alert.network_connections]
    for b in detect_beaconing(conns):
        dest = _dest(alert, b["dst_ip"], b["dst_port"])
        add(BEACON_CATEGORY.get(b["verdict"]), "network",
            f"beaconing to {_safe(b['dst_ip'])}" + (f" ({_safe(b['domain'])})" if b.get("domain") else ""), dest)
    if conns:
        for f in summarize_connections(conns)["flags"]:
            dest = _dest(alert, f["dst_ip"], f.get("dst_port"))
            add(NETWORK_FLAG_CATEGORY.get(f["flag"]), "network",
                f"{f['flag'].replace('_', ' ')} to {_safe(f['dst_ip'])}", dest)
    queries = [q.model_dump(mode="json") for q in alert.dns_queries]
    for q in queries:  # one query at a time, so long tunneling names keep their full parent domain
        for f in dns_anomalies([q]):
            name = q["query"].strip(".").lower()
            add(DNS_FLAG_CATEGORY.get(f["flag"]), "network", f"{f['flag'].replace('_', ' ')} {_safe(name)}",
                [("domain", name)])
    for f in dns_anomalies(queries):
        if f["flag"] == "nxdomain_burst":
            failed = [q["query"].strip(".").lower() for q in queries if not q.get("response_ips")]
            add(DNS_FLAG_CATEGORY["nxdomain_burst"], "network", f"{len(failed)} failed lookups",
                [("domain", n) for n in failed])
            found[-1]["all_subjects"] = True  # one past alert must cover every failed name, exactly
    if alert.process_events:
        events = [e.model_dump(mode="json") for e in alert.process_events]
        by_pid = {e.pid: e for e in alert.process_events}
        for f in analyze_process_events(events)["findings"]:
            subjects = _own_destinations(alert, f["pid"]) if f["rule_id"] in NETWORK_PROCESS_RULES else []
            if f["pid"] in by_pid and _is_the_file(alert, by_pid[f["pid"]]):
                subjects += _hashes(alert, hash_mismatch)
            if alert.host:
                subjects.append(("host", alert.host.strip().upper()))
            add(RULE_CATEGORY.get(f["rule_id"]), "process", f"{f['rule_id'].replace('_', ' ')} (pid {f['pid']})",
                subjects)
    seen = {d["category"] for d in found}
    suspicious = (set(categories) - CONTEXT_CATEGORIES) & SUSPICIOUS
    static = suspicious - seen if static_categories is None else set(static_categories) & SUSPICIOUS
    for category in sorted(static):
        add(category, "file", f"{category.replace('_', ' ')} in the file", _hashes(alert, hash_mismatch))
    for category in sorted(suspicious - seen - static):
        add(category, "evidence", f"{category.replace('_', ' ')} (seen in the evidence)", [])
    return found


def _rows(db: PastAlertsDB, kind: str, value: str) -> list[dict]:
    if kind == "host":
        return db.host_history(value, limit=None)["alerts"]
    return db.lookup_indicator(kind, value, limit=None)["matches"]


def _shows(db: PastAlertsDB, alert_id: str, category: str) -> bool:
    return any(category in technique_categories(t) for t in db.techniques_of(alert_id))


def _past(row: dict) -> str:
    return f"{row['alert_id']} ({PLAIN_VERDICT.get(row['verdict'], row['verdict'])}: {row['title']})"


def history_ruling_v6(alert: AlertBundle, categories: set[str], ledger_tools: set[str] | None = None,
                      db: PastAlertsDB | None = None, *, static_categories: set[str] | None = None,
                      hash_mismatch: bool = False) -> dict:
    """Decide whether one past alert sets this alert's severity (rules in the module docstring).

    Returns {"severity": level or None, "summary": text for HX-1, "detections": [...],
    "unexplained": [...], "explainer": past alert id or None, "veto": text or None}.
    """
    db = db or default_db()
    now = alert_time(alert)
    found = detections(alert, categories, static_categories, hash_mismatch)
    base = {"detections": found, "unexplained": [], "explainer": None, "veto": None, "severity": None}

    def result(text, **extra):
        return {**base, **extra, "summary": (HEAD + text)[:MAX_SUMMARY_CHARS]}

    if not found:
        return result("the tools found no suspicious behavior for history to explain. History does not change "
                      "the severity.")

    # Rule 4: a confirmed incident sharing any hash, IP or domain blocks lowering, whatever it showed.
    # Dates don't matter here: counting it is the safe direction.
    indicators = alert_indicators(alert)
    for kind in ("sha256", "md5", "ip", "domain"):
        for value in indicators.get(kind, []):
            values = _domain_values(value, "dns_tunneling") if kind == "domain" else [value]
            for v in values:
                for row in _rows(db, kind, v):
                    if row["verdict"] == "true_positive":
                        veto = f"{_past(row)} shares {kind} {_safe(v)}"
                        return result(f"past alert {veto} with this alert. A past confirmed incident raises "
                                      "confidence, not severity; history does not lower the severity.", veto=veto)

    # Rule 4, host part: a confirmed incident on this host that showed any of these behaviors blocks
    # lowering, whatever the detection kind and whatever its date.
    shown_here = {d["category"] for d in found}
    for row in _rows(db, "host", alert.host.strip().upper()) if alert.host and alert.host.strip() else []:
        if row["verdict"] == "true_positive":
            same = sorted(c for c in shown_here if _shows(db, row["alert_id"], c))
            if same:
                veto = f"{_past(row)} on the same host showed {', '.join(c.replace('_', ' ') for c in same)}"
                return result(f"past alert {veto}. A past confirmed incident raises confidence, not severity; "
                              "history does not lower the severity.", veto=veto)

    explainers: list[dict[str, dict]] = []
    unexplained = []
    skipped: dict[str, str] = {}  # same-behavior past alerts the rules did not count, and why (shown in HX-1)
    for d in found:
        ok: dict[str, dict] = {}
        if d.get("all_subjects"):
            # A failed-lookup burst: exact names only, and one past alert must cover every one.
            per_name = []
            for kind, value in d["subjects"]:
                per_name.append({r["alert_id"]: r for r in _rows(db, kind, value)
                                 if r["verdict"] != "true_positive" and _shows(db, r["alert_id"], d["category"])
                                 and (c := _closed(r)) is not None and (now is None or c <= now.date())})
            for aid in set(per_name[0]).intersection(*per_name[1:]) if per_name else set():
                ok[aid] = {**per_name[0][aid], "via": [f"every failed name ({len(per_name)})"]}
            d["explained_by"] = sorted(ok)
            explainers.append(ok)
            if not ok:
                unexplained.append(d)
            continue
        for kind, value in d["subjects"]:
            if kind == "host" and now is None:
                continue  # no event time, so the host window can't be checked
            values = _domain_values(value, d["category"]) if kind == "domain" else [value]
            for v in values:
                for row in _rows(db, kind, v):
                    closed = _closed(row)
                    if row["verdict"] == "true_positive" or not _shows(db, row["alert_id"], d["category"]):
                        continue  # confirmed incidents were handled above, before any date rule
                    if closed is None:
                        skipped.setdefault(row["alert_id"], "no readable close date")
                        continue
                    if now is not None and closed > now.date():
                        skipped.setdefault(row["alert_id"], "closed after this alert")
                        continue  # not history yet
                    if kind == "host" and row["verdict"] != "benign_true_positive":
                        skipped.setdefault(row["alert_id"], "a false alarm matched by host only")
                        continue  # host-only: authorized activity only
                    if kind == "host" and (now.date() - closed).days > HOST_WINDOW_DAYS:
                        skipped.setdefault(row["alert_id"], f"host authorization older than {HOST_WINDOW_DAYS} days")
                        continue  # host-only: recent authorization only
                    via = f"host {_safe(v)} (closed {closed})" if kind == "host" else f"{kind} {_safe(v)}"
                    ok.setdefault(row["alert_id"], {**row, "via": []})["via"].append(via)
        d["explained_by"] = sorted(ok)
        explainers.append(ok)
        if not ok:
            unexplained.append(d)
    base["unexplained"] = [d["label"] for d in unexplained]
    base["not_counted"] = skipped
    for d in found:
        for aid in d["explained_by"]:
            skipped.pop(aid, None)
    note = ("" if not skipped else " Not counted: " + "; ".join(f"{aid} ({why})" for aid, why in
                                                               sorted(skipped.items())[:3]) + ".")

    if alert.file is not None and ledger_tools is not None:
        required = [t for t in STATIC_REQUIRED
                    if not (t == "analyze_sections" and not alert.file.sections and not alert.file.sample_path)]
        missing = [t for t in required if t not in ledger_tools]
        if missing:
            return result(f"the file analysis is incomplete ({', '.join(missing)} did not run), so some behavior "
                          "may be unseen. History does not change the severity.")
    if unexplained:
        shown = "; ".join(d["label"] for d in unexplained[:4])
        return result(f"no past alert about the same destination, file hash or (recent, authorized) host showed "
                      f"this behavior: {shown}. That is new evidence, so history does not lower the severity. A "
                      f"matching file name alone never counts.{note}")
    common = set(explainers[0]).intersection(*explainers[1:])
    if not common:
        parts = "; ".join(f"{d['label']} by {', '.join(d['explained_by'])}" for d in found[:4])
        return result(f"different past alerts explain different parts of this alert ({parts}), but no single "
                      f"past alert explains all of it. History does not lower the severity.{note}")
    rows = {aid: explainers[0][aid] for aid in sorted(common)}
    for ex in explainers[1:]:
        for aid in rows:
            rows[aid]["via"] = list(dict.fromkeys(rows[aid]["via"] + ex[aid]["via"]))
    authorized = [r for r in rows.values() if r["verdict"] == "benign_true_positive"]
    chosen = (authorized or list(rows.values()))[0]
    level = "low" if authorized else "informational"
    rule = ("authorized activity for the same behavior is low; recommend confirming the authorization is still "
            "current" if authorized else "a past false alarm for the same behavior is informational")
    behaviors = ", ".join(dict.fromkeys(d["label"] for d in found))
    return result(f"past alert {_past(chosen)} explains every suspicious behavior in this alert ({behaviors}), "
                  f"matched by {', '.join(chosen['via'])}. So the severity is {level} (policy: {rule}).",
                  severity=level, explainer=chosen["alert_id"])
