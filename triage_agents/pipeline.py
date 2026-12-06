"""The full triage pipeline as an ADK 2.x graph Workflow.

    START -> intake -> supervisor -> check_findings --OK----> report_writer -> check_report -> critic -> route_after_critic
                           ^              |                         ^                                         |      |
                           +----RETRY-----+  (at most 1 retry)      +----------------REVISE (max 2)-----------+      |
                                                                                                          FINAL -> finalize

LLM nodes (agents): supervisor (with its three specialists), report_writer, critic.
Code nodes (plain Python): intake, check_findings, check_report, route_after_critic, finalize.

The loop limits and the "deterministic issues force a revision" rule live in
plain Python, not in prompts: the LLM judges quality, code enforces the budget.

ADK 2.x deprecates LoopAgent and SequentialAgent in favor of this graph API:
routers return Event(route=...), and a routed back-edge forms the loop.
"""

from __future__ import annotations

import json
from typing import Any

from google.adk import Context, Event, Workflow
from google.adk.models.base_llm import BaseLlm
from google.adk.workflow import RetryConfig
from pydantic import ValidationError

from .agents.critic import build_critic
from .agents.report_writer import build_report_writer
from .agents.supervisor import build_supervisor
from .analysis.evidence import EvidenceLedger
from .config import MAX_REVISION_ROUNDS
from .history_check import history_ruling
from .history_check_v6 import history_ruling_v6
from .report_check import cited_ids, find_issues
from .severity_policy import (
    categories_from_evidence,
    binds_history,
    decides_history_in_code,
    enforces_ceiling,
    exceeds,
    has_round_memory,
    severity_ceiling,
    shows_ceiling,
)
from .schemas import AlertBundle, ReportDraft, TriageReport
from .tools.common import ALERT_KEY, UNTRUSTED_NOTE
from .tools.supervisor_tools import alert_brief

MAX_SUPERVISOR_ATTEMPTS = 2
NODE_RETRY = RetryConfig(max_attempts=2, initial_delay=1.0, jitter=0.0,
                         exceptions=["ValidationError", "JSONDecodeError"])


# ---------------------------------------------------------------- helpers


def _content_text(node_input: Any) -> str:
    parts = getattr(node_input, "parts", None)
    if parts is not None:
        return "".join(p.text or "" for p in parts)
    return node_input if isinstance(node_input, str) else ""


# v6: the writer and Critic don't see the raw past-alert lookups, only the code's ruling (HX-1). On
# held-out set 4 the v5 Critic argued from a file-name match in this evidence against HX-1.
HISTORY_TOOLS = {"check_indicator_history", "check_host_history", "check_technique_history"}


def _ledger_text(state) -> str:
    """The evidence ledger as lines for the writer and Critic (v6: without raw history lookups)."""
    hidden = HISTORY_TOOLS if binds_history() else set()
    return "\n".join(f"- {e['id']}: {e['summary']}" for e in EvidenceLedger(state).all()
                     if e.get("tool") not in hidden) or "(empty)"


WITHHELD = "(withheld under policy v6: past-alert history is decided by the code history check, HX-1)"


def _findings_text(state) -> str:
    """The Supervisor's merged findings for the writer. Under v6, everything that can carry the raw
    history is withheld: the history list, the Supervisor's own severity and rationale, and citations
    of the hidden history evidence (a finding that cited only that evidence is dropped)."""
    findings = state.get("findings")
    if not (binds_history() and isinstance(findings, dict)):
        return json.dumps(findings, indent=1)
    hidden = {e["id"] for e in EvidenceLedger(state).all() if e.get("tool") in HISTORY_TOOLS}

    def strip(items):
        kept = []
        for item in items or []:
            if not isinstance(item, dict):
                continue
            ids = [i for i in item.get("evidence_ids") or [] if i not in hidden]
            if ids or not item.get("evidence_ids"):
                kept.append({**item, "evidence_ids": ids})
        return kept

    shown = {**findings, "history": [WITHHELD], "key_findings": strip(findings.get("key_findings")),
             "techniques": strip(findings.get("techniques")), "preliminary_severity": WITHHELD,
             "severity_rationale": WITHHELD}
    return json.dumps(shown, indent=1)


def _alert(state) -> AlertBundle:
    return AlertBundle.model_validate(state[ALERT_KEY])


def _categories(state) -> set[str] | None:
    """The tools' behavior and history tags under v2/v3; None under v1."""
    if not enforces_ceiling():
        return None
    return categories_from_evidence(EvidenceLedger(state).all())


def _ceiling(state) -> tuple[str, str] | None:
    """(highest allowed severity, reason) from the tools' evidence tags under v2/v3; None under v1."""
    categories = _categories(state)
    return None if categories is None else severity_ceiling(categories)


def _ceiling_text(state) -> str:
    """The ceiling as a line in the writer/Critic requests. Only v2 shows it; v3 keeps it in code,
    because stating the maximum anchored the writer toward it on benign alerts."""
    ceiling = _ceiling(state) if shows_ceiling() else None
    return (f"Highest severity the evidence allows (severity policy, computed by code): {ceiling[0]} "
            f"({ceiling[1]}). This is a maximum, not a target.\n\n") if ceiling else ""


def _history(state) -> dict | None:
    """v5: the code history check's ruling (made once, in check_findings). None under v1-v4."""
    return state.get("history_ruling") if decides_history_in_code() else None


def _issues_text(issues: list[dict]) -> str:
    return "\n".join(f"- [{i.get('kind', 'other')}] {i.get('detail', '')}" for i in issues) or "(none)"


def _earlier_reviews_text(state) -> str:
    """v4 round memory: the Critic's own earlier reviews of this report, so it can't silently
    reverse itself (HOLD2-17: low, then high, then low). Empty under v1-v3 and in round 0."""
    history = state.get("critic_history") or []
    if not (history and has_round_memory()):
        return ""
    lines = ["Your earlier reviews of this report (stay consistent with them):"]
    for h in history:
        lines.append(f"- Your review of draft {h['round'] + 1} (severity {h.get('severity') or '?'}): {h['verdict']}")
        lines += [f"  - [{i.get('kind', 'other')}] {i.get('detail', '')}" for i in h.get("issues") or []]
    return "\n".join(lines) + "\n\n"


# ---------------------------------------------------------------- code nodes


def intake(ctx: Context, node_input: Any):
    """Load the alert (from session state, or from the user message as JSON, e.g. in `adk web`),
    record what the alerting tool reported as AL-1 evidence, and brief the Supervisor."""
    updates: dict[str, Any] = {}
    if ctx.state.get(ALERT_KEY):
        alert = _alert(ctx.state)
    else:
        try:
            alert = AlertBundle.model_validate_json(_content_text(node_input))
        except ValidationError as exc:
            raise ValueError(f"Send an alert bundle as JSON (see examples/alerts/). {exc}") from exc
        updates[ALERT_KEY] = alert.model_dump(mode="json")
    reported = f"Reported by {alert.source} on host {alert.host}: {alert.title!r}."
    if alert.description:
        reported += f" Description: {alert.description[:300]!r}"
    updates["evidence_AL"] = [{"id": "AL-1", "source_agent": "alert_intake", "tool": "intake",
                               "summary": reported[:500]}]
    return Event(output=alert_brief(alert), state=updates)


def check_findings(ctx: Context, node_input: Any):
    """Make sure the Supervisor produced merged findings; retry it once if it didn't."""
    attempts = ctx.state.get("supervisor_attempts", 0) + 1
    findings = ctx.state.get("findings")
    if not findings and attempts < MAX_SUPERVISOR_ATTEMPTS:
        retry = (alert_brief(_alert(ctx.state)) + "\n\nThe previous attempt ended without merged findings. "
                 "Delegate to the specialists and submit the merged findings.")
        return Event(route="RETRY", output=retry, state={"supervisor_attempts": attempts})
    updates: dict[str, Any] = {"supervisor_attempts": attempts}
    ledger_text = _ledger_text(ctx.state)
    if decides_history_in_code():
        # v5/v6: code decides whether past alerts explain this behavior, once, after the specialists ran.
        # Recorded as HX-1 so the report can cite it; the checker and finalize enforce it.
        if binds_history():
            evidence = EvidenceLedger(ctx.state).all()
            static = {t for e in evidence if e.get("source_agent") == "static_analyst" for t in e.get("tags") or []}
            mismatch = any(str(e.get("summary", "")).startswith("Hash mismatch") for e in evidence)
            ruling = history_ruling_v6(_alert(ctx.state), _categories(ctx.state) or set(),
                                       {e.get("tool") for e in evidence}, static_categories=static,
                                       hash_mismatch=mismatch)
        else:
            ruling = history_ruling(_alert(ctx.state), _categories(ctx.state) or set())
        updates["history_ruling"] = ruling
        updates["evidence_HX"] = [{"id": "HX-1", "source_agent": "history_check", "tool": "history_check",
                                   "summary": ruling["summary"]}]
        ledger_text += f"\n- HX-1: {ruling['summary']}"
    request = (
        f"Write the triage report for alert {_alert(ctx.state).alert_id}.\n\n"
        f"Merged findings from the Supervisor:\n{_findings_text(ctx.state)}\n\n"
        f"{_ceiling_text(ctx.state)}"
        f"Evidence ledger (cite only these IDs):\n{ledger_text}\n\n{UNTRUSTED_NOTE}"
    )
    return Event(route="OK", output=request, state=updates)


def check_report(ctx: Context, node_input: Any):
    """Run the deterministic checks on the current draft and brief the Critic."""
    draft = ctx.state.get("draft")
    ledger_ids = EvidenceLedger(ctx.state).ids()
    ceiling = _ceiling(ctx.state)
    issues = find_issues(draft, ledger_ids, alert_id=_alert(ctx.state).alert_id,
                         merged=ctx.state.get("findings"), ceiling=ceiling, categories=_categories(ctx.state),
                         history=_history(ctx.state),
                         backstop=binds_history() and ctx.state.get("revision_round", 0) == 0)
    # Severity of every draft, in order: shows flip-flops (e.g. high -> low -> high) in the eval.
    severities = [*(ctx.state.get("draft_severities") or []), (draft or {}).get("severity")]
    updates: dict[str, Any] = {"check_issues": issues, "draft_severities": severities}
    if ceiling:
        updates["severity_ceiling"] = {"level": ceiling[0], "reason": ceiling[1]}
    if ctx.state.get("revision_round", 0) == 0:
        # Keep the first draft: it is the "without Critic" baseline in the eval.
        updates["draft_v0"] = draft
        updates["check_issues_v0"] = issues
    request = (
        f"Review this draft triage report.\n\nDraft:\n{json.dumps(draft, indent=1)}\n\n"
        f"Automated check results (facts):\n{_issues_text(issues)}\n\n"
        f"{_earlier_reviews_text(ctx.state)}"
        f"{_ceiling_text(ctx.state)}"
        f"Evidence ledger:\n{_ledger_text(ctx.state)}\n\n{UNTRUSTED_NOTE}"
    )
    return Event(output=request, state=updates)


def route_after_critic(ctx: Context, node_input: Any):
    """Send the draft back for revision, or finalize. Max MAX_REVISION_ROUNDS revisions.

    A draft is revised if the Critic says so OR the deterministic checks found problems,
    so an approving Critic can't wave through, say, a wrong tactic.
    """
    critique = ctx.state.get("critique") or {}
    check_issues = ctx.state.get("check_issues") or []
    rounds = ctx.state.get("revision_round", 0)
    critic_issues = critique.get("issues") or []
    log = list(ctx.state.get("review_log") or [])
    log.append({"round": rounds, "critic_verdict": critique.get("verdict", "none"),
                "critic_issues": len(critic_issues), "check_issues": len(check_issues)})
    # What the Critic asked for, per round (shown back to it under v4, and saved for the eval).
    history = [*(ctx.state.get("critic_history") or []),
               {"round": rounds, "severity": (ctx.state.get("draft") or {}).get("severity"),
                "verdict": critique.get("verdict", "none"), "issues": critic_issues}]

    needs_revision = critique.get("verdict") != "approve" or bool(check_issues)
    if needs_revision and rounds < MAX_REVISION_ROUNDS:
        request = (
            "Revise your triage report. Fix every problem listed below and keep everything else.\n\n"
            f"Your previous draft:\n{json.dumps(ctx.state.get('draft'), indent=1)}\n\n"
            f"Problems found by the automated checks:\n{_issues_text(check_issues)}\n\n"
            f"Problems found by the Critic:\n{_issues_text(critic_issues)}\n\n"
            f"Merged findings from the Supervisor:\n{_findings_text(ctx.state)}\n\n"
            f"{_ceiling_text(ctx.state)}"
            f"Evidence ledger (cite only these IDs):\n{_ledger_text(ctx.state)}\n\n{UNTRUSTED_NOTE}"
        )
        return Event(route="REVISE", output=request,
                     state={"revision_round": rounds + 1, "review_log": log, "critic_history": history})
    return Event(route="FINAL", output="finalize", state={"review_log": log, "critic_history": history})


def build_report(draft: dict | None, state, revision_rounds: int) -> dict | None:
    """Draft + the evidence records it cites (attached by code, so the LLM can't invent evidence)."""
    if not draft:
        return None
    try:
        d = ReportDraft.model_validate(draft)
    except ValidationError:
        return None
    ledger = EvidenceLedger(state)
    evidence = [ledger.get(i) for i in cited_ids(d) if ledger.exists(i)]
    return TriageReport(**d.model_dump(), evidence=evidence, revision_rounds=revision_rounds).model_dump(mode="json")


def finalize(ctx: Context, node_input: Any):
    """Build the final report and, for the eval, the same report as it was before any revision."""
    state = ctx.state
    rounds = state.get("revision_round", 0)
    report = build_report(state.get("draft"), state, rounds)
    if report is None:
        raise ValueError("The Report Writer did not produce a valid report.")
    ledger_ids = EvidenceLedger(state).ids()
    alert_id = _alert(state).alert_id
    ceiling = _ceiling(state)
    final_issues = find_issues(state.get("draft"), ledger_ids, alert_id=alert_id, merged=state.get("findings"),
                               ceiling=ceiling, categories=_categories(state), history=_history(state))
    ruling = _history(state)
    if ruling and ruling.get("severity") and report["severity"] != ruling["severity"]:
        # v5/v6, after the revision rounds: the code history check sets the level, visibly.
        report["policy_notes"] = [f"Severity changed from {report['severity']} to {ruling['severity']} by the "
                                  "history check (HX-1): past alerts explain every suspicious behavior here."]
        report["severity"] = ruling["severity"]
    if ceiling and exceeds(report["severity"], ceiling[0]):
        # Last resort, after the revision rounds: code enforces the policy, visibly.
        report["policy_notes"] = [f"Severity lowered from {report['severity']} to {ceiling[0]} by the severity "
                                  f"policy: {ceiling[1]}."]
        report["severity"] = ceiling[0]
    return Event(output=report, state={
        "report": report,
        "final_issues": final_issues,
        "report_without_critic": build_report(state.get("draft_v0"), state, 0),
    })


# ---------------------------------------------------------------- the graph


def build_pipeline(model: str | BaseLlm | None = None, *, supervisor=None, report_writer=None,
                   critic=None) -> Workflow:
    """Assemble the triage graph. Pass agents in to swap in test fakes."""
    supervisor = supervisor or build_supervisor(model)
    report_writer = report_writer or build_report_writer(model)
    critic = critic or build_critic(model)
    for agent in (supervisor, report_writer, critic):
        # Inside a workflow, an agent that ends with plain text has it validated against its
        # output schema; non-JSON text raises. Retry that node once (and only for that error,
        # not e.g. quota errors, which retrying wouldn't fix).
        agent.retry_config = NODE_RETRY
    return Workflow(
        name="triage_pipeline",
        edges=[
            ("START", intake, supervisor, check_findings),
            (check_findings, {"OK": report_writer, "RETRY": supervisor}),
            (report_writer, check_report, critic, route_after_critic),
            (route_after_critic, {"REVISE": report_writer, "FINAL": finalize}),
        ],
    )
