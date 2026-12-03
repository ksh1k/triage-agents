"""Severity policy v2: category -> ceiling mapping, evidence tagging by tools, and enforcement."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from triage_agents.analysis.evidence import EvidenceLedger
from triage_agents.report_check import find_issues
from triage_agents.severity_policy import (
    BEACON_CATEGORY,
    RULE_CATEGORY,
    categories_from_evidence,
    exceeds,
    policy_version,
    severity_ceiling,
)
from triage_agents.tools import intel_tools as ti
from triage_agents.tools import lognet_tools as ln
from triage_agents.tools import static_tools as st
from triage_agents.tools.common import ALERT_KEY

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("categories,expected", [
    ({"credential_theft"}, "critical"),
    ({"inhibit_recovery", "defense_tamper"}, "critical"),
    ({"exfiltration"}, "critical"),
    ({"c2_beacon", "discovery"}, "critical"),        # beaconing + hands-on discovery
    ({"c2_beacon"}, "high"),
    ({"persistence", "past_true_positive"}, "high"),  # a past TP raises confidence, not severity
    ({"process_injection", "packing"}, "high"),
    ({"dga"}, "medium"),
    ({"ai_targeted_text", "suspicious_strings"}, "medium"),
    ({"discovery", "past_authorized_activity"}, "medium"),
    ({"suspicious_strings"}, "low"),
    (set(), "low"),
])
def test_ceiling_from_categories(categories, expected):
    assert severity_ceiling(categories)[0] == expected


def test_every_mapped_category_has_a_tier():
    from triage_agents.severity_policy import (
        CONTEXT_CATEGORIES, CRITICAL_CATEGORIES, HIGH_CATEGORIES, MEDIUM_CATEGORIES, STRING_CATEGORY)
    known = CRITICAL_CATEGORIES | HIGH_CATEGORIES | MEDIUM_CATEGORIES | CONTEXT_CATEGORIES | {"suspicious_strings"}
    mapped = set(RULE_CATEGORY.values()) | set(BEACON_CATEGORY.values()) | set(STRING_CATEGORY.values())
    assert mapped <= known, mapped - known


def test_exceeds_and_policy_version(monkeypatch):
    assert exceeds("critical", "high") and not exceeds("high", "high") and not exceeds("low", "high")
    monkeypatch.delenv("TRIAGE_SEVERITY_POLICY", raising=False)
    assert policy_version() == "v3"  # default: enforce the ceiling without showing it
    monkeypatch.setenv("TRIAGE_SEVERITY_POLICY", "v1")
    assert policy_version() == "v1"
    monkeypatch.setenv("TRIAGE_SEVERITY_POLICY", "bogus")
    assert policy_version() == "v3"


def ctx(name):
    return SimpleNamespace(state={ALERT_KEY: json.loads((ROOT / "eval" / "alerts" / f"{name}.json").read_text())},
                           agent_name="test")


def test_tools_tag_their_evidence_but_return_unchanged_results():
    c = ctx("EVAL-02")
    result = ln.check_beaconing(c)
    assert "tags" not in json.dumps(result)  # what the model sees is unchanged (keeps the cache valid)
    ln.analyze_process_tree(c)
    cats = categories_from_evidence(EvidenceLedger(c.state).all())
    assert {"c2_beacon", "discovery", "lolbin_execution"} <= cats
    assert severity_ceiling(cats)[0] == "critical"


def test_history_tags_are_context_only():
    c = ctx("EVAL-06")
    ti.check_indicator_history("ip", "192.0.2.44", c)
    cats = categories_from_evidence(EvidenceLedger(c.state).all())
    assert cats == {"past_true_positive"} and severity_ceiling(cats)[0] == "low"


def test_static_tags_for_injection_and_packing():
    c = ctx("EVAL-09")
    st.analyze_imports(c)
    st.analyze_sections(c)
    cats = categories_from_evidence(EvidenceLedger(c.state).all())
    assert {"process_injection", "packing"} <= cats and severity_ceiling(cats)[0] == "high"


def _pipeline_run(writer_severities, critic_verdicts, monkeypatch, policy="v2"):
    """Run the graph with scripted models; evidence shows a beacon but no impact (ceiling: high)."""
    import asyncio

    from triage_agents.agents.critic import build_critic
    from triage_agents.agents.report_writer import build_report_writer
    from triage_agents.pipeline import build_pipeline
    from triage_agents.runner import run_agent

    from .fakes import ScriptedLlm, say
    from .test_pipeline_offline import ALERT, SEEDED_EVIDENCE, draft, fake_supervisor, call, MERGED

    monkeypatch.setenv("TRIAGE_SEVERITY_POLICY", policy)
    writer = ScriptedLlm(script=[say(json.dumps(draft(severity=s))) for s in writer_severities])
    critic = ScriptedLlm(script=[say(json.dumps({"verdict": v, "issues": []})) for v in critic_verdicts])
    pipeline = build_pipeline(supervisor=fake_supervisor([call("set_model_response", **MERGED)]),
                              report_writer=build_report_writer(writer), critic=build_critic(critic))
    return writer, asyncio.run(run_agent(pipeline, ALERT, initial_state=SEEDED_EVIDENCE))


def test_draft_above_ceiling_is_revised_down(monkeypatch):
    writer, result = _pipeline_run(["critical", "high"], ["approve", "approve"], monkeypatch)
    assert result.ok, result.error
    assert result.state["severity_ceiling"]["level"] == "high"
    assert result.state["check_issues_v0"][0]["kind"] == "severity_mismatch"
    assert result.state["report"]["severity"] == "high" and result.state["report"]["revision_rounds"] == 1
    assert result.state["report"]["policy_notes"] == []
    first_request = " ".join(p.text or "" for c in writer.requests[0].contents for p in c.parts or [])
    assert "Highest severity the evidence allows" in first_request and ": high (" in first_request


def test_stubborn_writer_is_clamped_with_a_visible_note(monkeypatch):
    _, result = _pipeline_run(["critical"] * 3, ["approve"] * 3, monkeypatch)
    report = result.state["report"]
    assert report["severity"] == "high" and report["revision_rounds"] == 2
    assert "lowered from critical to high" in report["policy_notes"][0]


def test_v1_policy_keeps_the_old_behavior(monkeypatch):
    writer, result = _pipeline_run(["critical"], ["approve"], monkeypatch, policy="v1")
    assert result.state["report"]["severity"] == "critical" and "severity_ceiling" not in result.state
    first_request = " ".join(p.text or "" for c in writer.requests[0].contents for p in c.parts or [])
    assert "Highest severity the evidence allows" not in first_request


def test_v3_hides_the_ceiling_but_still_enforces_it(monkeypatch):
    """v3: no ceiling line for the writer (it anchored v2), but an over-ceiling draft is still sent back."""
    writer, result = _pipeline_run(["critical", "high"], ["approve", "approve"], monkeypatch, policy="v3")
    first_request = " ".join(p.text or "" for c in writer.requests[0].contents for p in c.parts or [])
    assert "Highest severity the evidence allows" not in first_request
    assert result.state["check_issues_v0"][0]["kind"] == "severity_mismatch"
    revision_request = " ".join(p.text or "" for c in writer.requests[1].contents for p in c.parts or [])
    assert "supports at most high" in revision_request  # the ceiling surfaces only when exceeded
    assert result.state["report"]["severity"] == "high"


def test_v3_instructions_differ_only_where_intended():
    from triage_agents.agents import critic, report_writer
    for mod in (critic, report_writer):
        assert "Highest severity the evidence allows" not in mod.INSTRUCTION_V3
        assert "Severity policy" in mod.INSTRUCTION_V3 and "{" not in mod.INSTRUCTION_V3
    assert "Judge it yourself" in critic.INSTRUCTION_V3


def test_checker_flags_severity_above_the_ceiling():
    draft = {"alert_id": "A", "severity": "critical", "confidence": "high", "summary": "s",
             "claims": [{"text": "c", "evidence_ids": ["LN-1"]}], "techniques": [],
             "recommended_next_steps": ["contain"]}
    issues = find_issues(draft, {"LN-1"}, ceiling=("high", "strongest behavior: persistence"))
    assert [i["kind"] for i in issues] == ["severity_mismatch"]
    assert "raises confidence, not severity" in issues[0]["detail"]
    assert find_issues({**draft, "severity": "high"}, {"LN-1"}, ceiling=("high", "x")) == []


def test_strong_signal_floor_yields_to_benign_history():
    """HOLD2-17: a red-team beacon lowered to low (authorized activity) must not be pushed back up."""
    draft = {"alert_id": "A", "severity": "low", "confidence": "medium", "summary": "s",
             "claims": [{"text": "c", "evidence_ids": ["LN-1"]}], "techniques": [],
             "recommended_next_steps": ["confirm the exercise is active"]}
    strong = {"key_findings": [{"description": "beacon", "signal": "strong"}], "history": []}
    ceiling = ("high", "strongest behavior: c2_beacon")
    kinds = lambda cats: [i["kind"] for i in find_issues(draft, {"LN-1"}, merged=strong, ceiling=ceiling,
                                                         categories=cats)]
    assert kinds({"c2_beacon"}) == ["severity_mismatch"]  # no benign history: still "explain or raise"
    assert kinds({"c2_beacon", "past_authorized_activity"}) == []
    assert kinds({"c2_beacon", "past_false_positive"}) == []
    assert kinds({"c2_beacon", "past_true_positive"}) == ["severity_mismatch"]
    # v1 passes no categories, so its behavior is unchanged.
    assert [i["kind"] for i in find_issues(draft, {"LN-1"}, merged=strong)] == ["severity_mismatch"]


# ---------------------------------------------------------------- v4: precedence + Critic round memory


def test_v4_switches(monkeypatch):
    from triage_agents.severity_policy import enforces_ceiling, has_round_memory, shows_ceiling
    monkeypatch.setenv("TRIAGE_SEVERITY_POLICY", "v4")
    assert policy_version() == "v4" and enforces_ceiling() and not shows_ceiling() and has_round_memory()
    assert not has_round_memory("v3") and not has_round_memory("v1")


def test_v4_instructions_add_only_precedence_and_memory():
    from triage_agents.agents import critic, report_writer
    from triage_agents.severity_policy import SEVERITY_POLICY_V4, SEVERITY_PRECEDENCE
    for mod in (critic, report_writer):
        assert mod.INSTRUCTION_V4.endswith(SEVERITY_POLICY_V4) and "{" not in mod.INSTRUCTION_V4
        assert SEVERITY_PRECEDENCE not in mod.INSTRUCTION_V3  # v3 stays as measured
    assert report_writer.INSTRUCTION_V4 == report_writer.INSTRUCTION_V3 + SEVERITY_PRECEDENCE
    assert "5. If the request lists your earlier reviews" in critic.INSTRUCTION_V4
    assert "history for the SAME behavior decides" in SEVERITY_PRECEDENCE


def _flip_flop_run(monkeypatch, policy):
    """The HOLD2-17 pattern, scripted: the Critic asks for low, then for high, then approves."""
    import asyncio

    from triage_agents.agents.critic import build_critic
    from triage_agents.agents.report_writer import build_report_writer
    from triage_agents.pipeline import build_pipeline
    from triage_agents.runner import run_agent

    from .fakes import ScriptedLlm, say
    from .test_pipeline_offline import ALERT, MERGED, SEEDED_EVIDENCE, call, draft, fake_supervisor

    monkeypatch.setenv("TRIAGE_SEVERITY_POLICY", policy)
    writer = ScriptedLlm(script=[say(json.dumps(draft(severity=s))) for s in ("high", "low", "high")])
    asks = [{"verdict": "revise", "issues": [{"kind": "severity_mismatch", "detail": "authorized exercise: use low"}]},
            {"verdict": "revise", "issues": [{"kind": "severity_mismatch", "detail": "beaconing requires high"}]},
            {"verdict": "approve", "issues": []}]
    critic = ScriptedLlm(script=[say(json.dumps(a)) for a in asks])
    pipeline = build_pipeline(supervisor=fake_supervisor([call("set_model_response", **MERGED)]),
                              report_writer=build_report_writer(writer), critic=build_critic(critic))
    result = asyncio.run(run_agent(pipeline, ALERT, initial_state=SEEDED_EVIDENCE))
    texts = [" ".join(p.text or "" for c in r.contents for p in c.parts or []) for r in critic.requests]
    return result, texts


def test_v4_critic_sees_its_earlier_reviews(monkeypatch):
    result, texts = _flip_flop_run(monkeypatch, "v4")
    assert result.ok, result.error
    assert "Your earlier reviews" not in texts[0]  # nothing to remember in round 0
    assert "Your review of draft 1 (severity high): revise" in texts[1] and "use low" in texts[1]
    assert "use low" in texts[2] and "beaconing requires high" in texts[2]
    assert result.state["draft_severities"] == ["high", "low", "high"]
    assert [h["verdict"] for h in result.state["critic_history"]] == ["revise", "revise", "approve"]


def test_v3_critic_requests_are_unchanged(monkeypatch):
    result, texts = _flip_flop_run(monkeypatch, "v3")
    assert result.ok and len(texts) == 3
    assert not any("Your earlier reviews" in t for t in texts)
    assert result.state["draft_severities"] == ["high", "low", "high"]  # still recorded for the eval


def test_final_issues_respect_benign_history(monkeypatch):
    """finalize re-checks the last draft; it must pass the history tags too, or an authorized
    red-team beacon rated low is reported as a leftover checker issue."""
    import asyncio

    from triage_agents.agents.critic import build_critic
    from triage_agents.agents.report_writer import build_report_writer
    from triage_agents.pipeline import build_pipeline
    from triage_agents.runner import run_agent

    from .fakes import ScriptedLlm, say
    from .test_pipeline_offline import ALERT, MERGED, SEEDED_EVIDENCE, call, draft, ev, fake_supervisor

    monkeypatch.setenv("TRIAGE_SEVERITY_POLICY", "v3")
    state = {**SEEDED_EVIDENCE, "evidence_TI": SEEDED_EVIDENCE["evidence_TI"] + [
        ev("TI-3", "threat_intel_analyst", "ip seen in 1 past alert (benign_true_positive)", ["past_authorized_activity"])]}
    writer = ScriptedLlm(script=[say(json.dumps(draft(severity="low")))])
    critic = ScriptedLlm(script=[say(json.dumps({"verdict": "approve", "issues": []}))])
    pipeline = build_pipeline(supervisor=fake_supervisor([call("set_model_response", **MERGED)]),
                              report_writer=build_report_writer(writer), critic=build_critic(critic))
    result = asyncio.run(run_agent(pipeline, ALERT, initial_state=state))
    assert result.ok, result.error
    assert result.state["check_issues_v0"] == [] and result.state["final_issues"] == []
    assert result.state["report"]["severity"] == "low"
