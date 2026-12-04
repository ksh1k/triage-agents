"""Policy v5: the code history check decides whether past alerts explain this alert's behavior."""

import asyncio
import json
from pathlib import Path

import pytest

from triage_agents import history_check
from triage_agents.analysis.history import PastAlertsDB, build_db
from triage_agents.history_check import TECHNIQUE_CATEGORIES, history_ruling, technique_categories
from triage_agents.report_check import find_issues
from triage_agents.schemas import AlertBundle
from triage_agents.severity_policy import CRITICAL_CATEGORIES, HIGH_CATEGORIES, MEDIUM_CATEGORIES, policy_version

from .test_pipeline_offline import ALERT  # host WS-FIN-11, IP 198.51.100.23, cdn-sync.badupdate.example, upd.dll

ROOT = Path(__file__).resolve().parent.parent
BEACON = {"lolbin_execution", "c2_beacon"}


def past(alert_id, verdict, techniques, host="WS-OTHER-01", indicators=()):
    return {"alert_id": alert_id, "closed_at": "2026-11-01", "host": host, "title": f"{alert_id} title",
            "verdict": verdict, "severity": "low", "analyst_note": "",
            "indicators": [{"type": t, "value": v} for t, v in indicators], "techniques": techniques}


@pytest.fixture
def make_db(tmp_path):
    def make(*alerts):
        seed = tmp_path / "seed.json"
        seed.write_text(json.dumps({"alerts": list(alerts)}), encoding="utf-8")
        return PastAlertsDB(build_db(seed, tmp_path / "h.db"), seed)
    return make


def test_authorized_same_behavior_on_the_same_host_is_low(make_db):
    db = make_db(past("P-1", "benign_true_positive", ["T1071.001", "T1218.011"], host="WS-FIN-11"))
    r = history_ruling(ALERT, BEACON | {"past_authorized_activity"}, db)
    assert r["severity"] == "low" and r["unexplained"] == []
    assert r["matches"][0]["via"] == ["host WS-FIN-11"] and "authorized activity" in r["summary"]


def test_false_positive_for_the_same_ip_is_informational(make_db):
    db = make_db(past("P-1", "false_positive", ["T1071.001", "T1218"], indicators=[("ip", "198.51.100.23")]))
    assert history_ruling(ALERT, BEACON, db)["severity"] == "informational"


def test_a_matching_file_name_alone_never_counts(make_db):
    db = make_db(past("P-1", "benign_true_positive", ["T1071.001", "T1218.011"], indicators=[("filename", "upd.dll")]))
    r = history_ruling(ALERT, BEACON, db)
    assert r["severity"] is None and r["matches"] == [] and "file name alone" in r["summary"]


def test_a_queried_name_under_a_past_domain_counts(make_db):
    db = make_db(past("P-1", "benign_true_positive", ["T1071.001", "T1218"], indicators=[("domain", "badupdate.example")]))
    r = history_ruling(ALERT, BEACON, db)
    assert r["severity"] == "low" and "parent of a queried name" in r["matches"][0]["via"][0]


def test_a_past_confirmed_incident_blocks_lowering(make_db):
    db = make_db(past("P-1", "benign_true_positive", ["T1071.001", "T1218.011"], host="WS-FIN-11"),
                 past("P-2", "true_positive", ["T1071.001"], indicators=[("domain", "cdn-sync.badupdate.example")]))
    r = history_ruling(ALERT, BEACON, db)
    assert r["severity"] is None and "confirmed malicious" in r["summary"]


def test_behavior_the_past_alert_did_not_show_is_new_evidence(make_db):
    db = make_db(past("P-1", "benign_true_positive", ["T1071.001"], host="WS-FIN-11"))
    r = history_ruling(ALERT, BEACON, db)
    assert r["severity"] is None and r["unexplained"] == ["lolbin_execution"] and "new evidence" in r["summary"]


def test_history_for_a_different_behavior_is_ignored(make_db):
    db = make_db(past("P-1", "benign_true_positive", ["T1033", "T1087"], host="WS-FIN-11"))
    r = history_ruling(ALERT, BEACON, db)
    assert r["severity"] is None and r["matches"] == []


def test_weak_signals_only_leave_nothing_to_explain(make_db):
    db = make_db(past("P-1", "false_positive", ["T1071.001"], host="WS-FIN-11"))
    r = history_ruling(ALERT, {"suspicious_strings"}, db)
    assert r["severity"] is None and "no suspicious behavior" in r["summary"]


def test_authorized_plus_false_positive_together_is_low(make_db):
    db = make_db(past("P-1", "false_positive", ["T1071.001"], indicators=[("ip", "198.51.100.23")]),
                 past("P-2", "benign_true_positive", ["T1218.011"], host="WS-FIN-11"))
    r = history_ruling(ALERT, BEACON, db)
    assert r["severity"] == "low" and [m["alert_id"] for m in r["matches"]] == ["P-1", "P-2"]


def test_technique_mapping():
    assert technique_categories("t1218.011") == {"lolbin_execution"}  # falls back to the parent
    assert technique_categories("T1685.005") == {"log_clearing"}      # an exact entry beats the parent
    assert technique_categories("T1059.001") == set()                 # unknown: explains nothing
    known = CRITICAL_CATEGORIES | HIGH_CATEGORIES | MEDIUM_CATEGORIES
    assert set().union(*TECHNIQUE_CATEGORIES.values()) <= known


# ---------------------------------------------------------------- the real seed, held-out set 3 cases


def _hold3(alert_id: str) -> AlertBundle:
    return AlertBundle.model_validate_json((ROOT / "eval/heldout3/alerts" / f"{alert_id}.json").read_text())


@pytest.mark.parametrize("alert_id,categories,expected", [
    ("HOLD3-13", {"persistence"}, "low"),                       # authorized purple-team task, same host
    ("HOLD3-14", {"credential_theft"}, "low"),                  # authorized pentest, host history only
    ("HOLD3-15", {"dns_tunneling"}, "low"),                     # red-team tool, via its parent domain
    ("HOLD3-16", {"lolbin_execution"}, "low"),                  # mshta on the red-team host
    ("HOLD3-18", {"payload_download"}, "informational"),        # deployment agent, past false positive
    ("HOLD3-19", {"process_injection"}, "informational"),       # same hash, past false positive
    ("HOLD3-04", {"log_clearing"}, None),                       # control: host history is for discovery
    ("HOLD3-09", {"persistence"}, None),                        # control: file name of a past incident
    ("HOLD3-10", {"defense_tamper", "obfuscation"}, None),      # control: file name, different behavior
])
def test_held_out_3_cases_on_the_real_seed(alert_id, categories, expected):
    assert history_ruling(_hold3(alert_id), categories)["severity"] == expected


# ---------------------------------------------------------------- enforcement


def _draft(severity):
    return {"alert_id": "A", "severity": severity, "confidence": "medium", "summary": "s",
            "claims": [{"text": "c", "evidence_ids": ["LN-1"]}], "techniques": [],
            "recommended_next_steps": ["x"]}


STRONG = {"key_findings": [{"description": "beacon", "evidence_ids": ["LN-1"], "signal": "strong"}]}


def test_checker_holds_the_draft_to_the_history_level():
    ruling = {"severity": "low"}
    issues = find_issues(_draft("high"), {"LN-1"}, merged=STRONG, history=ruling)
    assert [i["kind"] for i in issues] == ["severity_mismatch"] and "HX-1" in issues[0]["detail"]
    assert find_issues(_draft("low"), {"LN-1"}, merged=STRONG, history=ruling) == []  # strong signal excused


def test_v5_ignores_history_tags_the_code_check_did_not_confirm():
    """Under v3 a past_authorized_activity tag (even from a file-name match) excuses a low level;
    under v5 only the code ruling can."""
    tags = {"c2_beacon", "past_authorized_activity"}
    assert find_issues(_draft("low"), {"LN-1"}, merged=STRONG, categories=tags) == []
    v5 = find_issues(_draft("low"), {"LN-1"}, merged=STRONG, categories=tags, history={"severity": None})
    assert [i["kind"] for i in v5] == ["severity_mismatch"]


def test_v5_instructions_add_only_the_history_paragraph(monkeypatch):
    from triage_agents.agents import critic, report_writer
    from triage_agents.severity_policy import HISTORY_IN_CODE, decides_history_in_code, has_round_memory
    for mod in (critic, report_writer):
        assert mod.INSTRUCTION_V5 == mod.INSTRUCTION_V3 + HISTORY_IN_CODE and "{" not in mod.INSTRUCTION_V5
        assert HISTORY_IN_CODE not in mod.INSTRUCTION_V3
    monkeypatch.setenv("TRIAGE_SEVERITY_POLICY", "v5")
    assert policy_version() == "v5" and decides_history_in_code() and not has_round_memory()
    assert not decides_history_in_code("v3") and not decides_history_in_code("v4")


def _run(monkeypatch, make_db, policy, writer_severities):
    from triage_agents.agents.critic import build_critic
    from triage_agents.agents.report_writer import build_report_writer
    from triage_agents.pipeline import build_pipeline
    from triage_agents.runner import run_agent

    from .fakes import ScriptedLlm, say, user_texts
    from .test_pipeline_offline import MERGED, SEEDED_EVIDENCE, call, draft, fake_supervisor

    db = make_db(past("P-1", "benign_true_positive", ["T1071.001", "T1218.011"], host="WS-FIN-11"))
    monkeypatch.setattr(history_check, "default_db", lambda: db)
    monkeypatch.setenv("TRIAGE_SEVERITY_POLICY", policy)
    writer = ScriptedLlm(script=[say(json.dumps(draft(severity=s))) for s in writer_severities])
    critic = ScriptedLlm(script=[say(json.dumps({"verdict": "approve", "issues": []}))] * 3)
    pipeline = build_pipeline(supervisor=fake_supervisor([call("set_model_response", **MERGED)]),
                              report_writer=build_report_writer(writer), critic=build_critic(critic))
    result = asyncio.run(run_agent(pipeline, ALERT, initial_state=SEEDED_EVIDENCE))
    return result, [" ".join(user_texts(r)) for r in writer.requests]


def test_v5_pipeline_records_and_enforces_the_history_level(monkeypatch, make_db):
    # The writer insists on high three times; the checker asks for low each round, then finalize sets it.
    result, texts = _run(monkeypatch, make_db, "v5", ["high", "high", "high"])
    assert result.ok, result.error
    assert "- HX-1: History check" in texts[0] and "HX-1" in texts[1]
    assert result.state["history_ruling"]["severity"] == "low"
    report = result.state["report"]
    assert report["severity"] == "low" and "history check (HX-1)" in report["policy_notes"][0]
    assert result.state["draft_severities"] == ["high", "high", "high"]


def test_v5_accepts_a_draft_at_the_history_level(monkeypatch, make_db):
    result, texts = _run(monkeypatch, make_db, "v5", ["low"])
    assert result.ok and result.state["report"]["severity"] == "low" and len(texts) == 1
    assert not result.state["report"].get("policy_notes") and result.state["final_issues"] == []


def test_v3_pipeline_has_no_history_check(monkeypatch, make_db):
    result, texts = _run(monkeypatch, make_db, "v3", ["high"])
    assert result.ok and "HX-1" not in texts[0] and "history_ruling" not in result.state
    assert result.state["report"]["severity"] == "high"
