"""Agent loop and pipeline, driven by the scripted provider (no API calls)."""

import re

import pytest

from aptchecker.agents.auditor import FindingsSubmission
from aptchecker.agents.base import run_agent
from aptchecker.gate import audit_failed, blocking_findings
from aptchecker.llm import AssistantTurn, GenerationConfig, ScriptedProvider, ToolCall
from aptchecker.models import Finding, StaticRun
from aptchecker.pipeline import AuditConfig, audit_contract
from aptchecker.report import to_markdown
from aptchecker.tools.static import STATIC_TOOLS
from aptchecker.tools.workspace import ContractWorkspace

GOOD_FINDING = {
    "function_name": "migrateTo", "vulnerability": "Anyone can become creator and drain the wallet",
    "category": "access_control", "severity": "critical", "lines": [27, 28, 29], "code": "function migrateTo...",
    "reason": "initWallet is public, so anyone can set creator and then call migrateTo.",
    "exploit_scenario": "Call initWallet, then migrateTo(attacker).", "recommendation": "Use a constructor.",
}
SECOND_FINDING = {**GOOD_FINDING, "function_name": "withdraw", "vulnerability": "State update after transfer",
                  "category": "reentrancy", "severity": "low", "lines": [22, 23]}


def n_assistant(transcript):
    return sum(1 for e in transcript if e["type"] == "assistant")


def policy(role, system, transcript):
    turn = n_assistant(transcript)
    if role == "auditor":
        economic = "asset-flow" in transcript[0]["text"]
        if turn == 0:
            assert transcript[0]["type"] == "user" and "migrateTo" in transcript[0]["text"]
            return AssistantTurn(tool_calls=[ToolCall("", "get_function", {"name": "migrateTo", "contract": ""})],
                                 stop_reason="tool_use")
        if turn == 1:
            assert "to.transfer(this.balance)" in transcript[-1]["content"]
            if economic:  # first submission is malformed; the agent must be told and retry
                return AssistantTurn(tool_calls=[ToolCall("", "submit_findings", {"findings": "none"})])
        if turn == 2:
            assert transcript[-1]["is_error"]
        return AssistantTurn(tool_calls=[ToolCall("", "submit_findings",
                                                  {"findings": [GOOD_FINDING, SECOND_FINDING]})])
    if role == "critic":
        ids = re.findall(r"\[(F\d+)\]", transcript[0]["text"])
        first, rest = ids[:1], ids[1:]
        batch = first if turn == 0 else rest
        reviews = [{"finding_id": fid, "correctness": 9 if fid in ("F1", "F3") else 4, "severity": 8,
                    "profitability": 8, "verdict": "confirmed", "criticism": "ok"} for fid in batch]
        return AssistantTurn(tool_calls=[ToolCall("", "submit_reviews", {"reviews": reviews})])
    raise AssertionError(role)


def test_pipeline_end_to_end(wallet_path):
    provider = ScriptedProvider(policy)
    cfg = AuditConfig(num_auditors=2, static_tools=(), static_mode="off", static_candidates=False)
    report = audit_contract(wallet_path, cfg, provider)
    assert report.errors == []
    assert len(report.candidates) == 4
    assert [c.id for c in report.candidates] == ["F1", "F2", "F3", "F4"]
    assert {c.source for c in report.candidates} == {"auditor:generalist", "auditor:economic"}
    assert len(report.reviews) == 4  # critic finished over two submit calls
    # duplicates (same function + category) are merged and keep both sources
    assert len(report.ranked) == 2
    top = report.ranked[0]
    assert top.finding.function_name == "migrateTo" and top.rank == 1
    assert sorted(top.supporting_sources) == ["auditor:economic", "auditor:generalist"]
    assert top.score == 0.5 * 9 + 0.25 * 8 + 0.25 * 8
    traces = {t.agent: t for t in report.traces}
    assert traces["auditor:economic"].tool_calls == ["get_function", "submit_findings", "submit_findings"]


def test_no_critic_ranks_by_claimed_severity(wallet_path):
    provider = ScriptedProvider(policy)
    cfg = AuditConfig(num_auditors=1, static_tools=(), static_mode="off", static_candidates=False, use_critic=False)
    report = audit_contract(wallet_path, cfg, provider)
    assert report.reviews == []
    assert [r.finding.severity for r in report.ranked] == ["critical", "low"]


def _run(wallet_path, turns, max_turns=6):
    script = iter(turns)
    provider = ScriptedProvider(lambda role, system, transcript: next(script))
    ws = ContractWorkspace.load(wallet_path)
    submission = FindingsSubmission("auditor:test", top_k=5)
    trace = run_agent(provider, name="t", system="s", task="audit", tools=ws.tools(), submission=submission,
                      gen=GenerationConfig(), max_turns=max_turns)
    return submission, trace


def test_json_in_text_is_salvaged(wallet_path):
    import json

    text = "Here you go:\n" + json.dumps({"findings": [GOOD_FINDING]})
    submission, trace = _run(wallet_path, [AssistantTurn(text=text)])
    assert trace.error is None
    assert submission.result()[0].function_name == "migrateTo"


def test_nudges_then_gives_up(wallet_path):
    submission, trace = _run(wallet_path, [AssistantTurn(text="thinking...")] * 3)
    assert not submission.has_result()
    assert "without calling submit_findings" in trace.error
    assert trace.turns == 3


def test_refusal_is_reported(wallet_path):
    submission, trace = _run(wallet_path, [AssistantTurn(stop_reason="refusal", refusal_category="cyber")])
    assert "refused" in trace.error and "cyber" in trace.error


def test_tool_errors_go_back_to_the_model(wallet_path):
    turns = [AssistantTurn(tool_calls=[ToolCall("", "get_function", {"name": "nope", "contract": ""}),
                                       ToolCall("", "no_such_tool", {})]),
             AssistantTurn(tool_calls=[ToolCall("", "submit_findings", {"findings": []})])]
    submission, trace = _run(wallet_path, turns)
    assert trace.error is None and submission.result() == []
    assert trace.tool_calls == ["get_function", "no_such_tool", "submit_findings"]


def test_arguments_that_are_no_object_go_back_to_the_model(wallet_path):
    def model(role, system, transcript):
        if n_assistant(transcript) == 0:
            return AssistantTurn(tool_calls=[ToolCall("", "get_function", ["migrateTo"]),
                                             ToolCall("", "submit_findings", "none")])
        answers = [e["content"] for e in transcript if e["type"] == "tool_result"]
        assert answers == ["Could not parse arguments: tool arguments were not a JSON object"] * 2
        return AssistantTurn(tool_calls=[ToolCall("", "submit_findings", {"findings": [GOOD_FINDING]})])

    report = audit_contract(wallet_path, AuditConfig(num_auditors=1, static_tools=(), use_critic=False),
                            ScriptedProvider(model))
    assert report.errors == [] and [f.function_name for f in report.candidates] == ["migrateTo"]


def test_unreviewed_candidates_are_reported(wallet_path):
    def lazy_critic(role, system, transcript):
        if role == "critic":  # reviews only F1, then gives up
            if n_assistant(transcript) == 0:
                return AssistantTurn(tool_calls=[ToolCall("", "submit_reviews", {"reviews": [
                    {"finding_id": "F1", "correctness": 9, "severity": 9, "profitability": 9,
                     "verdict": "confirmed", "criticism": "ok"}]})])
            return AssistantTurn(text="done")
        return policy(role, system, transcript)

    cfg = AuditConfig(num_auditors=1, static_tools=(), static_mode="off", static_candidates=False, max_turns=4)
    report = audit_contract(wallet_path, cfg, ScriptedProvider(lazy_critic))
    assert any("did not review 1 candidate(s): F2" in e for e in report.errors)
    assert report.ranked[0].finding.id == "F1"


def test_missing_static_tool_is_reported_not_fatal(wallet_path, monkeypatch):
    monkeypatch.setattr("aptchecker.pipeline.tool_available", lambda name: False)
    cfg = AuditConfig(num_auditors=1, static_tools=("slither", "mythril"))
    report = audit_contract(wallet_path, cfg, ScriptedProvider(policy))
    assert any("slither is not installed" in e for e in report.errors)
    assert any("mythril is not installed" in e for e in report.errors)
    assert report.static_runs == [] and len(report.ranked) == 2


def test_builtin_detectors_need_nothing_installed(wallet_path, monkeypatch):
    monkeypatch.setattr("aptchecker.pipeline.tool_available", lambda name: False)
    report = audit_contract(wallet_path, AuditConfig(static_only=True))
    assert [run.tool for run in report.static_runs] == ["builtin"]
    assert "slither is not installed; continuing without it" in report.errors
    top = report.ranked[0].finding
    assert (top.source, top.function_name, top.category) == ("builtin", "initWallet", "access_control")
    assert audit_failed(report)  # Slither was asked for: for a CI gate this isn't a clean result
    assert not audit_failed(audit_contract(wallet_path, AuditConfig(static_only=True, static_tools=("builtin",))))


def test_static_runs_keep_a_fixed_order(wallet_path, monkeypatch):
    monkeypatch.setitem(STATIC_TOOLS, "slither", lambda *_, **__: StaticRun(tool="slither", ok=True))
    ws = ContractWorkspace.load(wallet_path)
    ws.static("slither")
    ws.static("builtin")
    assert [run.tool for run in ws.static_runs()] == ["builtin", "slither"]


@pytest.mark.parametrize("use_critic", [True, False])  # the same candidates, or comparing the two says little
def test_minor_builtin_findings_are_not_reviewed(wallet_path, monkeypatch, use_critic):
    def fake(tool):
        return lambda path, source=None, **options: StaticRun(tool=tool, ok=True, findings=[
            Finding(function_name=f"{tool}_{severity}", vulnerability="x", severity=severity, source=tool)
            for severity in ("high", "medium", "low", "informational")])

    for tool in ("builtin", "slither"):
        monkeypatch.setitem(STATIC_TOOLS, tool, fake(tool))
    monkeypatch.setattr("aptchecker.pipeline.tool_available", lambda name: True)
    cfg = AuditConfig(num_auditors=1, static_mode="off", use_critic=use_critic)
    report = audit_contract(wallet_path, cfg, ScriptedProvider(policy))
    static = [(c.source, c.severity) for c in report.candidates if not c.source.startswith("auditor:")]
    assert static == [(tool, severity) for tool in ("builtin", "slither")
                      for severity in ("high", "medium", "low", "informational")]
    minor = {"builtin_low", "builtin_informational"}
    if use_critic:
        reviewed = {r.finding_id for r in report.reviews}
        assert {c.function_name for c in report.candidates if c.id not in reviewed} == minor
        assert report.errors == []  # the critic didn't forget them
    # they are ranked all the same, so they're in every report format and in a baseline, and count for --fail-on
    ranked = {r.finding.function_name: r for r in report.ranked}
    assert minor <= set(ranked) and all(ranked[name].review is None for name in minor)
    assert "| unreviewed | `builtin_low` |" in to_markdown(report)
    blocking = {r.finding.function_name for r in blocking_findings(report, "low")}
    assert "builtin_low" in blocking and "builtin_informational" not in blocking
