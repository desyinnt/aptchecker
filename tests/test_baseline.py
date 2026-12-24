"""--baseline, --static-only, and --fail-on when the audit itself didn't work."""

import json

import pytest

from aptchecker import cli
from aptchecker.agents.ranker import rank
from aptchecker.baseline import load_baseline, mark_known
from aptchecker.gate import audit_failed, blocking_findings
from aptchecker.llm import AssistantTurn, ScriptedProvider
from aptchecker.models import AgentTrace, AuditReport, CriticReview, Finding, StaticRun
from aptchecker.report import to_html, to_markdown, to_sarif
from aptchecker.tools import workspace

DRAIN = Finding(id="F1", function_name="migrateTo", vulnerability="Anyone can drain", severity="high",
                category="access_control", lines=[27])
REENTRANCY = Finding(id="F2", function_name="withdraw", vulnerability="Reentrancy", severity="high",
                     category="reentrancy", lines=[22])


def make_report(*findings, rejected=(), contract="/somewhere/Wallet.sol"):
    findings = [f.model_copy() for f in findings]
    reviews = [CriticReview(finding_id=i, correctness=1, severity=1, profitability=0, verdict="rejected")
               for i in rejected]
    return AuditReport(contract=contract, provider="scripted", model="m", candidates=findings, reviews=reviews,
                       ranked=rank(findings, reviews))


def save(path, report):
    path.write_text(report.model_dump_json())
    return path


def test_known_findings_stop_blocking(tmp_path):
    old = save(tmp_path / "old.json", make_report(DRAIN))
    # other lines and other wording, but still the same problem
    moved = DRAIN.model_copy(update={"lines": [40], "vulnerability": "initWallet is public"})
    report = make_report(moved, REENTRANCY, contract="/elsewhere/Wallet.sol")
    assert mark_known(report, load_baseline(old)) == 1
    assert [r.finding.id for r in blocking_findings(report, "high")] == ["F2"]
    states = {r["ruleId"]: r.get("baselineState") for r in to_sarif(report)["runs"][0]["results"]}
    assert sorted(states.values(), key=str) == [None, "unchanged"]
    assert "known" in to_markdown(report) and "known" in to_html(report)


def test_the_contract_in_front_of_a_name_makes_no_difference(tmp_path):
    qualified = REENTRANCY.model_copy(update={"id": "F3", "function_name": "Wallet.withdraw(uint256)"})
    assert make_report(REENTRANCY, qualified).ranked[0].merged_ids == ["F2", "F3"]
    old = save(tmp_path / "old.json", make_report(REENTRANCY))
    assert mark_known(make_report(qualified), load_baseline(old)) == 1


def test_a_rejected_finding_is_not_known(tmp_path):
    old = save(tmp_path / "old.json", make_report(DRAIN, rejected=["F1"]))
    report = make_report(DRAIN)
    assert mark_known(report, load_baseline(old)) == 0
    assert len(blocking_findings(report, "high")) == 1


def test_baseline_folder(tmp_path):
    save(tmp_path / "Wallet.json", make_report(DRAIN))
    save(tmp_path / "Other.json", make_report(REENTRANCY, contract="Other.sol"))
    (tmp_path / "metrics.json").write_text("{}")
    baseline = load_baseline(tmp_path)
    assert sorted(baseline) == ["Other.sol", "Wallet.sol"]
    assert mark_known(make_report(REENTRANCY), baseline) == 0  # it was in Other.sol, not here


def test_unusable_baselines(tmp_path, wallet_path, capsys):
    (tmp_path / "x.json").write_text("[]")
    for path in (tmp_path / "x.json", tmp_path):
        with pytest.raises(ValueError):
            load_baseline(path)
    argv = ["audit", str(wallet_path), "--out", str(tmp_path / "out"), "--static-only"]
    assert cli.main([*argv, "--baseline", str(tmp_path / "missing.json")]) == 2
    assert "--baseline" in capsys.readouterr().err


def fake_slither(ok=True):
    def run(path, source, **_):
        if not ok:
            return StaticRun(tool="slither", ok=False, error="solc exploded")
        return StaticRun(tool="slither", ok=True, findings=[DRAIN.model_copy(update={"source": "slither"})])
    return run


@pytest.fixture
def slither(monkeypatch):
    monkeypatch.setattr("aptchecker.pipeline.tool_available", lambda name: name == "slither")

    def no_model(*args, **kwargs):
        raise AssertionError("static-only mode asked for a model")

    monkeypatch.setattr(cli, "get_provider", no_model)
    return lambda ok=True: monkeypatch.setitem(workspace.STATIC_TOOLS, "slither", fake_slither(ok))


def test_static_only_with_gate_and_baseline(slither, tmp_path, wallet_path, capsys):
    slither()
    argv = ["audit", str(wallet_path), "--out", str(tmp_path), "--static-only", "--static", "slither",
            "--fail-on", "high"]
    assert cli.main([*argv, "--progress"]) == 1
    err = capsys.readouterr().err
    assert "static analysis only" in err and "1 finding(s)" in err
    report = json.loads((tmp_path / "Wallet.json").read_text())
    assert report["model"] == "static-only" and report["traces"] == [] and report["errors"] == []
    # same folder for the baseline and the new report: it has to be read before it's overwritten
    assert cli.main([*argv, "--baseline", str(tmp_path)]) == 0
    assert "1 of 1 finding(s) were already in the baseline" in capsys.readouterr().err


def test_a_failed_audit_does_not_pass_the_gate(slither, tmp_path, capsys):
    slither(ok=False)
    clean = tmp_path / "Clean.sol"
    clean.write_text("pragma solidity ^0.8.0;\ncontract Clean {}\n")
    # the built-in detectors finding nothing doesn't make up for the Slither run that failed
    for tools in (["slither"], ["builtin", "slither"]):
        argv = ["audit", str(clean), "--out", str(tmp_path), "--static-only", "--static", *tools]
        assert cli.main(argv) == 0
        assert cli.main([*argv, "--fail-on", "high"]) == 2
        assert "the audit itself failed" in capsys.readouterr().err
    assert cli.main(["audit", str(clean), "--out", str(tmp_path), "--static-only", "--static", "builtin",
                     "--fail-on", "low"]) == 0


def test_gate_when_every_auditor_fails(monkeypatch, tmp_path, wallet_path):
    refusing = ScriptedProvider(lambda *_: AssistantTurn(stop_reason="refusal", refusal_category="cyber"))
    monkeypatch.setattr(cli, "get_provider", lambda *a, **k: refusing)
    assert cli.main(["audit", str(wallet_path), "--out", str(tmp_path), "--static", "--fail-on", "low"]) == 2


def test_one_working_auditor_is_enough():
    report = make_report(DRAIN)
    report.traces = [AgentTrace(agent="auditor:a", error="refused"), AgentTrace(agent="auditor:b")]
    assert not audit_failed(report)
    report.traces[1].error = "refused"
    assert audit_failed(report)
