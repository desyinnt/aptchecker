import re

from aptchecker import cli
from aptchecker.agents.ranker import rank
from aptchecker.gate import blocking_findings
from aptchecker.llm import AssistantTurn, ScriptedProvider, ToolCall
from aptchecker.models import AuditReport, CriticReview, Finding


def _report(verdict_high="confirmed", verdict_medium="plausible"):
    high = Finding(id="F1", function_name="migrateTo", vulnerability="Anyone can drain", severity="high",
                   category="access_control")
    medium = Finding(id="F2", function_name="deposit", vulnerability="Assert can fail", severity="medium",
                     category="assert_violation")
    low = Finding(id="F3", function_name="withdraw", vulnerability="No event", severity="low")
    reviews = [CriticReview(finding_id="F1", correctness=8, severity=8, profitability=7, verdict=verdict_high),
               CriticReview(finding_id="F2", correctness=6, severity=4, profitability=0, verdict=verdict_medium)]
    findings = [high, medium, low]
    return AuditReport(contract="Wallet.sol", provider="scripted", model="m", candidates=findings,
                       reviews=reviews, ranked=rank(findings, reviews))


def test_threshold_and_critic_rejections():
    report = _report()
    assert [r.finding.id for r in blocking_findings(report, "high")] == ["F1"]
    assert [r.finding.id for r in blocking_findings(report, "medium")] == ["F1", "F2"]
    assert len(blocking_findings(report, "low")) == 3  # F3 has no review, so it counts
    assert blocking_findings(_report(verdict_high="rejected"), "high") == []
    assert blocking_findings(report, "critical") == []


def _policy(severity):
    def policy(role, system, transcript):
        if role == "auditor":
            return AssistantTurn(tool_calls=[ToolCall("", "submit_findings", {"findings": [{
                "function_name": "migrateTo", "vulnerability": "Anyone can become creator and drain the wallet",
                "category": "access_control", "severity": severity, "lines": [27], "code": "...",
                "reason": "initWallet is public", "exploit_scenario": "", "recommendation": ""}]})])
        ids = re.findall(r"\[(F\d+)\]", transcript[0]["text"])
        return AssistantTurn(tool_calls=[ToolCall("", "submit_reviews", {"reviews": [
            {"finding_id": i, "correctness": 9, "severity": 9, "profitability": 8, "verdict": "confirmed",
             "criticism": "right"} for i in ids]})])
    return policy


def _run(monkeypatch, tmp_path, wallet_path, severity, *flags):
    monkeypatch.setattr(cli, "get_provider", lambda *a, **k: ScriptedProvider(_policy(severity)))
    return cli.main(["audit", str(wallet_path), "--out", str(tmp_path), "--auditors", "1", "--static", *flags])


def test_cli_exit_codes(monkeypatch, tmp_path, wallet_path, capsys):
    assert _run(monkeypatch, tmp_path, wallet_path, "critical", "--fail-on", "high") == 1
    err = capsys.readouterr().err
    assert "--fail-on high: 1 finding(s)" in err and "Wallet.sol: [critical] Anyone can become creator" in err
    assert _run(monkeypatch, tmp_path, wallet_path, "medium", "--fail-on", "high") == 0
    assert _run(monkeypatch, tmp_path, wallet_path, "critical") == 0  # no gate unless asked
