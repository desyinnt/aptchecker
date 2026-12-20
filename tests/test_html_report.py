import re

from aptchecker.agents.ranker import rank
from aptchecker.llm import AssistantTurn, ScriptedProvider, ToolCall
from aptchecker.models import AuditReport, CriticReview, Finding, StaticRun
from aptchecker.pipeline import AuditConfig, audit_contract
from aptchecker.report import to_html, write_report


def _report():
    hostile = Finding(id="F1", function_name="withdraw", vulnerability="Reentrancy <script>alert(1)</script>",
                      category="reentrancy", severity="high", lines=[20, 24], source="auditor:generalist",
                      reason='State is updated after the call. "Quoted" & <b>bold</b>',
                      code="function withdraw() { msg.sender.call{value: x}(\"\"); }")
    other = Finding(id="F2", function_name="deposit", vulnerability="Missing event", category="other",
                    severity="low", source="slither")
    reviews = [CriticReview(finding_id="F1", correctness=9, severity=8, profitability=7, verdict="confirmed",
                            criticism="Real; the balance is written after the external call.")]
    return AuditReport(contract="/x/Wallet.sol", provider="scripted", model="m", candidates=[hostile, other],
                       reviews=reviews, ranked=rank([hostile, other], reviews), errors=["mythril: timeout"],
                       static_runs=[StaticRun(tool="slither", ok=True, solc_version="0.4.26", findings=[other])])


def test_html_escapes_everything_from_the_model_and_the_code():
    page = to_html(_report())
    assert "<script>" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "<b>bold</b>" not in page and "&lt;b&gt;bold&lt;/b&gt;" in page
    assert "&quot;Quoted&quot; &amp;" in page


def test_html_has_the_table_and_details():
    page = to_html(_report())
    assert page.startswith("<!DOCTYPE html>") and page.rstrip().endswith("</html>")
    rows = re.findall(r"<tr><td class=\"num\">(\d+)</td>", page)
    assert rows == ["1", "2"]
    assert '<details id="f1" open>' in page and 'href="#f1"' in page
    assert "correctness 9/9" in page and "slither (solc 0.4.26): 1 finding(s)" in page
    assert "mythril: timeout" in page
    assert "<script" not in page.lower().replace("&lt;script", "")  # no scripts of our own either


def test_write_report_html(tmp_path):
    paths = write_report(_report(), tmp_path, ("html",))
    assert [p.name for p in paths] == ["Wallet.html"]
    assert "APTChecker audit" in paths[0].read_text()


def test_empty_report(tmp_path, wallet_path):
    def policy(role, system, transcript):
        return AssistantTurn(tool_calls=[ToolCall("", "submit_findings", {"findings": []})])
    cfg = AuditConfig(num_auditors=1, static_tools=(), static_mode="off", static_candidates=False)
    report = audit_contract(wallet_path, cfg, ScriptedProvider(policy))
    assert "No findings." in to_html(report)
