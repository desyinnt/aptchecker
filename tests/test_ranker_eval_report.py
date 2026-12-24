from pathlib import Path

import pytest

from aptchecker.agents.ranker import RankerConfig, finding_key, rank
from aptchecker.eval import FindingView, Sample, evaluate_ranking, matches, summarize
from aptchecker.llm import AssistantTurn, ScriptedProvider, ToolCall
from aptchecker.models import AuditReport, CriticReview, Finding
from aptchecker.pipeline import AuditConfig, audit_contract
from aptchecker.report import to_html, to_markdown, to_sarif
from aptchecker.taxonomy import classify_text, label_categories
from aptchecker.tools.locate import home
from aptchecker.tools.workspace import ContractWorkspace


def F(fid, func, cat, source="auditor:generalist", sev="high", title="t"):
    return Finding(id=fid, function_name=func, vulnerability=title, category=cat, severity=sev, source=source,
                   reason="r")


def R(fid, c, s, p, verdict="confirmed"):
    return CriticReview(finding_id=fid, correctness=c, severity=s, profitability=p, verdict=verdict)


def test_rank_scores_dedupes_and_filters():
    findings = [F("F1", "transfer", "integer_overflow"), F("F2", "Token.transfer(address,uint256)", "integer_overflow",
                source="slither"), F("F3", "mint", "access_control"), F("F4", "burn", "logic_error")]
    reviews = [R("F1", 6, 6, 6), R("F2", 9, 9, 9), R("F3", 2, 2, 2, "rejected"), R("F4", 5, 5, 5)]
    ranked = rank(findings, reviews)
    assert [r.finding.id for r in ranked] == ["F2", "F4", "F3"]
    assert ranked[0].merged_ids == ["F2", "F1"] and ranked[0].score == 9.0
    no_rejects = rank(findings, reviews, RankerConfig(drop_rejected=True))
    assert "F3" not in [r.finding.id for r in no_rejects]
    no_dedupe = rank(findings, reviews, RankerConfig(dedupe=False))
    assert len(no_dedupe) == 4


def test_unreviewed_static_findings_are_ranked_by_severity_and_confidence():
    def static(fid, func, source, sev, confidence, cat="access_control"):
        f = F(fid, func, cat, source=source, sev=sev)
        f.confidence = confidence
        return f

    findings = [static("F1", "a", "slither", "high", "low"), static("F2", "b", "slither", "medium", "high"),
                static("F3", "c", "slither", "high", "medium"), static("F4", "d", "builtin", "high", "high"),
                static("F5", "c", "builtin", "high", "high"), F("F6", "e", "logic_error")]
    ranked = rank(findings, [])
    # an auditor's claim (F6) counts in full, and wins a tie
    assert [(r.finding.id, r.score) for r in ranked] == [("F6", 7), ("F4", 7), ("F5", 7), ("F2", 5), ("F1", 3.5)]
    # both tools reported c: the item keeps the better of the two scores
    assert ranked[2].merged_ids == ["F5", "F3"]
    # a critic's review replaces all that
    assert rank(findings[:2], [R("F1", 9, 9, 9)])[0].score == 9


def test_a_review_outranks_minor_findings_that_were_not_reviewed():
    minor = F("F1", "f", "unchecked_call", source="builtin", sev="low")
    other = F("F2", "g", "unchecked_call", source="builtin", sev="low")
    same = F("F3", "f", "unchecked_call")
    for review in (R("F3", 0, 0, 0, "rejected"), R("F3", 9, 9, 9)):
        ranked = rank([minor, other, same], [review])
        assert [r.rank for r in ranked] == [1, 2]
        merged = next(r for r in ranked if r.finding.function_name == "f")
        assert (merged.finding.id, merged.review, merged.merged_ids) == ("F3", review, ["F3", "F1"])
        assert merged.supporting_sources == ["auditor:generalist", "builtin"]
    # the rejected issue doesn't come back under another name
    rejected = R("F3", 0, 0, 0, "rejected")
    assert [r.finding.id for r in rank([minor, other, same], [rejected], RankerConfig(drop_rejected=True))] == ["F2"]
    # a finding that should have had a review (the critic failed) still counts at face value
    assert rank([F("F1", "f", "unchecked_call", source="slither"), same], [rejected])[0].finding.id == "F1"
    assert rank([minor, same], [])[0].finding.id == "F3"


TWO_BANKS = """contract Common {
    function close() public { }
    function sweep() public { }
}
contract Safe is Common {
    function withdraw() public { }
    function sweep() public { }
}
contract Bank is Common {
    function withdraw() public { }
}
contract Branch is Bank { }
contract Token { function transfer() public { } }
interface Any { function withdraw() external; function close() external; }
"""


@pytest.mark.parametrize("first, second, merged", [
    # name and lines of each finding
    (("Safe.withdraw", []), ("Bank.withdraw", []), False),
    (("withdraw", [6]), ("withdraw", [10]), False),
    (("withdraw", [6]), ("Bank.withdraw", []), False),
    (("Safe.withdraw", [6]), ("Safe.withdraw", [10]), False),  # one of them is about something else
    (("Safe.sweep", [7]), ("Common.sweep", [3]), False),  # overridden, so there are two of them
    (("(contract)", [5, 6, 7, 8]), ("(contract)", [9, 10, 11]), False),
    (("Safe.withdraw", []), ("withdraw", [6]), True),
    (("Safe.withdraw()", [6]), ("Safe.withdraw", []), True),
    (("withdraw", []), ("Bank.withdraw", [10]), True),
    (("(contract)", []), ("(contract)", [1]), True),
    # inherited: the code is in the base
    (("Bank.withdraw", [10]), ("Branch.withdraw", []), True),
    (("Safe.close", [2]), ("Bank.close", [2]), True),
    (("Common.close", []), ("Branch.close(uint256)", [2]), True),
    # lines of what it calls, in a contract without such a function
    (("Safe.sweep", [7]), ("Safe.sweep", [13]), True),
    (("sweep", [7]), ("Safe.sweep", [7, 13]), True),
    (("Bank.withdraw", [10]), ("Bank.withdraw", [14]), True),  # as declared in the interface
])
def test_two_contracts_with_the_same_function(tmp_path, first, second, merged):
    (tmp_path / "Banks.sol").write_text(TWO_BANKS)
    ws = ContractWorkspace.load(tmp_path / "Banks.sol")
    findings = [F(f"F{i}", name, "locked_ether") for i, (name, _) in enumerate((first, second), 1)]
    for f, (_, lines) in zip(findings, (first, second), strict=True):
        f.lines = lines
    for some in (findings, findings[::-1]):
        ranked = rank(some, [], home=lambda f: home(f, ws))
        assert [len(r.merged_ids) for r in ranked] == ([2] if merged else [1, 1])
    assert len({finding_key(f) for f in findings}) == 1  # so reports from before still match as a baseline


def test_a_finding_without_a_contract_joins_the_best_match(tmp_path):
    (tmp_path / "Banks.sol").write_text(TWO_BANKS)
    ws = ContractWorkspace.load(tmp_path / "Banks.sol")
    findings = [F("F1", "withdraw", "reentrancy", sev="low"), F("F2", "Safe.withdraw", "reentrancy", sev="high"),
                F("F3", "Bank.withdraw", "reentrancy", sev="critical"), F("F4", "Branch.withdraw", "reentrancy")]
    ranked = rank(findings, [], home=lambda f: home(f, ws))
    assert [r.merged_ids for r in ranked] == [["F3", "F4", "F1"], ["F2"]]


def test_a_rejected_finding_hides_minor_ones_of_the_same_contract_only(tmp_path):
    (tmp_path / "Banks.sol").write_text(TWO_BANKS)
    ws = ContractWorkspace.load(tmp_path / "Banks.sol")
    minor = [F(f"F{i}", name, "unchecked_call", source="builtin", sev="low")
             for i, name in enumerate(("Safe.withdraw", "Bank.withdraw", "withdraw"), 1)]
    rejected = F("F4", "Safe.withdraw", "unchecked_call")
    cfg = RankerConfig(drop_rejected=True)

    def left(findings, **how):
        return [r.merged_ids for r in rank([*findings, rejected], [R("F4", 0, 0, 0, "rejected")], cfg, **how)]

    assert left(minor[:2], home=lambda f: home(f, ws)) == [["F2"]]
    assert left(minor[2:], home=lambda f: home(f, ws)) == []  # may be the rejected one
    assert left(minor) == []
    # and a review only covers its own contract
    ranked = rank([*minor[:2], rejected], [R("F4", 6, 6, 6)], home=lambda f: home(f, ws))
    assert [r.merged_ids for r in ranked] == [["F4", "F1"], ["F2"]]


def test_the_audit_keeps_both(tmp_path):
    (tmp_path / "Banks.sol").write_text(TWO_BANKS)
    found = [{"function_name": name, "file": "", "vulnerability": "Reentrancy", "category": "reentrancy",
              "severity": "high", "lines": [line], "reason": "r", "exploit_scenario": "", "recommendation": ""}
             for name, line in (("Safe.withdraw", 6), ("Bank.withdraw", 10), ("Branch.withdraw", 10))]
    provider = ScriptedProvider(lambda *_: AssistantTurn(tool_calls=[
        ToolCall("", "submit_findings", {"findings": found})]))
    cfg = AuditConfig(num_auditors=1, static_tools=(), static_mode="off", use_critic=False)
    report = audit_contract(tmp_path / "Banks.sol", cfg, provider)
    assert [r.merged_ids for r in report.ranked] == [["F1"], ["F2", "F3"]]


def test_unknown_category_and_severity_are_normalized():
    f = Finding(function_name="f", vulnerability="v", category="Integer-Overflow", severity="Warning", lines="12")
    assert f.category == "integer_overflow" and f.severity == "low" and f.lines == [12]
    assert Finding(function_name="f", vulnerability="v", category="made_up").category == "other"
    assert CriticReview(finding_id="F1", correctness=12, severity="7.6", profitability=-3).correctness == 9


def test_taxonomy():
    assert "reentrancy" in classify_text("Re-entrancy in withdraw")
    assert "tx_origin" in classify_text("Authorization through tx.origin")
    assert label_categories("Integer Overflow in mintTokens") == {"integer_overflow"}
    assert "constructor_naming" in label_categories("Typo Constructor")


def _sample(label, functions=()):
    return Sample(id="x", path=Path("x.sol"), label=label, description="", source="cve", reference="",
                  functions=tuple(functions))


def test_matching_rules():
    s = _sample("Integer Overflow", ["batchTransfer"])
    assert matches(FindingView("batchTransfer(address[],uint256)", "Integer overflow in amount"), s)
    assert matches(FindingView("Token.batchTransfer", "Integer overflow"), s)
    assert not matches(FindingView("transfer", "Integer overflow"), s)  # wrong function
    assert not matches(FindingView("batchTransfer", "Reentrancy"), s)  # wrong category
    # the category field counts even when the title is vague
    assert matches(FindingView("batchTransfer", "Unsafe multiplication", category="integer_overflow"), s)
    # legacy findings without category: fall back to the first sentence of the reason
    assert matches(FindingView("batchTransfer", "Bug", reason="The product can overflow. Then..."), s)
    # code that defines the function also locates it
    assert matches(FindingView("(contract)", "overflow", code="function batchTransfer(address[] r) {"), s)


def test_topk_summary():
    s = _sample("Reentrancy")
    ranked = [FindingView("a", "Timestamp dependence"), FindingView("b", "Reentrancy in withdraw")]
    r = evaluate_ranking(s, ranked)
    assert r.first_hit_rank == 2 and not r.hit_at(1) and r.hit_at(3)
    summary = summarize([r, evaluate_ranking(s, [])])
    assert summary.hit_at[3] == 0.5 and summary.mrr == 0.25


def test_report_rendering():
    findings = [F("F1", "withdraw", "reentrancy", title="Reentrancy | in withdraw")]
    report = AuditReport(contract="/tmp/Wallet.sol", provider="scripted", model="m", candidates=findings,
                         reviews=[R("F1", 8, 7, 6)], ranked=rank(findings, [R("F1", 8, 7, 6)]))
    md = to_markdown(report)
    assert "| 1 | 7.25 | confirmed | `withdraw` | Reentrancy \\| in withdraw |" in md
    sarif = to_sarif(report)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "reentrancy"


def test_lines_with_gaps():
    def report(lines):
        finding = F("F1", "f", "other")
        finding.lines = lines
        return AuditReport(contract="C.sol", provider="p", model="m", candidates=[finding], ranked=rank([finding], []))

    for lines, text, region in (([5, 12], "(lines 5, 12)", (5, 5)), ([5, 6, 7], "(lines 5-7)", (5, 7)),
                                ([5], "(line 5)", (5, 5)), ([3, 4, 9, 20, 21], "(lines 3-4, 9, 20-21)", (3, 4))):
        assert text in to_markdown(report(lines)) and text in to_html(report(lines))
        found = to_sarif(report(lines))["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
        assert (found["startLine"], found["endLine"]) == region
    assert "line" not in to_markdown(report([])).lower().split("### 1.")[1]
    region = to_sarif(report([]))["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
    assert region == {"startLine": 1, "endLine": 1}
