import json
from pathlib import Path

from aptchecker.tools.solidity import SoliditySource
from aptchecker.tools.static import normalize_mythril, normalize_slither, summarize_for_agent
from aptchecker.models import Finding, StaticRun, claimed_score, sort_static

FIXTURES = Path(__file__).parent / "fixtures"


def test_slither_json(wallet_path):
    data = json.loads((FIXTURES / "slither_wallet.json").read_text())
    findings = normalize_slither(data, SoliditySource.from_file(wallet_path))
    # Real Slither 0.11 output: one Low finding plus three Informational ones (dropped by default).
    assert [f.evidence[0] for f in findings] == ["slither:missing-zero-check"]
    first = findings[0]
    assert first.function_name == "migrateTo"
    assert first.severity == "low"
    assert first.lines == [29]
    assert "to.transfer(this.balance)" in first.code
    with_info = normalize_slither(data, include_informational=True)
    assert len(with_info) == 4
    reentrancy = [f for f in with_info if f.evidence == ["slither:reentrancy-unlimited-gas"]][0]
    assert reentrancy.category == "reentrancy" and reentrancy.function_name == "withdraw"


def test_mythril_json(wallet_path):
    data = json.loads((FIXTURES / "mythril_wallet.json").read_text())
    findings = normalize_mythril(data, SoliditySource.from_file(wallet_path))
    assert [f.category for f in findings] == ["unprotected_withdrawal", "assert_violation"]
    assert findings[0].function_name == "migrateTo"
    assert findings[0].lines == [29]


def _slither_result(check, impact, confidence, line):
    return {"check": check, "impact": impact, "confidence": confidence, "description": check, "elements": [
        {"type": "function", "name": "withdraw", "source_mapping": {"lines": [line], "filename_relative": "W.sol"}}]}


def test_confidence_is_kept_and_used_for_the_order():
    data = {"results": {"detectors": [
        _slither_result("doubtful-high", "High", "Low", 1), _slither_result("likely-high", "High", "Medium", 9),
        _slither_result("sure-medium", "Medium", "High", 5), _slither_result("sure-high", "High", "High", 7),
        _slither_result("sure-low", "Low", "High", 2)]}}
    findings = normalize_slither(data)
    assert [(f.evidence[0].split(":")[1], f.confidence) for f in findings] == [
        ("sure-high", "high"), ("likely-high", "medium"), ("sure-medium", "high"), ("doubtful-high", "low"),
        ("sure-low", "high")]
    # results stored before the field existed only have the confidence in the title
    old = [Finding.model_validate({k: v for k, v in f.model_dump().items() if k != "confidence"}) for f in findings]
    assert [f.confidence for f in old] == [""] * 5
    assert [f.vulnerability for f in sort_static(old[::-1])] == [f.vulnerability for f in findings]


def test_unknown_confidence_counts_in_full():
    f = Finding(function_name="f", vulnerability="v", severity="high", confidence="Certain")
    assert f.confidence == "" and claimed_score(f) == 7


def test_summary_text():
    run = StaticRun(tool="slither", ok=False, error="compilation failed")
    assert "could not analyse" in summarize_for_agent(run)
    assert summarize_for_agent(StaticRun(tool="builtin", ok=True)).startswith("builtin reported no issues")
