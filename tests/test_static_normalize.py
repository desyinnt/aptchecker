import json
from pathlib import Path

from aptchecker.tools.solidity import SoliditySource
from aptchecker.tools.static import normalize_mythril, normalize_slither, summarize_for_agent
from aptchecker.models import StaticRun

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


def test_summary_text():
    run = StaticRun(tool="slither", ok=False, error="compilation failed")
    assert "could not analyse" in summarize_for_agent(run)
