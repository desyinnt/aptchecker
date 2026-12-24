"""scripts/static_baseline.py on a two-contract dataset with stored Slither results."""

import json
import runpy
import sys
from pathlib import Path

import pytest

from aptchecker.models import Finding, StaticRun

SCRIPT = Path(__file__).parents[1] / "scripts" / "static_baseline.py"


@pytest.fixture
def dataset(tmp_path, wallet_path, token_path):
    (tmp_path / "contracts").mkdir()
    labels = {}
    for i, (path, label, function) in enumerate([(wallet_path, "Access Control", "initWallet"),
                                                 (token_path, "Integer Overflow", "batchTransfer")]):
        (tmp_path / "contracts" / path.name).write_text(path.read_text())
        labels[path.stem] = {"label": label, "functions": [function], "source": ("cve", "swc")[i]}
    (tmp_path / "labels.json").write_text(json.dumps(labels))
    return tmp_path


def test_compares_tools_orders_and_the_merged_list(dataset, monkeypatch, capsys):
    stored = [Finding(function_name="deposit", vulnerability="a (High impact, Low confidence)", severity="high",
                      lines=[1], source="slither", evidence=["slither:a"]),
              Finding(function_name="initWallet", vulnerability="b (Medium impact, High confidence)", lines=[2],
                      severity="medium", category="access_control", source="slither", evidence=["slither:b"])]
    (dataset / "slither").mkdir()
    (dataset / "slither" / "Wallet.json").write_text(
        StaticRun(tool="slither", ok=True, findings=stored).model_dump_json())
    (dataset / "slither" / "Token.json").write_text(
        StaticRun(tool="slither", ok=False, error="compilation failed").model_dump_json())
    monkeypatch.setattr(sys, "argv", ["static_baseline.py", "--dataset", str(dataset), "--out", str(dataset),
                                      "--split"])
    monkeypatch.setattr(sys, "path", list(sys.path))
    runpy.run_path(str(SCRIPT), run_name="__main__")

    result = json.loads((dataset / "comparison.json").read_text())
    rows = {name: summary["all"] for name, summary in result["rows"].items()}
    assert list(rows) == ["builtin", "slither, old order", "slither", "builtin + slither"]
    assert rows["slither, old order"]["hit_at"]["1"] == 0 and rows["slither, old order"]["mrr"] == 0.25
    assert rows["slither"]["hit_at"]["1"] == 0.5 and rows["slither"]["failed"] == 1
    assert rows["builtin"]["hit_at"]["1"] == 1
    assert rows["builtin + slither"]["any_hit"] == 1 and rows["builtin + slither"]["failed"] == 0
    assert set(result["rows"]["slither"]) == {"all", "cve", "swc", "tuned on"}  # one each, so none held out
    assert not (dataset / "builtin").exists()  # they run in no time, so there's nothing to keep
    assert result["checks"]["slither"] == {"slither:a": {"findings": 1, "contracts": 1, "label": 0},
                                           "slither:b": {"findings": 1, "contracts": 1, "label": 1}}
    assert result["partly_failed"] == {"all": {"slither": 1}, "swc": {"slither": 1}, "tuned on": {"slither": 1}}
    merged = [line for line in capsys.readouterr().out.splitlines() if line.startswith("  builtin + slither")]
    assert [line.endswith("0 (1 without slither)") for line in merged] == [True, True, False, True]
    # all, swc, cve, tuned on
