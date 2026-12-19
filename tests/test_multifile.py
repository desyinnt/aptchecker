import json
import re
from pathlib import Path

from aptchecker.cli import expand_contract_paths
from aptchecker.llm import AssistantTurn, ScriptedProvider, ToolCall
from aptchecker.pipeline import AuditConfig, audit_contract
from aptchecker.report import to_sarif
from aptchecker.tools.solidity import SoliditySource
from aptchecker.tools.static import normalize_slither
from aptchecker.tools.workspace import ContractWorkspace

FIXTURES = Path(__file__).parent / "fixtures"
PROJECT = FIXTURES / "project"


def test_imports_are_parsed_but_commented_ones_skipped():
    src = SoliditySource.from_file(PROJECT / "Main.sol")
    assert src.imports == ["./lib/Ownable.sol", "./lib/Math.sol"]
    assert SoliditySource('import * as M from "./M.sol";\nimport "./A.sol" as A;\n').imports == ["./M.sol", "./A.sol"]


def test_workspace_follows_imports():
    ws = ContractWorkspace.load(PROJECT / "Main.sol")
    assert list(ws.files) == ["Main.sol", "lib/Ownable.sol", "lib/Math.sol"]
    assert ws.imported_files == ["lib/Ownable.sol", "lib/Math.sol"]
    assert ws.unresolved_imports == []
    rendered = ws.render_sources()
    assert "// ===== lib/Ownable.sol =====" in rendered and "function transferOwnership" in rendered


def test_unresolved_imports_are_reported():
    ws = ContractWorkspace.load(PROJECT / "WithMissing.sol")
    assert ws.imported_files == ["lib/Math.sol"]
    assert ws.unresolved_imports == ["@openzeppelin/contracts/access/Ownable.sol"]
    assert ws.render_sources().endswith("not available here: @openzeppelin/contracts/access/Ownable.sol")


def test_single_file_rendering_is_unchanged(wallet_path):
    ws = ContractWorkspace.load(wallet_path)
    assert ws.files == {"Wallet.sol": ws.source}
    assert ws.render_sources() == ws.source.numbered()


def test_tools_work_across_files():
    ws = ContractWorkspace.load(PROJECT / "Main.sol")
    tools = {t.name: t for t in ws.tools()}
    assert "// lib/Ownable.sol" in tools["list_functions"]({})
    found = tools["get_function"]({"name": "transferOwnership", "contract": ""})
    assert found.startswith("// lib/Ownable.sol: Ownable.transferOwnership")
    assert "owner = newOwner;" in tools["read_lines"]({"start": 16, "end": 18, "file": "lib/Ownable.sol"})
    assert "owner = newOwner;" in tools["read_lines"]({"start": 16, "end": 18, "file": "Ownable.sol"})
    assert "lib/Math.sol:5 |" in tools["search_code"]({"pattern": "a \\+ b"})


def test_canonical_file_names():
    ws = ContractWorkspace.load(PROJECT / "Main.sol")
    assert ws.canonical_file("Main.sol") == ""
    assert ws.canonical_file("./lib/Ownable.sol") == "lib/Ownable.sol"
    assert ws.canonical_file("Math.sol") == "lib/Math.sol"


def test_slither_findings_point_at_the_imported_file():
    ws = ContractWorkspace.load(PROJECT / "Main.sol")
    data = json.loads((FIXTURES / "slither_project.json").read_text())
    [finding] = normalize_slither(data, ws.source, files=ws.files)
    assert finding.file == "lib/Ownable.sol"
    assert finding.function_name == "transferOwnership"
    assert "owner = newOwner;" in finding.code


def test_directories_expand_to_sol_files_without_deps():
    paths = expand_contract_paths([str(PROJECT)])
    assert [p.name for p in paths] == ["Main.sol", "WithMissing.sol"]  # lib/ is skipped
    assert expand_contract_paths([str(PROJECT / "Main.sol")]) == [PROJECT / "Main.sol"]


def test_pipeline_keeps_the_file_of_a_finding():
    seen = {}

    def policy(role, system, transcript):
        if role == "auditor":
            seen["task"] = transcript[0]["text"]
            return AssistantTurn(tool_calls=[ToolCall("", "submit_findings", {"findings": [{
                "function_name": "transferOwnership", "file": "./lib/Ownable.sol",
                "vulnerability": "Anyone can take ownership", "category": "access_control", "severity": "critical",
                "lines": [16, 17, 18], "code": "function transferOwnership(...)", "reason": "no onlyOwner",
                "exploit_scenario": "call it", "recommendation": "add onlyOwner"}]})])
        seen["critic"] = transcript[0]["text"]
        ids = re.findall(r"\[(F\d+)\]", transcript[0]["text"])
        return AssistantTurn(tool_calls=[ToolCall("", "submit_reviews", {"reviews": [
            {"finding_id": i, "correctness": 9, "severity": 9, "profitability": 8, "verdict": "confirmed",
             "criticism": "right"} for i in ids]})])

    cfg = AuditConfig(num_auditors=1, static_tools=(), static_mode="off", static_candidates=False)
    report = audit_contract(PROJECT / "Main.sol", cfg, ScriptedProvider(policy))
    assert "It imports 2 other file(s) (lib/Ownable.sol, lib/Math.sol)" in seen["task"]
    assert "`transferOwnership` in lib/Ownable.sol" in seen["critic"]
    top = report.ranked[0].finding
    assert top.file == "lib/Ownable.sol"
    location = to_sarif(report)["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "lib/Ownable.sol"
