from pathlib import Path

from aptchecker import cli
from aptchecker.models import StaticRun
from aptchecker.tools import workspace
from aptchecker.tools.imports import ImportResolver, find_project_root, load_remappings
from aptchecker.tools.solidity import SoliditySource
from aptchecker.tools.static import normalize_slither, slither_command
from aptchecker.tools.workspace import ContractWorkspace

FIXTURES = Path(__file__).parent / "fixtures"
FOUNDRY = FIXTURES / "foundry"
HARDHAT = FIXTURES / "hardhat"


def test_project_root_and_remappings():
    assert find_project_root(FOUNDRY / "src") == FOUNDRY
    assert find_project_root(HARDHAT / "contracts") == HARDHAT
    # remappings.txt and foundry.toml are both read; longest prefix first
    assert load_remappings(FOUNDRY) == [("solmate/", (FOUNDRY / "lib/solmate/src").resolve()),
                                        ("@oz/", (FOUNDRY / "lib/oz").resolve())]


def test_remapping_context_is_dropped(tmp_path):
    (tmp_path / "remappings.txt").write_text("# comment\nsrc:@x/=lib/x/\nnot-a-remapping\n")
    assert load_remappings(tmp_path) == [("@x/", (tmp_path / "lib/x").resolve())]


def test_foundry_imports_resolve_through_remappings():
    ws = ContractWorkspace.load(FOUNDRY / "src/Token.sol")
    assert ws.imported_files == ["../lib/oz/token/ERC20.sol", "../lib/solmate/src/auth/Owned.sol"]
    assert ws.unresolved_imports == []
    assert ws.project_root == FOUNDRY.resolve()
    assert "_mint" in ws.render_sources()


def test_node_modules_packages_resolve_and_get_a_remapping():
    ws = ContractWorkspace.load(HARDHAT / "contracts/Vault.sol")
    assert ws.imported_files == ["../node_modules/@openzeppelin/contracts/access/Ownable.sol"]
    target = (HARDHAT / "node_modules/@openzeppelin/contracts").resolve().as_posix()
    assert ws.remappings == [f"@openzeppelin/contracts/={target}/"]


def test_unknown_packages_stay_unresolved():
    resolver = ImportResolver.for_file((FIXTURES / "project/WithMissing.sol").resolve())
    assert resolver.resolve("@openzeppelin/contracts/access/Ownable.sol",
                            (FIXTURES / "project/WithMissing.sol").resolve()) is None


def test_plain_files_run_slither_in_place(wallet_path, tmp_path):
    path = wallet_path.resolve()
    cwd, argv, base = slither_command("slither", path, None, None, None, tmp_path)
    assert cwd == base == path.parent and argv == ["slither", str(path), "--json", "-"]
    assert list(tmp_path.iterdir()) == []


def test_framework_projects_run_slither_on_a_scratch_copy(tmp_path):
    ws = ContractWorkspace.load(FOUNDRY / "src/Token.sol")
    cwd, argv, base = slither_command("slither", ws.path, ws.files, ws.remappings, ws.project_root, tmp_path)
    assert cwd == tmp_path and base == FOUNDRY.resolve()
    assert argv[:4] == ["slither", "src/Token.sol", "--json", "-"]
    assert argv[4:] == ["--solc-remaps", "solmate/=lib/solmate/src/ @oz/=lib/oz/"]
    copied = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*.sol"))
    assert copied == ["lib/oz/token/ERC20.sol", "lib/solmate/src/auth/Owned.sol", "src/Token.sol"]
    assert not (tmp_path / "foundry.toml").exists()  # so crytic-compile won't go looking for forge


def test_paths_reported_from_the_scratch_copy_map_back():
    ws = ContractWorkspace.load(FOUNDRY / "src/Token.sol")
    data = {"success": True, "results": {"detectors": [{
        "check": "missing-zero-check", "impact": "Low", "confidence": "Medium", "description": "x",
        "elements": [{"type": "function", "name": "constructor", "source_mapping": {
            "filename_relative": "lib/solmate/src/auth/Owned.sol", "lines": [6, 7, 8]}}]}]}}
    [finding] = normalize_slither(data, ws.source, files=ws.files, base=ws.project_root, root=ws.path.parent)
    assert finding.file == "../lib/solmate/src/auth/Owned.sol"
    assert "owner = _owner;" in finding.code


def test_single_contract_sources_are_untouched():
    src = SoliditySource.from_file(FIXTURES / "Wallet.sol")
    ws = ContractWorkspace.load(FIXTURES / "Wallet.sol")
    assert ws.remappings == [] and ws.files == {"Wallet.sol": ws.source}
    assert ws.render_sources() == src.numbered()


def test_static_command_passes_imports_and_remappings_on(monkeypatch, capsys):
    seen = {}

    def slither(path, source, **kwargs):
        seen.update(kwargs)
        return StaticRun(tool="slither", ok=True)

    monkeypatch.setitem(workspace.STATIC_TOOLS, "slither", slither)
    assert cli.main(["static", str(FOUNDRY / "src/Token.sol"), "--tools", "slither", "--json"]) == 0
    assert '"ok": true' in capsys.readouterr().out
    assert len(seen["files"]) == 3 and len(seen["remappings"]) == 2 and seen["project_root"] == FOUNDRY.resolve()
