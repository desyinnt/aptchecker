"""Reusing slither/mythril results. The tools themselves are faked, so none of this needs them installed."""

import json
import os
from pathlib import Path

import pytest

from aptchecker import cli
from aptchecker.llm import AssistantTurn, ScriptedProvider, ToolCall
from aptchecker.models import Finding, StaticRun
from aptchecker.pipeline import AuditConfig, audit_contract
from aptchecker.tools import static, static_cache, workspace
from aptchecker.tools.static_cache import StaticCache, default_folder, open_static_cache
from aptchecker.tools.workspace import ContractWorkspace

SOLC = "0.4.26"  # what Wallet.sol's pragma resolves to


class FakeTool:
    def __init__(self, tool="slither", **run):
        self.calls = 0
        self.tool = tool
        self.run = {"ok": True, "solc_version": SOLC, "duration_s": 3.0, "findings": [
            Finding(function_name="withdraw", vulnerability="reentrancy-eth", source=tool)], **run}

    def __call__(self, path, source, **options):
        self.calls += 1
        return StaticRun(tool=self.tool, **self.run)


@pytest.fixture
def slither(monkeypatch):
    fake = FakeTool()
    monkeypatch.setitem(workspace.STATIC_TOOLS, "slither", fake)
    monkeypatch.setattr(static_cache, "tool_version", lambda tool: "1.0")
    monkeypatch.setattr(static_cache, "_compiler", lambda: None)
    return fake


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / "project"
    (folder / "lib").mkdir(parents=True)
    (folder / "A.sol").write_text('pragma solidity ^0.4.24;\nimport "./lib/B.sol";\ncontract A is B {}\n')
    (folder / "lib/B.sol").write_text("contract B {}\n")
    return folder


def run(path, root, tool="slither", **options):
    ws = ContractWorkspace.load(path, {tool: options})
    ws.static_cache = StaticCache(root)
    return ws.static(tool)


def test_second_run_is_a_hit(slither, project, tmp_path):
    first, second = run(project / "A.sol", tmp_path / "c"), run(project / "A.sol", tmp_path / "c")
    assert slither.calls == 1 and not first.cached and second.cached
    assert second.findings == first.findings and second.solc_version == SOLC
    assert second.duration_s == 0  # nothing was run


def test_confidence_is_stored(slither, project, tmp_path):
    slither.run["findings"][0].confidence = "medium"
    run(project / "A.sol", tmp_path / "c")
    assert run(project / "A.sol", tmp_path / "c").findings[0].confidence == "medium" and slither.calls == 1


def test_builtin_detectors_are_never_stored(project, tmp_path):
    assert static_cache.tool_version("builtin") is None
    for _ in range(2):
        assert not run(project / "A.sol", tmp_path / "c", tool="builtin").cached
    assert not list((tmp_path / "c").rglob("*.json"))


def test_the_same_files_elsewhere_are_a_hit_too(slither, project, tmp_path):
    run(project / "A.sol", tmp_path / "c")
    moved = project.rename(tmp_path / "elsewhere")
    assert run(moved / "A.sol", tmp_path / "c").cached


def _edit_main(project, monkeypatch):
    (project / "A.sol").write_text((project / "A.sol").read_text() + "// new\n")


def _edit_import(project, monkeypatch):
    (project / "lib/B.sol").write_text("contract B { uint x; }\n")


def _rename_import(project, monkeypatch):
    (project / "lib/B.sol").rename(project / "lib/C.sol")
    (project / "A.sol").write_text((project / "A.sol").read_text().replace("B.sol", "C.sol"))


def _other_tool_version(project, monkeypatch):
    monkeypatch.setattr(static_cache, "tool_version", lambda tool: "1.1")


def _other_compiler(project, monkeypatch):
    monkeypatch.setattr(static_cache, "_compiler", lambda: ["/usr/bin/solc", 1, 2])


def _our_own_code(project, monkeypatch):
    monkeypatch.setattr(static_cache, "_our_code", lambda: "changed")


@pytest.mark.parametrize("change", [_edit_main, _edit_import, _rename_import, _other_tool_version, _other_compiler,
                                    _our_own_code])
def test_changes_that_need_a_new_run(slither, project, tmp_path, monkeypatch, change):
    run(project / "A.sol", tmp_path / "c")
    change(project, monkeypatch)
    assert not run(project / "A.sol", tmp_path / "c").cached and slither.calls == 2


def test_options_are_part_of_the_key(slither, project, tmp_path):
    run(project / "A.sol", tmp_path / "c")
    assert not run(project / "A.sol", tmp_path / "c", include_informational=True).cached
    assert run(project / "A.sol", tmp_path / "c", include_informational=True).cached


def test_remappings_are_part_of_the_key_but_not_where_they_live(slither, tmp_path):
    def make(name, target):
        folder = tmp_path / name
        (folder / target).mkdir(parents=True)
        (folder / target / "T.sol").write_text("contract T {}\n")
        (folder / "remappings.txt").write_text(f"@x/={target}/\n")
        (folder / "A.sol").write_text('pragma solidity ^0.4.24;\nimport "@x/T.sol";\ncontract A is T {}\n')
        assert ContractWorkspace.load(folder / "A.sol").remappings
        return run(folder / "A.sol", tmp_path / "c")

    assert not make("one", "deps").cached
    assert make("two", "deps").cached
    assert not make("three", "vendor").cached


@pytest.mark.parametrize("result", [dict(ok=False, error="timeout after 300s"), dict(solc_version=None),
                                    dict(solc_version="0.8.30")])
def test_failures_and_the_wrong_compiler_are_not_stored(slither, project, tmp_path, result):
    slither.run.update(result)
    run(project / "A.sol", tmp_path / "c")
    assert not run(project / "A.sol", tmp_path / "c").cached and slither.calls == 2


def test_mythril_runs_that_hit_their_time_limit_are_not_stored(slither, project, tmp_path, monkeypatch):
    mythril = FakeTool("mythril", duration_s=130.0)
    monkeypatch.setitem(workspace.STATIC_TOOLS, "mythril", mythril)
    for limit, cached in ((None, False), (100, False), (300, True)):
        options = {"execution_timeout": limit} if limit else {}  # 120 s unless told otherwise
        run(project / "A.sol", tmp_path / "c", "mythril", **options)
        assert run(project / "A.sol", tmp_path / "c", "mythril", **options).cached is cached


def test_a_file_edited_while_the_tool_runs_is_not_stored(slither, project, tmp_path):
    ws = ContractWorkspace.load(project / "A.sol")
    ws.static_cache = StaticCache(tmp_path / "c")
    before = (project / "A.sol").read_text()
    (project / "A.sol").write_text("contract Other {}\n")
    ws.static("slither")
    (project / "A.sol").write_text(before)
    assert not run(project / "A.sol", tmp_path / "c").cached


def test_missing_imports_and_unknown_versions_are_not_cached(slither, project, tmp_path, monkeypatch):
    monkeypatch.setattr(static_cache, "tool_version", lambda tool: None)
    run(project / "A.sol", tmp_path / "c")
    assert not run(project / "A.sol", tmp_path / "c").cached
    monkeypatch.setattr(static_cache, "tool_version", lambda tool: "1.0")
    (project / "lib/B.sol").unlink()
    run(project / "A.sol", tmp_path / "c")
    assert not run(project / "A.sol", tmp_path / "c").cached


@pytest.mark.parametrize("name", ["slither.config.json", "slither.conf.json", "slither.db.json",
                                  "export.sarif.sarifexplorer"])
def test_slither_config_and_triage_files_are_not_cached(slither, project, tmp_path, name):
    run(project / "A.sol", tmp_path / "c")
    # it may name any other file, so knowing its own content isn't enough
    (project / name).write_text('{"triage_database": "triage.json"}')
    assert not run(project / "A.sol", tmp_path / "c").cached
    assert not run(project / "A.sol", tmp_path / "c").cached
    (project / name).unlink()
    assert run(project / "A.sol", tmp_path / "c").cached


def test_an_import_that_could_be_two_files_is_not_cached(slither, tmp_path):
    folder = tmp_path / "project/contracts"
    for lib in (tmp_path / "project/lib", folder / "lib"):
        lib.mkdir(parents=True)
        (lib / "X.sol").write_text("contract X {}\n")
    (tmp_path / "project/.git").mkdir()
    (folder / "A.sol").write_text('pragma solidity ^0.4.24;\nimport "lib/X.sol";\ncontract A is X {}\n')
    # we load the one in the project root, solc the one next to A.sol
    assert list(ContractWorkspace.load(folder / "A.sol").files) == ["A.sol", "../lib/X.sol"]
    run(folder / "A.sol", tmp_path / "c")
    (folder / "lib/X.sol").write_text("contract X { uint changed; }\n")
    assert not run(folder / "A.sol", tmp_path / "c").cached
    (folder / "lib/X.sol").unlink()
    run(folder / "A.sol", tmp_path / "c")
    assert run(folder / "A.sol", tmp_path / "c").cached


@pytest.mark.parametrize("content", [b"{not json", b"\xff\xfe\x00", b"[]", b'{"findings": 3}', b""])
def test_damaged_entries_are_replaced(slither, project, tmp_path, content):
    run(project / "A.sol", tmp_path / "c")
    [entry] = (tmp_path / "c").rglob("*.json")
    entry.write_bytes(content)
    assert not run(project / "A.sol", tmp_path / "c").cached
    assert run(project / "A.sol", tmp_path / "c").cached
    assert not list((tmp_path / "c").rglob("*.tmp"))


def test_a_cache_that_cannot_be_written_is_no_problem(slither, project, tmp_path):
    root = tmp_path / "c"
    ws = ContractWorkspace.load(project / "A.sol")
    ws.static_cache = StaticCache(root)
    root.rmdir()
    root.write_text("a file where the folder should be")
    assert ws.static("slither").ok


# --- the version, without starting the tool


def _install(prefix, name="slither", version="0.10.0", dist="slither_analyzer"):
    (prefix / "bin").mkdir(parents=True)
    exe = prefix / "bin" / name
    exe.write_text("#!/bin/sh\nexit 1\n")
    exe.chmod(0o755)
    if version:
        info = prefix / "lib/python3.12/site-packages" / f"{dist}-{version}.dist-info"
        info.mkdir(parents=True)
        (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {dist.replace('_', '-')}\nVersion: {version}\n")
    return exe


def test_version_of_a_tool_in_another_environment(tmp_path, monkeypatch):
    exe = _install(tmp_path / "pipx/venvs/slither-analyzer")
    (tmp_path / "bin").mkdir()
    link = tmp_path / "bin/slither"
    link.symlink_to(exe)
    monkeypatch.setattr(static, "_executable", lambda name: str(link))
    assert static_cache.tool_version("slither") == "slither-analyzer 0.10.0"


def test_a_wrapper_script_has_no_version(tmp_path, monkeypatch):
    exe = _install(tmp_path / "shims", version=None)
    monkeypatch.setattr(static, "_executable", lambda name: str(exe))
    assert static_cache.tool_version("slither") is None
    # a package folder that has lost its metadata doesn't count either
    (tmp_path / "shims/lib/python3.12/site-packages/slither_analyzer-0.10.0.dist-info").mkdir(parents=True)
    assert static_cache.tool_version("slither") is None
    assert static_cache.tool_version("something-else") is None


def _add_plugin(folder):
    info = folder / "my_plugin-1.0.dist-info"
    info.mkdir(parents=True)
    (info / "entry_points.txt").write_text("[slither_analyzer.plugin]\nmine = my_plugin:make_plugin\n")


def _plugin_in_the_same_environment(tmp_path, monkeypatch):
    _add_plugin(tmp_path / "venv/lib/python3.12/site-packages")


def _plugin_on_pythonpath(tmp_path, monkeypatch):
    _add_plugin(tmp_path / "plugins")
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(["", str(tmp_path / "plugins")]))


def _plugin_in_the_user_folder(tmp_path, monkeypatch):
    _add_plugin(tmp_path / "user/lib/python3.12/site-packages")
    monkeypatch.setattr(static_cache.site, "getuserbase", lambda: str(tmp_path / "user"))


def _plugin_linked_to_its_sources(tmp_path, monkeypatch):
    _add_plugin(tmp_path / "sources")
    link = tmp_path / "venv/lib/python3.12/site-packages/my-plugin.egg-link"
    link.write_text(f"{tmp_path / 'sources'}\n.")


@pytest.mark.parametrize("add", [_plugin_in_the_same_environment, _plugin_on_pythonpath, _plugin_in_the_user_folder,
                                 _plugin_linked_to_its_sources])
def test_slither_with_plugins_is_not_cached(tmp_path, monkeypatch, add):
    exe = _install(tmp_path / "venv")
    monkeypatch.setattr(static, "_executable", lambda name: str(exe))
    monkeypatch.setattr(static_cache.site, "getuserbase", lambda: str(tmp_path / "nobody"))
    assert static_cache.tool_version("slither") == "slither-analyzer 0.10.0"
    add(tmp_path, monkeypatch)
    assert static_cache.tool_version("slither") is None


# --- where it is, and switching it off


def test_where_results_are_kept(tmp_path, monkeypatch):
    assert default_folder() == Path(os.environ["XDG_CACHE_HOME"]) / "aptchecker" / "static"
    assert open_static_cache(None, None) is None and open_static_cache("x", False) is None
    assert open_static_cache(str(tmp_path / "a"), None)._entries.root == tmp_path / "a" / "static"
    assert open_static_cache(str(tmp_path / "a"), True)._entries.root == tmp_path / "a" / "static"
    assert open_static_cache(None, True)._entries.root == default_folder()
    (tmp_path / "file").write_text("")
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "file"))  # like a home folder we can't write to
    assert open_static_cache(None, True) is None


def _without_model():
    return ScriptedProvider(lambda *_: AssistantTurn(tool_calls=[ToolCall("", "submit_findings", {"findings": []})]))


@pytest.fixture
def read_only():
    """Makes a folder read-only for the test."""
    changed = []

    def make(folder):
        changed.append(folder)
        folder.chmod(0o555)
        if os.access(folder, os.W_OK):
            pytest.skip("file permissions don't apply here")

    yield make
    for folder in changed:
        folder.chmod(0o755)


def test_a_cache_dir_we_cannot_write_to(slither, wallet_path, tmp_path, monkeypatch, read_only):
    monkeypatch.setattr("aptchecker.pipeline.tool_available", lambda name: True)
    # a cache made by a version that didn't have a folder for static results
    cache = tmp_path / "cache"
    cfg = AuditConfig(cache_dir=str(cache), static_cache=False, num_auditors=1, use_critic=False,
                      static_candidates=False)
    audit_contract(wallet_path, cfg, _without_model())
    read_only(cache)
    cfg.static_cache = None
    report = audit_contract(wallet_path, cfg, _without_model())
    assert report.errors == [] and report.traces[0].cached
    # nothing can be created below a file either
    (tmp_path / "file").write_text("")
    for folder in (cache, tmp_path / "file", tmp_path / "file/cache"):
        report = audit_contract(wallet_path, AuditConfig(cache_dir=str(folder), static_only=True))
        assert report.errors == [] and report.static_runs[0].ok


@pytest.mark.parametrize("cache_dir", [None, "cache"])
def test_a_read_only_cache_still_has_hits(slither, wallet_path, tmp_path, monkeypatch, read_only, cache_dir):
    cache_dir = cache_dir and str(tmp_path / cache_dir)
    folder = Path(cache_dir) / "static" if cache_dir else default_folder()

    def run_wallet(**options):
        ws = ContractWorkspace.load(wallet_path, {"slither": options})
        ws.static_cache = open_static_cache(cache_dir, True)
        return ws.static("slither")

    run_wallet()
    for path in [*(p for p in folder.rglob("*") if p.is_dir()), folder, folder.parent]:
        read_only(path)
    assert run_wallet().cached
    assert run_wallet(include_informational=True).ok and slither.calls == 2  # not stored, but no error


def test_command_line_reuses_results_unless_told_not_to(slither, wallet_path, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("aptchecker.pipeline.tool_available", lambda name: True)
    audit = ["audit", str(wallet_path), "--out", str(tmp_path / "out"), "--static-only", "--progress"]
    for argv, calls in ((audit, 1), (audit, 1), (["static", str(wallet_path)], 1), ([*audit, "--no-static-cache"], 2),
                        (["static", str(wallet_path), "--no-static-cache"], 3),
                        ([*audit, "--cache-dir", str(tmp_path / "mine")], 4)):
        assert cli.main(argv) == 0
        assert slither.calls == calls, argv
    assert "1 finding(s), reused from cache" in capsys.readouterr().err
    assert list((tmp_path / "mine/static").rglob("*.json"))
    report = json.loads((tmp_path / "out/Wallet.json").read_text())
    assert report["config"]["static_cache"] is True and str(default_folder()) not in json.dumps(report)


def test_the_library_only_caches_on_request(slither, wallet_path, monkeypatch):
    monkeypatch.setattr("aptchecker.pipeline.tool_available", lambda name: True)
    for _ in range(2):
        audit_contract(wallet_path, AuditConfig(static_only=True))
    assert slither.calls == 2 and not default_folder().exists()


def test_old_reports_still_load():
    assert StaticRun.model_validate({"tool": "slither", "ok": True}).cached is False
