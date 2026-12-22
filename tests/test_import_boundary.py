"""Imports come from untrusted code and end up in a prompt, so they must not reach just any file."""

import pytest

from aptchecker.tools.imports import find_boundary
from aptchecker.tools.workspace import ContractWorkspace

SECRET = "contract Secret { string key = 'do not leak'; }"


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


@pytest.fixture
def project(tmp_path):
    write(tmp_path / "outside/Secret.sol", SECRET)
    write(tmp_path / "outside/id_rsa", "PRIVATE KEY")
    write(tmp_path / "project/lib/ok/Ok.sol", "contract Ok {}")
    write(tmp_path / "project/remappings.txt", "@ok/=lib/ok/\n@out/=../outside/\n")
    return tmp_path / "project"


@pytest.mark.parametrize("spec", ["../../outside/Secret.sol", "../../outside/id_rsa", "@out/Secret.sol",
                                  "../linked/Secret.sol", "../linked.sol"])
def test_nothing_outside_the_project_is_read(project, spec):
    (project / "linked").symlink_to(project.parent / "outside")
    (project / "linked.sol").symlink_to(project.parent / "outside/id_rsa")
    main = write(project / "src/A.sol", f'import "{spec}";\nimport "@ok/Ok.sol";\ncontract A {{}}\n')
    ws = ContractWorkspace.load(main)
    assert list(ws.files) == ["A.sol", "../lib/ok/Ok.sol"]
    assert ws.unresolved_imports == [spec]
    assert "do not leak" not in ws.render_sources() and "PRIVATE KEY" not in ws.render_sources()
    assert ws.remappings == [f"@ok/={(project / 'lib/ok').as_posix()}/"]


def test_only_sol_files_even_inside_the_project(project):
    write(project / ".env", "KEY=abc")
    main = write(project / "src/A.sol", 'import "../.env";\ncontract A {}\n')
    assert ContractWorkspace.load(main).unresolved_imports == ["../.env"]


def test_a_monorepo_may_import_from_its_other_packages(tmp_path):
    write(tmp_path / ".git/HEAD", "")
    write(tmp_path / "packages/a/foundry.toml", "")
    write(tmp_path / "packages/b/B.sol", "contract B {}")
    main = write(tmp_path / "packages/a/A.sol", 'import "../b/B.sol";\ncontract A {}\n')
    assert find_boundary(tmp_path / "packages/a") == tmp_path
    assert ContractWorkspace.load(main).imported_files == ["../b/B.sol"]


def test_confine_to_beats_whatever_is_around_the_folder(tmp_path):
    write(tmp_path / ".git/HEAD", "")
    write(tmp_path / "remappings.txt", "@x/=./\n")
    write(tmp_path / "Secret.sol", SECRET)
    main = write(tmp_path / "upload/src/A.sol",
                 'import "../../Secret.sol";\nimport "@x/Secret.sol";\ncontract A {}\n')
    assert ContractWorkspace.load(main).imported_files != []
    ws = ContractWorkspace.load(main, confine_to=tmp_path / "upload")
    assert ws.imported_files == [] and len(ws.unresolved_imports) == 2
    assert ws.project_root == tmp_path / "upload"
