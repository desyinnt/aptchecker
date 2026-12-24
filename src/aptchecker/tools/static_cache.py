"""Keep slither and mythril results on disk, so an unchanged contract isn't analysed again.

Unlike agent runs these are reproducible, so the command line and the web UI do this by default, in the user's
cache folder (or below --cache-dir, if given). Library users have to ask for it.

A stale result would be worse than a slow one. The key therefore covers the sources, the versions of the tool and
of solc, the options and our code that turns the output into findings. When one of these can't be told for sure, or
something else has a say in the result (a slither config or triage file, a slither plugin, a second file an import
could mean), the tool simply runs. Failures and timeouts are never stored.
"""

from __future__ import annotations

import functools
import hashlib
import importlib.metadata
import inspect
import logging
import os
import shutil
import site
from pathlib import Path
from typing import Callable

from .. import models, taxonomy
from ..cache import DiskCache
from ..models import StaticRun
from . import solidity, static
from .workspace import MAX_FILES, ContractWorkspace

log = logging.getLogger("aptchecker")

# tool -> (executable, packages whose version matters)
_TOOLS = {"slither": ("slither", ("slither-analyzer", "crytic-compile")), "mythril": ("myth", ("mythril",))}
# Slither reads these from the contract's folder. The first two can point to further files.
_SLITHER_FILES = ("slither.config.json", "slither.conf.json", "slither.db.json", "export.sarif.sarifexplorer")
_SLITHER_PLUGINS = "slither_analyzer.plugin"  # entry point group


def default_folder() -> Path:
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "aptchecker" / "static"


def open_static_cache(cache_dir: str | None, enabled: bool | None) -> StaticCache | None:
    """`enabled` None means: only if there is a cache_dir."""
    if enabled is False or (enabled is None and cache_dir is None):
        return None
    try:
        if cache_dir:
            return StaticCache(Path(cache_dir) / "static")
        folder = default_folder()
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)  # findings quote the audited code
        return StaticCache(folder)
    except (OSError, RuntimeError) as exc:  # can't be created, or no home folder, as in some containers
        log.info("no cache for static analysis: %s", exc)
        return None


class StaticCache:
    def __init__(self, root: str | Path):
        self._entries = DiskCache(root)

    def run(self, tool: str, ws: ContractWorkspace, options: dict, runner: Callable[[], StaticRun]) -> StaticRun:
        """The stored result, or a new one from `runner`. `options` are the arguments the tool is called with."""
        solc = solidity.resolve_solc_version(ws.source.pragma) or static.DEFAULT_SOLC_VERSION
        key = self._key(tool, ws, options, solc)
        if key is None:
            return runner()
        stored = self._entries.get(key)
        if stored is not None:
            try:
                return StaticRun(**{**stored, "cached": True})
            except (TypeError, ValueError):
                pass  # damaged, so run the tool and overwrite it
        run = runner()
        if run.ok and run.solc_version == solc and not _cut_short(tool, options, run) and _unchanged(ws):
            self._entries.put(key, run.model_dump(exclude={"duration_s", "cached"}))
        return run

    def _key(self, tool: str, ws: ContractWorkspace, options: dict, solc: str) -> str | None:
        folder = ws.path.parent
        try:
            version = tool_version(tool)
            if version is None or not _all_inputs_known(ws, options):
                return None
            if tool == "slither" and any((folder / name).exists() for name in _SLITHER_FILES):
                return None
            return self._entries.key(tool=tool, version=version, solc=[solc, _compiler()], sources=ws.fingerprint(),
                                     options=_without_absolute_paths(options, folder), code=_our_code())
        except (OSError, ValueError) as exc:
            log.info("not caching %s: %s", tool, exc)
            return None


def tool_version(tool: str) -> str | None:
    """Read from the package metadata next to the executable, so the tool doesn't have to be started for it.

    That works for our own environment as well as for pipx, uv, conda or Homebrew. For a wrapper script (Docker, a
    pyenv shim) there's no way to tell, hence None. The same goes for slither with plugins."""
    executable, packages = _TOOLS.get(tool, ("", ()))
    found = static._executable(executable) if executable else None
    if found is None:
        return None
    folders = _package_folders(Path(found).resolve().parent.parent)
    versions = {f"{package} {dist.version}" for package in packages
                for dist in importlib.metadata.distributions(name=package, path=[*map(str, folders)]) if dist.version}
    if not any(v.startswith(packages[0] + " ") for v in versions):
        log.info("not caching %s: can't tell the version of %s", tool, found)
        return None
    if tool == "slither" and _has_plugins(folders):
        log.info("not caching slither: it has plugins, whose code we don't know")
        return None
    return ", ".join(sorted(versions))


def _package_folders(prefix: Path) -> list[Path]:
    return [*prefix.glob("lib*/python*/*-packages"), prefix / "Lib" / "site-packages"]


def _has_plugins(folders: list[Path]) -> bool:
    """Looks for slither plugins wherever its Python may find them."""
    folders = [*folders, *_package_folders(Path(site.getuserbase()))]
    folders += [Path(entry) for entry in os.environ.get("PYTHONPATH", "").split(os.pathsep) if entry]
    # `setup.py develop`, as in slither's own plugin example, only leaves a link to the sources
    folders += [Path(link.read_text(encoding="utf-8").split("\n")[0].strip())
                for folder in folders for link in folder.glob("*.egg-link")]
    return any(_SLITHER_PLUGINS in entries.read_text(encoding="utf-8", errors="replace")
               for folder in folders for entries in folder.glob("*-info/entry_points.txt"))


def _all_inputs_known(ws: ContractWorkspace, options: dict) -> bool:
    if ws.unresolved_imports or len(ws.files) >= MAX_FILES or _import_with_two_targets(ws):
        return False  # solc may use files that we didn't load
    folder = ws.path.parent
    root = Path(options.get("project_root") or folder)
    outside = any(os.path.relpath(folder / name, root).startswith("..") for name in ws.files)
    # then slither can't work on a copy of our files, and the project's own build tool decides what is compiled
    return not (outside and static._inside_framework_project(folder))


def _import_with_two_targets(ws: ContractWorkspace) -> bool:
    """`import "lib/X.sol"` can mean a file in the project root or next to the contract. We load the first, but solc
    takes the second if it runs in that folder."""
    folder = ws.path.parent
    for name, src in ws.files.items():
        for spec in src.imports:
            if not spec.startswith(("./", "../")):
                places = (ws.project_root or folder, folder, (folder / name).parent)
                if len({(place / spec).resolve() for place in places if (place / spec).is_file()}) > 1:
                    return True
    return False


def _compiler() -> list | None:
    # solc-select picks the version we ask for; without it, whatever solc is on PATH does the work
    if static._executable("solc-select"):
        return None
    solc = shutil.which("solc")
    if solc is None:
        return None
    info = os.stat(solc)
    return [os.path.realpath(solc), info.st_size, info.st_mtime_ns]


def _without_absolute_paths(options: dict, folder: Path) -> dict:
    # so that a second checkout, or the same upload in the web UI, gets the same key
    out = dict(options)
    if out.get("project_root"):
        out["project_root"] = os.path.relpath(out["project_root"], folder)
    if out.get("remappings"):
        pairs = [entry.split("=", 1) for entry in out["remappings"]]
        out["remappings"] = [f"{prefix}={os.path.relpath(target, folder)}" for prefix, target in pairs]
    return out


@functools.lru_cache(maxsize=None)
def _our_code() -> str:
    # the stored findings already went through these modules
    digest = hashlib.sha256()
    for module in (static, solidity, models, taxonomy):
        digest.update(Path(module.__file__).read_bytes())
    return digest.hexdigest()


def _cut_short(tool: str, options: dict, run: StaticRun) -> bool:
    """Mythril returns what it has when --execution-timeout is over, without saying so."""
    if tool != "mythril":
        return False
    default = inspect.signature(static.run_mythril).parameters["execution_timeout"].default
    return run.duration_s >= options.get("execution_timeout", default)


def _unchanged(ws: ContractWorkspace) -> bool:
    """False if a file was edited since we loaded it: the tool then saw something else than the key says."""
    try:
        return all(solidity.SoliditySource.from_file(ws.path.parent / name).text == src.text
                   for name, src in ws.files.items())
    except OSError:
        return False
