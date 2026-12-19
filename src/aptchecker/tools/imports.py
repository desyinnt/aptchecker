"""Resolving Solidity imports the way Foundry and Hardhat projects expect.

Order for a non-relative import like `@openzeppelin/contracts/access/Ownable.sol`:
  1. remappings (remappings.txt, or `remappings = [...]` in foundry.toml), longest prefix wins
  2. the path from the project root, then from the audited file's folder
  3. node_modules/, looked up from the importing file's folder towards the project root
Relative imports (`./`, `../`) always resolve from the importing file.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

_ROOT_MARKERS = ("foundry.toml", "remappings.txt", "hardhat.config.js", "hardhat.config.ts", "package.json",
                 ".git")


def find_project_root(start: Path, max_up: int = 8) -> Path:
    """Closest folder at or above `start` that looks like a project root; `start` if none is found."""
    current = start
    for _ in range(max_up):
        if any((current / marker).exists() for marker in _ROOT_MARKERS):
            return current
        if current.parent == current:
            break
        current = current.parent
    return start


def load_remappings(root: Path) -> list[tuple[str, Path]]:
    entries: list[str] = []
    txt = root / "remappings.txt"
    if txt.is_file():
        entries += [ln.strip() for ln in txt.read_text(encoding="utf-8").splitlines()
                    if ln.strip() and not ln.strip().startswith("#")]
    toml = root / "foundry.toml"
    if toml.is_file():
        # a full TOML parser isn't worth a dependency (no tomllib on 3.10); the array is all we need
        m = re.search(r"^\s*remappings\s*=\s*\[(.*?)\]", toml.read_text(encoding="utf-8"), re.S | re.M)
        if m:
            entries += re.findall(r"""["']([^"']+)["']""", m.group(1))
    out = set()
    for entry in entries:
        if "=" not in entry:
            continue
        prefix, target = entry.split("=", 1)
        if ":" in prefix:  # "context:prefix=target" - we don't track contexts, keep the prefix
            prefix = prefix.split(":", 1)[1]
        if prefix.strip():
            out.add((prefix.strip(), (root / target.strip()).resolve()))
    return sorted(out, key=lambda item: (-len(item[0]), item[0]))


def _package_prefix(spec: str) -> str:
    # "@openzeppelin/contracts/x.sol" -> "@openzeppelin/contracts/", "forge-std/Test.sol" -> "forge-std/"
    parts = spec.split("/")
    keep = 2 if spec.startswith("@") and len(parts) > 2 else 1
    return "/".join(parts[:keep]) + "/"


@dataclass
class ImportResolver:
    main_dir: Path
    root: Path
    remappings: list[tuple[str, Path]] = field(default_factory=list)
    # remappings we had to invent for node_modules packages, so the compiler can find them too
    node_modules: dict[str, Path] = field(default_factory=dict)

    @classmethod
    def for_file(cls, main: Path) -> "ImportResolver":
        root = find_project_root(main.parent)
        return cls(main_dir=main.parent, root=root, remappings=load_remappings(root))

    def resolve(self, spec: str, importer: Path) -> Path | None:
        if spec.startswith(("./", "../")):
            return _existing(importer.parent / spec)
        for prefix, target in self.remappings:
            if spec.startswith(prefix):
                hit = _existing(target / spec[len(prefix):])
                if hit:
                    return hit
        for base in (self.root, self.main_dir, importer.parent):
            hit = _existing(base / spec)
            if hit:
                return hit
        folder = importer.parent
        while True:
            hit = _existing(folder / "node_modules" / spec)
            if hit:
                prefix = _package_prefix(spec)
                self.node_modules.setdefault(prefix, (folder / "node_modules" / prefix).resolve())
                return hit
            if folder == self.root or folder.parent == folder:
                return None
            folder = folder.parent

    def compiler_remappings(self) -> list[str]:
        """`prefix=/abs/path/` strings for solc (and so for slither's --solc-remaps)."""
        pairs = list(self.remappings) + sorted(self.node_modules.items())
        return [f"{prefix}={target.as_posix().rstrip('/')}/" for prefix, target in pairs]


def _existing(path: Path) -> Path | None:
    path = path.resolve()
    return path if path.is_file() else None
