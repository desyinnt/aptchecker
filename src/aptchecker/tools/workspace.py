"""Tools the agents can call while auditing one contract."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..models import StaticRun
from .solidity import SoliditySource
from .static import STATIC_TOOLS, summarize_for_agent

_EMPTY_OBJECT = {"type": "object", "properties": {}, "required": [], "additionalProperties": False}


@dataclass
class Tool:
    name: str
    description: str
    input_schema: dict
    handler: Callable[..., str]

    def __call__(self, arguments: dict[str, Any]) -> str:
        return self.handler(**(arguments or {}))


@dataclass
class ContractWorkspace:
    """One contract under audit, plus a per-contract cache of static-analysis runs."""

    path: Path
    source: SoliditySource
    static_options: dict[str, dict] = field(default_factory=dict)
    _static: dict[str, StaticRun] = field(default_factory=dict)
    _locks: dict[str, threading.Lock] = field(default_factory=lambda: {t: threading.Lock() for t in STATIC_TOOLS})

    @classmethod
    def load(cls, path: str | Path, static_options: dict[str, dict] | None = None) -> "ContractWorkspace":
        path = Path(path).resolve()
        return cls(path=path, source=SoliditySource.from_file(path), static_options=static_options or {})

    @property
    def name(self) -> str:
        return self.path.stem

    def static(self, tool: str) -> StaticRun:
        """Run a static analyzer once per contract; concurrent callers share the result."""
        with self._locks[tool]:
            if tool not in self._static:
                self._static[tool] = STATIC_TOOLS[tool](self.path, self.source, **self.static_options.get(tool, {}))
            return self._static[tool]

    def static_runs(self) -> list[StaticRun]:
        return list(self._static.values())

    # ------------------------------------------------------------------ tool handlers
    def _list_functions(self) -> str:
        outline = self.source.outline()
        pragma = self.source.pragma or "none"
        return f"pragma solidity {pragma}\n{outline or '(no contracts found)'}"

    def _get_function(self, name: str, contract: str = "") -> str:
        matches = self.source.find_functions(name, contract or None)
        if not matches:
            known = ", ".join(sorted({f.name for f in self.source.functions})) or "none"
            raise ValueError(f"No function named {name!r}. Known functions: {known}")
        return "\n\n".join(
            f"// {f.contract}.{f.name} ({f.kind}, {f.visibility}, lines {f.start_line}-{f.end_line})\n"
            + self.source.numbered(f.start_line, f.end_line) for f in matches)

    def _read_lines(self, start: int, end: int) -> str:
        start, end = int(start), int(end)
        if end < start:
            start, end = end, start
        end = min(end, start + 199)
        return self.source.numbered(start, end)

    def _search_code(self, pattern: str) -> str:
        hits = self.source.search(pattern)
        if not hits:
            return f"No lines match {pattern!r}."
        return "\n".join(f"{i} | {line}" for i, line in hits)

    def _run_static(self, tool: str) -> str:
        return summarize_for_agent(self.static(tool))

    # ------------------------------------------------------------------ tool registry
    def tools(self, static_tools: list[str] | tuple[str, ...] = ()) -> list[Tool]:
        tools = [
            Tool("list_functions",
                 "List every contract, function, modifier and constructor in the file with its visibility, "
                 "modifiers and line range.", _EMPTY_OBJECT, lambda: self._list_functions()),
            Tool("get_function",
                 "Return the full source of a function or modifier (with line numbers). Use the plain name, "
                 "e.g. 'transferFrom'; pass contract when several contracts define the same name.",
                 {"type": "object",
                  "properties": {"name": {"type": "string", "description": "Function or modifier name"},
                                 "contract": {"type": "string", "description": "Contract name, or empty string"}},
                  "required": ["name", "contract"], "additionalProperties": False},
                 lambda name, contract="": self._get_function(name, contract)),
            Tool("read_lines", "Return source lines start..end (inclusive, at most 200 lines) with line numbers.",
                 {"type": "object",
                  "properties": {"start": {"type": "integer"}, "end": {"type": "integer"}},
                  "required": ["start", "end"], "additionalProperties": False},
                 lambda start, end: self._read_lines(start, end)),
            Tool("search_code",
                 "Search the contract for a regular expression (case-insensitive) and return matching lines.",
                 {"type": "object", "properties": {"pattern": {"type": "string"}},
                  "required": ["pattern"], "additionalProperties": False},
                 lambda pattern: self._search_code(pattern)),
        ]
        descriptions = {
            "slither": "Run the Slither static analyzer (data-flow detectors: reentrancy, tx.origin, unchecked "
                       "calls, weak randomness, dangerous equality, ...). Results are hints with false positives; "
                       "Slither has no integer-overflow detector.",
            "mythril": "Run the Mythril symbolic-execution analyzer (integer overflow on pre-0.8 code, "
                       "unprotected Ether withdrawal or selfdestruct, reentrancy, assertion failures). Slow "
                       "(up to a few minutes); results are hints.",
        }
        for tool in static_tools:
            tools.append(Tool(f"run_{tool}", descriptions[tool], _EMPTY_OBJECT,
                              lambda t=tool: self._run_static(t)))
        return tools
