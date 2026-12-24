"""The tools an agent gets for one contract: code navigation plus the static analyzers."""

from __future__ import annotations

import functools
import hashlib
import json
import os
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from ..models import StaticRun
from .facts import CodeFacts, facts_for
from .imports import ImportResolver
from .solidity import SoliditySource
from .static import STATIC_TOOLS, summarize_for_agent
from .textscan import GaveUp, quoted_path, shown_names

if TYPE_CHECKING:
    from .static_cache import StaticCache

_EMPTY_OBJECT = {"type": "object", "properties": {}, "required": [], "additionalProperties": False}

MAX_FILES = 40  # stop following imports after this many files


@dataclass
class Tool:
    name: str
    description: str
    input_schema: dict
    handler: Callable[..., str]

    def __call__(self, arguments: dict[str, Any]) -> str:
        return self.handler(**(arguments or {}))


def _collect_files(main: Path, main_src: SoliditySource,
                   resolver: ImportResolver) -> tuple[dict[str, SoliditySource], list[str]]:
    root = main.parent
    files = {main.name: main_src}
    unresolved: list[str] = []
    seen = {main}
    queue = [(main, main_src)]
    while queue:
        current, src = queue.pop(0)
        for spec in src.imports:
            target = resolver.resolve(spec, current)
            if target is None:
                if spec not in unresolved:
                    unresolved.append(spec)
                continue
            if target in seen:
                continue
            if len(files) >= MAX_FILES:
                if spec not in unresolved:
                    unresolved.append(spec)
                continue
            seen.add(target)
            imported = SoliditySource.from_file(target)
            files[Path(os.path.relpath(target, root)).as_posix()] = imported
            queue.append((target, imported))
    return files, unresolved


@dataclass
class ContractWorkspace:
    # one contract (plus whatever it imports) and its cached static runs
    path: Path
    source: SoliditySource
    static_options: dict[str, dict] = field(default_factory=dict)
    files: dict[str, SoliditySource] = field(default_factory=dict)  # display path -> source, audited file first
    unresolved_imports: list[str] = field(default_factory=list)  # or left out because of MAX_FILES
    remappings: list[str] = field(default_factory=list)  # "prefix=/abs/path/" for the compiler
    project_root: Path | None = None
    on_event: Callable[..., None] | None = None  # RunControl.emit, to report static runs
    static_cache: StaticCache | None = None
    stop: Callable[[], bool] | None = None  # says when the audit was cancelled
    facts: CodeFacts | GaveUp | None = None  # see facts_for
    facts_lock: threading.Lock = field(default_factory=threading.Lock)
    _static: dict[str, StaticRun] = field(default_factory=dict)
    _locks: dict[str, threading.Lock] = field(default_factory=lambda: {t: threading.Lock() for t in STATIC_TOOLS})

    def __post_init__(self) -> None:
        if not self.files:
            self.files = {self.path.name: self.source}

    @classmethod
    def load(cls, path: str | Path, static_options: dict[str, dict] | None = None,
             confine_to: str | Path | None = None) -> "ContractWorkspace":
        path = Path(path).resolve()
        source = SoliditySource.from_file(path)
        resolver = ImportResolver.for_file(path, Path(confine_to).resolve() if confine_to else None)
        files, unresolved = _collect_files(path, source, resolver)
        return cls(path=path, source=source, static_options=static_options or {}, files=files,
                   unresolved_imports=unresolved, remappings=resolver.compiler_remappings(),
                   project_root=resolver.root)

    @property
    def name(self) -> str:
        return self.path.stem

    @property
    def imported_files(self) -> list[str]:
        return [name for name in self.files if name != self.path.name]

    @functools.cached_property
    def shown_names(self) -> dict[str, str]:
        """What the prompts and the tools call the files."""
        return shown_names(self.files)

    @property
    def shown_name(self) -> str:
        return self.shown_names[next(iter(self.files))]

    def canonical_file(self, name: str) -> str:
        """Map what a model wrote in `file` to a key of self.files ("" for the audited file)."""
        name = (name or "").strip().replace("\\", "/")
        if name.startswith("./"):
            name = name[2:]
        if name not in self.files:
            name = next((key for key, shown in self.shown_names.items() if shown == name.strip("`")), name)
        if name in ("", self.path.name):
            return ""
        if name in self.files:
            return name
        same_base = [key for key in self.imported_files if key.rsplit("/", 1)[-1] == name.rsplit("/", 1)[-1]]
        return same_base[0] if len(same_base) == 1 else name

    def _source_for(self, file: str) -> SoliditySource:
        key = self.canonical_file(file)
        if key == "":
            return self.source
        if key not in self.files:
            raise ValueError(f"Unknown file {file!r}. Files: {', '.join(self.shown_names.values())}")
        return self.files[key]

    def fingerprint(self) -> str:
        """Changes when any loaded file does, also one that's too long to be shown to the agents."""
        digest = hashlib.sha256()
        for name, src in self.files.items():
            digest.update(json.dumps([name, src.text]).encode())
        return digest.hexdigest()

    def shown_files(self, max_lines: int = 1500) -> list[str]:
        """What fits in the prompt: the audited file, then its imports while there is room."""
        shown, used = [], 0
        for name, src in self.files.items():
            if not used or used + len(src.lines) <= max_lines:
                shown.append(name)
                used += len(src.lines)
        return shown

    def render_sources(self, max_lines: int = 1500) -> str:
        """Line-numbered source for the prompt."""
        if len(self.files) == 1:
            text = self.source.numbered()
        else:
            parts, shown = [], self.shown_files(max_lines)
            for name, src in self.files.items():
                if name not in shown:
                    parts.append(f"// ===== `{self.shown_names[name]}` ({len(src.lines)} lines, not shown: read it "
                                 "with get_function or read_lines) =====")
                    continue
                parts.append(f"// ===== `{self.shown_names[name]}` =====\n{src.numbered()}")
            text = "\n\n".join(parts)
        if self.unresolved_imports:
            missing = ", ".join(map(quoted_path, self.unresolved_imports))
            text += f"\n\n// imports that are not available here: {missing}"
        return text

    def static(self, tool: str) -> StaticRun:
        """At most one run per tool and contract; parallel callers wait for the same run."""
        with self._locks[tool]:
            if tool not in self._static:
                extra = {}
                if tool == "slither" and self.remappings:
                    extra = {"remappings": self.remappings, "project_root": self.project_root}
                emit = self.on_event or (lambda kind, **data: None)
                options = {**extra, **self.static_options.get(tool, {})}

                def analyse() -> StaticRun:
                    return STATIC_TOOLS[tool](self.path, self.source, files=self.files, **options)

                emit("static_start", tool=tool)
                run = self.static_cache.run(tool, self, options, analyse) if self.static_cache else analyse()
                self._static[tool] = run
                emit("static_done", tool=tool, ok=run.ok, findings=len(run.findings), error=run.error,
                     duration_s=round(run.duration_s, 2), cached=run.cached)
            return self._static[tool]

    def static_runs(self) -> list[StaticRun]:
        return [self._static[t] for t in STATIC_TOOLS if t in self._static]  # not in order of completion

    def _list_functions(self) -> str:
        blocks = []
        for name, src in self.files.items():
            header = f"// {self.shown_names[name]}\n" if len(self.files) > 1 else ""
            blocks.append(f"{header}pragma solidity {src.pragma or 'none'}\n{src.outline() or '(no contracts found)'}")
        return "\n\n".join(blocks)

    def _get_function(self, name: str, contract: str = "") -> str:
        out = []
        for file, src in self.files.items():
            prefix = f"{self.shown_names[file]}: " if len(self.files) > 1 else ""
            for f in src.find_functions(name, contract or None):
                out.append(f"// {prefix}{f.contract}.{f.name} ({f.kind}, {f.visibility}, lines "
                           f"{f.start_line}-{f.end_line})\n" + src.numbered(f.start_line, f.end_line))
        if not out:
            known = ", ".join(sorted({f.name for src in self.files.values() for f in src.functions})) or "none"
            raise ValueError(f"No function named {name!r}. Known functions: {known}")
        return "\n\n".join(out)

    def _read_lines(self, start: int, end: int, file: str = "") -> str:
        src = self._source_for(file)
        start, end = int(start), int(end)
        if end < start:
            start, end = end, start
        end = min(end, start + 199)
        return src.numbered(start, end)

    def _search_code(self, pattern: str) -> str:
        rows = []
        for file, src in self.files.items():
            prefix = f"{self.shown_names[file]}:" if len(self.files) > 1 else ""
            rows += [f"{prefix}{i} | {line}" for i, line in src.search(pattern)]
        return "\n".join(rows[:60]) if rows else f"No lines match {pattern!r}."

    def _run_static(self, tool: str) -> str:
        return summarize_for_agent(self.static(tool))

    def tools(self, static_tools: list[str] | tuple[str, ...] = ()) -> list[Tool]:
        tools = [
            Tool("list_functions",
                 "List every contract, function, modifier and constructor in the audited file and the files it "
                 "imports, with visibility, modifiers and line range.", _EMPTY_OBJECT, lambda: self._list_functions()),
            Tool("get_function",
                 "Return the full source of a function or modifier (with line numbers), searching all files. Use "
                 "the plain name, e.g. 'transferFrom'; pass contract when several contracts define the same name.",
                 {"type": "object",
                  "properties": {"name": {"type": "string", "description": "Function or modifier name"},
                                 "contract": {"type": "string", "description": "Contract name, or empty string"}},
                  "required": ["name", "contract"], "additionalProperties": False},
                 lambda name, contract="": self._get_function(name, contract)),
            Tool("read_lines", "Return lines start..end (inclusive, at most 200) of a file, with line numbers.",
                 {"type": "object",
                  "properties": {"start": {"type": "integer"}, "end": {"type": "integer"},
                                 "file": {"type": "string",
                                          "description": "Imported file as listed by list_functions, or empty "
                                                         "string for the audited file"}},
                  "required": ["start", "end", "file"], "additionalProperties": False},
                 lambda start, end, file="": self._read_lines(start, end, file)),
            Tool("search_code",
                 "Search all files for a regular expression (case-insensitive) and return matching lines.",
                 {"type": "object", "properties": {"pattern": {"type": "string"}},
                  "required": ["pattern"], "additionalProperties": False},
                 lambda pattern: self._search_code(pattern)),
            Tool("function_facts",
                 "Where a function, or a helper or modifier it uses, looks at msg.sender, writes state, calls other "
                 "contracts, moves value or does arithmetic that may wrap, which calls come before which writes, and "
                 "what couldn't be followed. Found by reading the text: it doesn't say whether a check is good enough, "
                 "so look at the lines. An empty name gives one line per externally callable function.",
                 {"type": "object",
                  "properties": {"name": {"type": "string", "description": "Function name, or empty string"},
                                 "contract": {"type": "string", "description": "Contract name, or empty string"}},
                  "required": ["name", "contract"], "additionalProperties": False},
                 lambda name="", contract="": facts_for(self).describe(name, contract)),
        ]
        descriptions = {
            "builtin": "Run the built-in source-level detectors (instant, no compiler needed): integer overflow before "
                       "0.8, misnamed constructors, missing access control, unprotected withdrawals, weak randomness, "
                       "unchecked calls, signature mistakes, ... Results are hints and can be wrong.",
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
