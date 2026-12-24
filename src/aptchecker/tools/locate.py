"""Finds the code a finding talks about.

Auditors only name a function, a file and some lines. The source is already parsed, so having the model write it
out again would be slow and could introduce mistakes. Looking it up also shows when a name doesn't exist at all.
"""

from __future__ import annotations

import re

from ..models import Finding
from .solidity import FunctionInfo, SoliditySource
from .workspace import ContractWorkspace

WHOLE_CONTRACT = "(contract)"  # what slither findings and the injection scan use as well

MAX_QUOTED_LINES = 40


def attach_source(finding: Finding, ws: ContractWorkspace) -> str | None:
    """Fill in file, lines and code from the parsed source. Returns what's wrong if that isn't possible."""
    finding.code = ""
    finding.file = ws.canonical_file(finding.file)
    if finding.file and finding.file not in ws.files:
        return f"there is no file {finding.file!r}"
    given = finding.file or ws.path.name
    if _attach(finding, ws.files[given]):
        return None
    # the right name with the wrong file, typically an inherited function: move it if there's only one candidate
    elsewhere = [name for name, src in ws.files.items() if name != given and src.find_functions(finding.function_name)]
    if len(elsewhere) == 1:
        finding.file = "" if elsewhere[0] == ws.path.name else elsewhere[0]
        src = ws.files[elsewhere[0]]
        fn = _best_match(src.find_functions(finding.function_name), finding.lines)
        if not _inside(fn, finding.lines):
            finding.lines = []  # they were meant for the other file
        _attach(finding, src)
        return None
    if elsewhere:
        return f"{finding.function_name!r} is not in {given}, but in {' and '.join(elsewhere)}"
    return f"{given} has no {finding.function_name!r}"


def known_names(ws: ContractWorkspace, max_chars: int = 4000) -> str:
    rows = [f"{name}: {', '.join(dict.fromkeys(f.name for f in src.functions)) or 'none'}"
            for name, src in ws.files.items()]
    text = "; ".join(rows)
    return text if len(text) <= max_chars else text[:max_chars] + "..."


def _attach(finding: Finding, src: SoliditySource) -> bool:
    lines = [n for n in finding.lines if 1 <= n <= len(src.lines)]
    fn = _best_match(src.find_functions(finding.function_name), lines)
    if fn is not None:
        finding.code = fn.source
        finding.lines = lines or list(range(fn.start_line, fn.end_line + 1))
        return True
    name = re.split(r"[(\[]", finding.function_name.strip())[0].rsplit(".", 1)[-1].strip()
    if name.lower() in ("", "contract"):  # "" is also what's left of "(contract)"
        first = None
    elif (first := _declared_at(src, name)) is None:
        return False
    finding.lines = lines or ([first] if first else [])
    finding.code = "\n".join(src.lines[n - 1] for n in finding.lines[:MAX_QUOTED_LINES])
    return True


def _inside(fn: FunctionInfo, lines: list[int]) -> int:
    return sum(fn.start_line <= n <= fn.end_line for n in lines)


def _best_match(functions: list[FunctionInfo], lines: list[int]) -> FunctionInfo | None:
    # overloads, or the same name in several contracts: go by the lines, then prefer one with a body to an interface
    return max(functions, key=lambda fn: (_inside(fn, lines), fn.source.endswith("}")), default=None)


def _declared_at(src: SoliditySource, name: str) -> int | None:
    """Line of a contract, state variable, event...: the first mention outside functions and comments."""
    for m in re.finditer(rf"(?<![\w$]){re.escape(name)}(?![\w$])", src.masked):
        line = src.line_of(m.start())
        if src.function_at_line(line) is None:
            return line
    return None
