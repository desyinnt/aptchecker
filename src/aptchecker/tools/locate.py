"""Finds the code a finding talks about.

Auditors only name a function, a file and some lines. The source is already parsed, so having the model write it
out again would be slow and could introduce mistakes. Looking it up also shows when a name doesn't exist at all, or
exists more than once.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..models import Finding
from .solidity import SoliditySource
from .workspace import ContractWorkspace

WHOLE_CONTRACT = "(contract)"  # what slither findings and the injection scan use as well

MAX_QUOTED_LINES = 40
MAX_CHOICES = 10


@dataclass(frozen=True)
class _Place:
    """Something with the name we look for."""

    file: str
    contract: str  # "" if it's outside of them
    name: str
    lines: range
    around: range  # lines of the contract
    code: str = ""  # only for functions
    has_body: bool = True


def attach_source(finding: Finding, ws: ContractWorkspace) -> str | None:
    """Fill in file, lines and code from the parsed source. Returns what's wrong if that isn't possible.

    Several contracts may have a function of that name. An exact `Contract.function` decides, then the file, then the
    contract the lines are in, then having a body. If that leaves more than one, it's a problem too: code from the
    wrong contract would be worse than none."""
    finding.code = ""
    finding.file = ws.canonical_file(finding.file)
    if finding.file and finding.file not in ws.files:
        return f"there is no file {finding.file!r}"
    given = finding.file or ws.path.name
    lines = _valid(finding.lines, ws.files[given])
    contract, name = _split(finding.function_name)
    if name.lower() in ("", "contract"):  # "" is also what's left of "(contract)"
        finding.lines, finding.code = lines, _quote(ws.files[given], lines)
        return None
    everywhere = _places(ws, name)
    places = _in_contract(everywhere, contract, ws) if contract else everywhere
    if not places:
        hint = f", only {_choices(everywhere, ws)}" if everywhere else ""
        return f"{given} has no {finding.function_name!r}{hint}"
    if finding.file:
        places = [p for p in places if p.file == given] or places
    places = _nearest(places, given, lines)
    places = [p for p in places if p.has_body] or places
    if len(places) > 1:
        return f"{finding.function_name!r} could be {_choices(places, ws)}"

    place = places[0]
    src = ws.files[place.file]
    if place.file != given:  # typically an inherited function; the lines may have been meant for either file
        finding.file = "" if place.file == ws.path.name else place.file
        lines = _valid(finding.lines, src)
        lines = lines if any(n in place.lines for n in lines) else []
    finding.lines = lines or list(place.lines)
    finding.code = place.code or _quote(src, finding.lines)
    return None


def known_names(ws: ContractWorkspace, max_chars: int = 4000) -> str:
    rows = [f"{ws.shown_names[name]}: {', '.join(dict.fromkeys(f.name for f in src.functions)) or 'none'}"
            for name, src in ws.files.items()]
    text = "; ".join(rows)
    return text if len(text) <= max_chars else text[:max_chars] + "..."


def _split(name: str) -> tuple[str, str]:
    """'Token.transfer(address,uint256)' -> ('Token', 'transfer')"""
    contract, _, plain = re.split(r"[(\[]", name.strip())[0].rpartition(".")
    return contract.strip(), plain.strip()


def _valid(lines: list[int], src: SoliditySource) -> list[int]:
    return [n for n in lines if 1 <= n <= len(src.lines)]


def _quote(src: SoliditySource, lines: list[int]) -> str:
    return "\n".join(src.lines[n - 1] for n in lines[:MAX_QUOTED_LINES])


def _choices(places: list[_Place], ws: ContractWorkspace) -> str:
    # with the line, because overloaded functions have the same name even with the contract in front
    shown = [(f"{p.contract}." if p.contract else "") + p.name
             + (f" ({ws.shown_names[p.file]}, line {p.lines[0]})" if len(ws.files) > 1 else f" (line {p.lines[0]})")
             for p in places[:MAX_CHOICES]]
    return " or ".join(shown) + (" or others" if len(places) > MAX_CHOICES else "")


def home(finding: Finding, ws: ContractWorkspace) -> tuple[str, str] | None:
    """The contract whose function a finding names, and the one whose function its lines are in. If only one of them
    is known it counts for both; None if neither is.

    An inherited function belongs to the base that has the code, whichever contract it was reported for."""
    contract, name = _split(finding.function_name)
    functions = [f for src in ws.files.values() for f in src.find_functions(name)] if name else []
    functions = [f for f in functions if f.body_span] or functions  # not what an interface declares
    with_it = {f.contract for f in functions}
    if contract:
        bases = _bases(contract, ws)
        functions = [f for f in functions if f.contract == contract] or [f for f in functions if f.contract in bases]
    named = {f.contract for f in functions}
    src, lines = ws.files.get(finding.file or ws.path.name), set(finding.lines)
    there = [f for f in src.functions if not lines.isdisjoint(range(f.start_line, f.end_line + 1))] if src else []
    # lines in a contract without such a function are about something it calls, not about another issue
    there = [f for f in there if f.contract in with_it or not with_it]
    at = {f.contract for f in there if f.name == name} or {f.contract for f in there}

    by_name = _only(named & at) or _only(named) or contract
    by_lines = by_name if by_name in at else _only(at)
    return (by_name or by_lines, by_lines or by_name) if by_name or by_lines else None


def _only(names: set[str]) -> str:
    return next(iter(names)) if len(names) == 1 else ""


# --- where the name is


def _places(ws: ContractWorkspace, name: str) -> list[_Place]:
    """In all files: functions, modifiers, state variables, events and so on, else contracts."""
    for find in (_members, _contracts, _mentioned):
        places = [place for file, src in ws.files.items() for place in find(file, src, name)]
        if places:
            return places
    return []


def _members(file: str, src: SoliditySource, name: str) -> list[_Place]:
    around = {c.name: range(c.start_line, c.end_line + 1) for c in src.contracts}
    functions = [_Place(file, f.contract, f.name, range(f.start_line, f.end_line + 1), around[f.contract], f.source,
                        has_body=f.source.endswith("}")) for f in src.find_functions(name)]
    # a field of a struct may have the name of a function next to it
    taken = {f.contract for f in functions}
    return functions + [p for p in _declared(file, src, name) if p.contract not in taken]


def _contracts(file: str, src: SoliditySource, name: str) -> list[_Place]:
    return [_Place(file, "", name, range(c.start_line, c.start_line + 1), range(c.start_line, c.end_line + 1))
            for c in src.contracts if c.name == name]


def _declared(file: str, src: SoliditySource, name: str) -> list[_Place]:
    name_rx = re.escape(name)
    return _outside_functions(file, src, name, rf"\b(?:struct|enum|event|error|type)\s+{name_rx}(?![\w$])"
                                               rf"|(?<![\w$.]){name_rx}\s*(?:;|=(?![=>]))")


def _mentioned(file: str, src: SoliditySource, name: str) -> list[_Place]:
    return _outside_functions(file, src, name, rf"(?<![\w$]){re.escape(name)}(?![\w$])")


def _outside_functions(file: str, src: SoliditySource, name: str, pattern: str) -> list[_Place]:
    """The first match per contract, comments and strings aside."""
    found: dict[str, _Place] = {}
    for m in re.finditer(pattern, src.masked):
        line = src.line_of(m.start())
        if src.function_at_line(line) is None:
            contract, around = next(((c.name, range(c.start_line, c.end_line + 1)) for c in src.contracts
                                     if c.start_line <= line <= c.end_line), ("", range(0)))
            found.setdefault(contract, _Place(file, contract, name, range(line, line + 1), around))
    return list(found.values())


# --- which of them is meant


def _in_contract(places: list[_Place], contract: str, ws: ContractWorkspace) -> list[_Place]:
    """Those in the contract itself, else those it inherits."""
    exact = [p for p in places if p.contract == contract]
    if exact:
        return exact
    bases = _bases(contract, ws)
    return [p for p in places if p.contract in bases]


def _bases(contract: str, ws: ContractWorkspace) -> set[str]:
    direct: dict[str, set[str]] = {}
    for src in ws.files.values():
        for c in src.contracts:
            direct.setdefault(c.name, set()).update(c.bases)
    bases: set[str] = set()
    queue = [contract]
    while queue:
        new = direct.get(queue.pop(), set()) - bases
        bases |= new
        queue += new
    return bases


def _nearest(places: list[_Place], file: str, lines: list[int]) -> list[_Place]:
    """Those the lines are in, else those in the same contract as the lines. All of them if that doesn't help."""
    def rank(p: _Place) -> tuple[int, int]:
        if p.file != file:
            return 0, 0
        # an interface that happens to be around the line says little, the line has to be on the declaration
        return sum(n in p.lines for n in lines), sum(n in p.around for n in lines) if p.has_body else 0

    best = max(map(rank, places))
    return [p for p in places if rank(p) == best]
