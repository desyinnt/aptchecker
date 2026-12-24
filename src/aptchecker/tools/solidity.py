"""Quick Solidity parsing, no compiler needed.

Not a real parser - just enough to find contracts and functions with line numbers,
map tool output back to functions, and pick a solc version from the pragma.
Works on 0.4 through 0.8 code.
"""

from __future__ import annotations

import bisect
import functools
import itertools
import re
from dataclasses import dataclass, field
from pathlib import Path

_VISIBILITY = ("public", "external", "internal", "private")
_HEADER_KEYWORDS = {
    "public", "external", "internal", "private", "pure", "view", "payable", "constant", "returns",
    "virtual", "override", "nonpayable", "memory", "storage", "calldata",
}


@dataclass
class Variable:
    """A state variable, parameter or local. `type` has its whitespace squeezed: 'mapping(address => uint256)'."""
    name: str
    type: str
    line: int = 0
    visibility: str = "default"
    constant: bool = False  # constant or immutable
    location: str = ""  # memory | storage | calldata
    value: str = ""


@dataclass
class Statement:
    """One statement of a function body. For if/loop/try, `text` is the condition (or the call)."""
    kind: str  # simple | if | loop | update | unchecked | assembly | try
    text: str  # comments and string contents are blanked out
    start: int  # offset of `text` in the source
    body: list["Statement"] = field(default_factory=list)
    orelse: list["Statement"] = field(default_factory=list)


@dataclass
class FunctionInfo:
    contract: str
    name: str
    kind: str  # function | constructor | legacy_constructor | fallback | receive | modifier
    start_line: int
    end_line: int
    header: str
    visibility: str
    modifiers: list[str]
    payable: bool
    text: str = field(repr=False)  # of the whole file
    span: tuple[int, int]  # offsets in it, from the start of the line the function begins on
    params: list[Variable] = field(default_factory=list)
    returns: list[Variable] = field(default_factory=list)
    masked_header: str = ""  # header without comments, for looking at modifier arguments
    body_span: tuple[int, int] | None = None  # offsets just inside the braces; None for a bare declaration

    @property
    def qualified_name(self) -> str:
        return f"{self.contract}.{self.name}"

    @property
    def source(self) -> str:
        # cut out when needed: with everything on one line, a copy for every function takes gigabytes
        return self.text[slice(*self.span)]


@dataclass
class ContractInfo:
    name: str
    kind: str
    start_line: int
    end_line: int
    bases: list[str] = field(default_factory=list)
    abstract: bool = False
    state_vars: list[Variable] = field(default_factory=list)
    structs: list[str] = field(default_factory=list)
    body_span: tuple[int, int] = (0, 0)  # offsets just inside the braces


def mask_comments_and_strings(text: str) -> str:
    """Blank out comments and string contents. Offsets and newlines stay put."""
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
        elif ch == "/" and nxt == "*":
            out[i] = out[i + 1] = " "
            i += 2
            while i < n and not (text[i] == "*" and i + 1 < n and text[i + 1] == "/"):
                if text[i] != "\n":
                    out[i] = " "
                i += 1
            if i < n:
                out[i] = " "
                if i + 1 < n:
                    out[i + 1] = " "
                i += 2
        elif ch in ("'", '"'):
            quote = ch
            i += 1
            while i < n and text[i] != quote and text[i] != "\n":
                if text[i] == "\\":
                    out[i] = " "
                    i += 1
                    if i < n and text[i] != "\n":
                        out[i] = " "
                    i += 1
                    continue
                out[i] = " "
                i += 1
            i += 1
        else:
            i += 1
    return "".join(out)


# (?!\b...\b) stops at the next one of the same kind. Without it, a file full of "import " or "contract a " without the
# rest takes minutes, because everything behind each of them is searched.
_CONTRACT_RE = re.compile(r"\b(abstract\s+contract|contract|library|interface)\s+([A-Za-z_]\w*)\b"
                          r"((?:(?!\b(?:contract|library|interface)\b)[^{;])*)\{")
_IMPORT_RE = re.compile(r"""\bimport\s+(?:(?![\s;"'])(?:(?!\bimport\b)[^;"'])*?\bfrom\s+)?["']([^"']+)["']""")
_PRAGMA_RE = re.compile(r"\bpragma\s+solidity\s+(?!\s)((?:(?!\bpragma\b)[^;])+);")
_HEADER_END_RE = re.compile(r"[{;]|\bfunction\s+[A-Za-z_]")  # a named function: a brace is missing before it
_FUNC_RE = re.compile(
    r"\b(?:(function)\s*(?:([A-Za-z_]\w*)\s*)?\(|(constructor)\s*\(|(modifier)\s+([A-Za-z_]\w*)|"
    r"(fallback)\s*\(|(receive)\s*\(\s*\))"
)


_NOT_STATE_VARS = re.compile(r"(function|modifier|constructor|fallback|receive|event|error|using|type|struct|enum|"
                             r"pragma|import)\b")
_VARIABLE_RE = re.compile(
    r"(?P<type>[A-Za-z_$][\w$.]*(?![\w$.])(?:\s*\((?P<mapping>.*?)\)(?=\s*(?:\[|\w)))?(?:\s+payable\b)?(?:\s*\[[^\]]*\])*)"
    r"(?P<attributes>(?:\s*\b(?:public|private|internal|constant|immutable|transient|memory|storage|calldata|"
    r"override(?:\s*\([^)]*\))?|indexed)\b)*)"
    r"(?:\s*(?P<name>[A-Za-z_$][\w$]*))?\s*(?:=(?!=)\s*(?P<value>.*))?$", re.DOTALL)
_NOT_TYPES = {"return", "delete", "emit", "throw", "new", "else", "revert", "break", "continue", "import"}


def parse_variable(text: str, line: int = 0) -> Variable | None:
    """'uint256 public constant X = 5', 'address payable to', 'Item storage item = items[i]'. None if it isn't one."""
    m = _VARIABLE_RE.match(text.strip())
    if not m or m.group("type").split("(")[0].strip() in _NOT_TYPES:
        return None
    if (m.group("mapping") is not None) != m.group("type").startswith("mapping"):
        return None
    attributes = re.findall(r"\w+", m.group("attributes") or "")
    return Variable(
        name=m.group("name") or "", type=" ".join(m.group("type").split()).replace("mapping (", "mapping("), line=line,
        visibility=next((v for v in _VISIBILITY if v in attributes), "default"),
        constant="constant" in attributes or "immutable" in attributes,
        location=next((loc for loc in ("memory", "storage", "calldata") if loc in attributes), ""),
        value=(m.group("value") or "").strip())


def split_top_level(text: str, separator: str = ",") -> list[tuple[int, str]]:
    """Split on `separator` outside brackets, as (offset, piece) pairs."""
    parts, depth, start = [], 0, 0
    for i, ch in enumerate(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == separator and depth == 0:
            parts.append((start, text[start:i]))
            start = i + 1
    parts.append((start, text[start:]))
    return parts


class SoliditySource:
    def __init__(self, text: str, path: str | None = None):
        self.text = text.replace("\r\n", "\n")
        self.path = path
        self.lines = self.text.split("\n")
        self.masked = mask_comments_and_strings(self.text)
        self._line_starts = [0] + [m.end() for m in re.finditer("\n", self.text)]
        self._depth = list(itertools.accumulate(
            (1 if c == "{" else -1 if c == "}" else 0 for c in self.masked), initial=0))
        self.contracts: list[ContractInfo] = []
        self.functions: list[FunctionInfo] = []
        self._parse()

    @classmethod
    def from_file(cls, path: str | Path) -> "SoliditySource":
        path = Path(path)
        return cls(path.read_text(encoding="utf-8", errors="replace"), str(path))

    def line_of(self, offset: int) -> int:
        return bisect.bisect_right(self._line_starts, offset)

    def _match_brace(self, open_idx: int) -> int:
        return self._braces.get(open_idx, len(self.masked) - 1)

    @functools.cached_property
    def _braces(self) -> dict[int, int]:
        pairs, waiting = {}, []
        for m in re.finditer("[{}]", self.masked):
            if m.group() == "{":
                waiting.append(m.start())
            elif waiting:
                pairs[waiting.pop()] = m.start()
        return pairs

    def _parse(self) -> None:
        for m in _CONTRACT_RE.finditer(self.masked):
            open_idx = m.end() - 1
            close_idx = self._match_brace(open_idx)
            bases_text = m.group(3)
            bases = []
            if re.search(r"\bis\b", bases_text):
                bases = [b.strip().split("(")[0].strip() for b in bases_text.split("is", 1)[1].split(",")]
            info = ContractInfo(m.group(2), m.group(1).split()[-1], self.line_of(m.start()),
                                self.line_of(close_idx), [b for b in bases if b],
                                abstract=m.group(1).startswith("abstract"), body_span=(open_idx + 1, close_idx))
            self.contracts.append(info)
            self._parse_state(info, open_idx + 1, close_idx)
            self._parse_members(info, open_idx, close_idx)

    @functools.cached_property
    def masked_lines(self) -> list[str]:
        return self.masked.split("\n")

    def _parse_state(self, contract: ContractInfo, pos: int, end: int) -> None:
        while pos < end:
            pos = self._skip_space(pos, end)
            stop = self._find(pos, end, ";{")
            member = self.masked[pos:stop]
            if stop < end and self.masked[stop] == "{":
                stop = self._match_brace(stop)
            elif not _NOT_STATE_VARS.match(member):
                var = parse_variable(member, self.line_of(pos))
                if var and var.name:
                    contract.state_vars.append(var)
            if member.startswith("struct"):
                contract.structs.append(member.split()[-1])
            pos = stop + 1

    def _skip_space(self, pos: int, end: int) -> int:
        while pos < end and self.masked[pos].isspace():
            pos += 1
        return pos

    def _find(self, pos: int, end: int, wanted: str) -> int:
        """First of the `wanted` characters at or after pos, outside any brackets opened on the way."""
        depth = 0
        while pos < end:
            c = self.masked[pos]
            if depth == 0 and c in wanted:
                return pos
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            pos += 1
        return end

    @functools.cached_property
    def _members(self) -> dict[int, list[re.Match]]:
        """Where a function or the like may start, by the number of open braces."""
        found: dict[int, list[re.Match]] = {}
        for m in _FUNC_RE.finditer(self.masked):
            found.setdefault(self._depth[m.start()], []).append(m)
        return found

    def _parse_members(self, contract: ContractInfo, open_idx: int, close_idx: int) -> None:
        members, end_header = self._members.get(self._depth[open_idx] + 1, []), 0
        for m in itertools.islice(members, bisect.bisect(members, open_idx, key=re.Match.start), None):
            if m.start() >= close_idx:
                break
            if m.start() < end_header:
                continue  # the type of a parameter
            if m.group(1):
                name = m.group(2) or "fallback"
                kind = "fallback" if not m.group(2) else "function"
                if m.group(2) and m.group(2) == contract.name:
                    kind = "legacy_constructor"
            elif m.group(3):
                name, kind = "constructor", "constructor"
            elif m.group(4):
                name, kind = m.group(5), "modifier"
            elif m.group(6):
                name, kind = "fallback", "fallback"
            else:
                name, kind = "receive", "receive"
            end = _HEADER_END_RE.search(self.masked, m.end(), close_idx)
            end_header = end.start() if end else close_idx
            end_idx = self._match_brace(end_header) if end and end.group() == "{" else end_header
            header = " ".join(self.text[m.start():end_header].split())
            masked_header = " ".join(self.masked[m.start():end_header].split())
            visibility = next((v for v in _VISIBILITY if re.search(rf"\b{v}\b", header)), "default")
            self.functions.append(FunctionInfo(
                contract=contract.name, name=name, kind=kind,
                start_line=self.line_of(m.start()), end_line=self.line_of(end_idx),
                header=header, visibility=visibility, modifiers=_header_modifiers(header),
                payable=bool(re.search(r"\bpayable\b", header)),
                text=self.text, span=(self._line_starts[self.line_of(m.start()) - 1], end_idx + 1),
                params=self._parse_params(m.start(), end_header),
                returns=self._parse_params(self._returns_at(m.start(), end_header), end_header),
                masked_header=masked_header,
                body_span=(end_header + 1, end_idx) if end and end.group() == "{" else None,
            ))

    def _returns_at(self, start: int, end: int) -> int:
        m = re.compile(r"\breturns\b").search(self.masked, start, end)
        return m.end() if m else end

    def _parse_params(self, start: int, end: int) -> list[Variable]:
        open_idx = self.masked.find("(", start, end)
        if open_idx < 0:
            return []
        close_idx = self._find(open_idx + 1, end, ")")
        params = []
        for offset, piece in split_top_level(self.masked[open_idx + 1:close_idx]):
            if piece.strip():
                line = self.line_of(open_idx + 1 + offset + len(piece) - len(piece.lstrip()))
                params.append(parse_variable(piece, line) or Variable("", piece.strip(), line))
        return params

    def statements(self, f: FunctionInfo) -> list[Statement]:
        """The body as a tree of statements; empty for a declaration without a body."""
        out: list[Statement] = []
        if f.body_span:
            pos, end = f.body_span
            while (pos := self._skip_space(pos, end)) < end:
                pos = self._statement(pos, end, out)
        return out

    def _statement(self, pos: int, end: int, out: list[Statement]) -> int:
        """Parse the statement at pos, append it to `out` and return the offset behind it."""
        pos = self._skip_space(pos, end)
        if pos >= end:
            return end
        if self.masked[pos] == "{":
            close = self._match_brace(pos)
            inner = pos + 1
            while (inner := self._skip_space(inner, close)) < close:
                inner = self._statement(inner, close, out)
            return close + 1
        word = re.compile(r"\w*").match(self.masked, pos).group()
        if word in ("if", "while", "for"):
            open_idx = self.masked.find("(", pos, end)
            if open_idx < 0:
                return end
            close = self._find(open_idx + 1, end, ")")
            return self._conditional(word, open_idx + 1, close, end, out)
        if word == "do":
            loop = Statement("loop", "", pos)
            after = self._skip_space(self._statement(pos + 2, end, loop.body), end)
            stop = self._find(after, end, ";")
            open_idx = self.masked.find("(", after, stop)
            if open_idx >= 0:
                loop.text, loop.start = self.masked[open_idx + 1:self._find(open_idx + 1, stop, ")")], open_idx + 1
            out.append(loop)
            return stop + 1
        if word in ("unchecked", "assembly", "try"):
            return self._block(word, pos, end, out)
        stop = self._find(pos, end, ";}")
        if self.masked[pos:stop].strip():
            out.append(Statement("simple", self.masked[pos:stop].rstrip(), pos))
        return max(stop + 1, pos + 1)

    def _conditional(self, word: str, start: int, close: int, end: int, out: list[Statement]) -> int:
        update = None
        if word == "for":
            pieces = [(start + offset, piece) for offset, piece in split_top_level(self.masked[start:close], ";")]
            if pieces[0][1].strip():
                self._simple(pieces[0], "simple", out)
            if len(pieces) == 3 and pieces[2][1].strip():
                update = pieces[2]
            start, text = pieces[1] if len(pieces) > 1 else (start, "")
        else:
            text = self.masked[start:close]
        node = Statement("if" if word == "if" else "loop", text.strip(), start + len(text) - len(text.lstrip()))
        out.append(node)
        pos = self._statement(close + 1, end, node.body)
        if update:
            self._simple(update, "update", node.body)
        after = self._skip_space(pos, end)
        if word == "if" and re.compile(r"else\b").match(self.masked, after):
            return self._statement(after + 4, end, node.orelse)
        return pos

    @staticmethod
    def _simple(piece: tuple[int, str], kind: str, out: list[Statement]) -> None:
        offset, text = piece
        out.append(Statement(kind, text.strip(), offset + len(text) - len(text.lstrip())))

    def _block(self, word: str, pos: int, end: int, out: list[Statement]) -> int:
        """unchecked { }, assembly { } and try f() returns (..) { } catch { }"""
        open_idx = self.masked.find("{", pos, end)
        if word == "try":  # skip the braces of call options, as in try c.f{value: 1}() { }
            while 0 <= open_idx < end and re.search(r"[\w\]]$", self.masked[pos:open_idx].rstrip()):
                open_idx = self.masked.find("{", self._match_brace(open_idx) + 1, end)
        if open_idx < 0:
            return end
        close = self._match_brace(open_idx)
        node = Statement(word, "", pos)
        out.append(node)
        if word == "assembly":
            node.text, node.start = self.masked[open_idx + 1:close], open_idx + 1
            return close + 1
        if word == "try":
            text = re.split(r"\breturns\b", self.masked[pos + 3:open_idx])[0]
            node.text, node.start = text.strip(), pos + 3 + len(text) - len(text.lstrip())
        after = self._statement(open_idx, end, node.body)
        while word == "try" and re.compile(r"catch\b").match(self.masked, self._skip_space(after, end)):
            handler = self.masked.find("{", after, end)
            if handler < 0:
                return end
            after = self._statement(handler, end, node.orelse)
        return after

    @property
    def pragma(self) -> str | None:
        m = _PRAGMA_RE.search(self.masked)
        return " ".join(self.text[m.start(1):m.end(1)].split()) if m else None

    @property
    def imports(self) -> list[str]:
        # skip anything inside a comment or string (masked out)
        return [m.group(1) for m in _IMPORT_RE.finditer(self.text) if self.masked[m.start()] == "i"]

    def numbered(self, start: int = 1, end: int | None = None) -> str:
        end = len(self.lines) if end is None else min(end, len(self.lines))
        width = len(str(end))
        return "\n".join(f"{i:>{width}} | {self.lines[i - 1]}" for i in range(max(1, start), end + 1))

    def find_functions(self, name: str, contract: str | None = None) -> list[FunctionInfo]:
        wanted = normalize_function_name(name)
        if "." in name and not contract:
            contract = name.split(".", 1)[0].strip()
        out = [f for f in self.functions if normalize_function_name(f.name) == wanted]
        if contract:
            scoped = [f for f in out if f.contract == contract]
            out = scoped or out
        return out

    def function_at_line(self, line: int) -> FunctionInfo | None:
        best = None
        for f in self.functions:
            if f.start_line <= line <= f.end_line and (best is None or f.start_line >= best.start_line):
                best = f
        return best

    def search(self, pattern: str, max_results: int = 40) -> list[tuple[int, str]]:
        try:
            rx = re.compile(pattern, re.IGNORECASE)
        except re.error:
            rx = re.compile(re.escape(pattern), re.IGNORECASE)
        hits = [(i, line) for i, line in enumerate(self.lines, 1) if rx.search(line)]
        return hits[:max_results]

    def outline(self) -> str:
        rows = []
        for c in self.contracts:
            bases = f" is {', '.join(c.bases)}" if c.bases else ""
            rows.append(f"{c.kind} {c.name}{bases}  (lines {c.start_line}-{c.end_line})")
            for f in (f for f in self.functions if f.contract == c.name):
                mods = f" [{', '.join(f.modifiers)}]" if f.modifiers else ""
                flags = " payable" if f.payable else ""
                rows.append(f"  {f.kind:<18} {f.name:<28} {f.visibility:<9}{flags}{mods}  "
                            f"(lines {f.start_line}-{f.end_line})")
        return "\n".join(rows)


def _header_modifiers(header: str) -> list[str]:
    depth, i = 0, header.find("(")
    if i < 0:
        return []
    for j in range(i, len(header)):
        if header[j] == "(":
            depth += 1
        elif header[j] == ")":
            depth -= 1
            if depth == 0:
                i = j + 1
                break
    out, depth = [], 0
    for word in re.findall(r"[A-Za-z_]\w*|[()]", header[i:].split("returns", 1)[0]):
        if word in "()":
            depth += 1 if word == "(" else -1
        elif depth == 0 and word not in _HEADER_KEYWORDS:
            out.append(word)
    return out


def normalize_function_name(name: str) -> str:
    """'Token.transfer(address,uint256)' -> 'transfer' (lower-case)."""
    name = (name or "").strip()
    name = name.split("(", 1)[0]
    name = name.rsplit(".", 1)[-1]
    name = name.replace("function", "").strip()
    return name.lower()


_LATEST_PATCH = {4: 26, 5: 17, 6: 12, 7: 6, 8: 30}
KNOWN_SOLC_VERSIONS: tuple[tuple[int, int, int], ...] = tuple(
    (0, minor, patch)
    for minor, last in _LATEST_PATCH.items()
    for patch in range(11 if minor == 4 else 0, last + 1)
)


def _parse_version(text: str) -> tuple[int, int, int] | None:
    m = re.match(r"\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?", text)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0)


def _satisfies(version: tuple[int, int, int], constraint: str) -> bool:
    constraint = constraint.strip()
    if not constraint or constraint in ("*", "x"):
        return True
    m = re.match(r"(\^|~|>=|<=|>|<|=)?\s*(.+)", constraint)
    op, rest = (m.group(1) or "="), m.group(2)
    target = _parse_version(rest)
    if target is None:
        return True
    if op == "^":
        upper = (target[0], target[1] + 1, 0) if target[0] == 0 else (target[0] + 1, 0, 0)
        return target <= version < upper
    if op == "~":
        return target <= version < (target[0], target[1] + 1, 0)
    return {"=": version == target, ">=": version >= target, "<=": version <= target,
            ">": version > target, "<": version < target}[op]


def resolve_solc_version(pragma: str | None,
                         candidates: tuple[tuple[int, int, int], ...] = KNOWN_SOLC_VERSIONS) -> str | None:
    """Newest solc release we know of that satisfies the pragma."""
    if not pragma:
        return None
    for alternative in pragma.split("||"):
        parts = re.findall(r"(?:\^|~|>=|<=|>|<|=)?\s*v?\d+(?:\.\d+){0,2}", alternative)
        lower_only = parts and all(p.strip().startswith(">") for p in parts)
        if lower_only:
            # '>=0.5.0' with no upper bound: stay on 0.5.x, newer compilers usually
            # reject old code anyway
            low = min(_parse_version(re.sub(r"^[>=\s]+", "", p)) or (0, 0, 0) for p in parts)
            parts.append(f"<{low[0]}.{low[1] + 1}.0")
        ok = [v for v in candidates if all(_satisfies(v, p) for p in parts)]
        if ok:
            best = max(ok)
            return f"{best[0]}.{best[1]}.{best[2]}"
    return None
