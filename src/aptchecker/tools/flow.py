"""Follows a call into a contract, statement by statement, for the built-in detectors.

For every externally callable function we walk its modifiers, its body and the internal functions it calls, and
note each assignment, call and arithmetic operation together with the conditions that must hold at that point
("facts") and with which values the caller chose. It's a heuristic, not a proof: loops are walked once, both
sides of an `||` are believed, and anything we can't parse is skipped.
"""

from __future__ import annotations

import functools
import re
import time
from collections import Counter
from dataclasses import dataclass, field, replace
from typing import Collection

from .expressions import (COMPARISONS, MSG_SENDER, Expr, address_call, is_literal, is_path, name, parse_expression,
                          root_name)
from .solidity import (ContractInfo, FunctionInfo, SoliditySource, Statement, Variable, _header_modifiers,
                       parse_variable, resolve_solc_version)

MAX_DEPTH = 5  # nested internal calls
MAX_EVENTS = 1_000  # per entry point; real functions stay in the hundreds
MANY_EVENTS = 20_000  # per file; from here on calls are followed one level deep only
MAX_FACTS = 200
MAX_TEXT = 400  # characters; `a = m[a][a];` in a row would double an expression with every line
_FLIP = {">=": "<", ">": "<=", "<": ">=", "<=": ">", "==": "!=", "!=": "==", "true": "false", "false": "true"}
_SWAP = {"<": ">", "<=": ">="}
_MATH = {"add": "+", "sub": "-", "mul": "*", "div": "/", "mod": "%", "plus": "+", "minus": "-", "times": "*"}
_ROLE = (r"owner|admin|auth|role|govern|operator|minter|caller|sender|permission|access|manager|creator|controller|"
         r"keeper|guardian|master|whitelist|allowlist|trusted")
_INITIALIZER = re.compile(r"_*((re)?initializer|onlyInitializing)", re.IGNORECASE)
# modifiers and helpers that say nothing about who is calling
_NOT_ABOUT_CALLER = re.compile(rf"non_?reentran|lock|mutex|initializ|paus|stop|halt|payload|payable|active|time|"
                               rf"after|before|open|close|start|end(?!er)|live|zero|virtual|balance|amount|supply|minted|"
                               rf"proxy$|notdelegated|(black|block|deny)list|valid(?!\w*({_ROLE}))", re.IGNORECASE)
# helpers that by their name revert unless something holds, and those that say it's about the caller: _checkOwner(),
# _onlyOwner(), enforceIsContractOwner(), but not _checkContract(to)
_CHECKS = re.compile(r"_*(check|only|require|enforce|assert|auth|ensure|verify|validate|guard)", re.IGNORECASE)
_CHECKS_CALLER = re.compile(rf"_*(only|auth|(check|require|enforce|assert|ensure|verify|validate|guard)\w*({_ROLE}))",
                            re.IGNORECASE)
_ASKS_ROLE = re.compile(rf"_*(is|has)\w*({_ROLE})", re.IGNORECASE)
# calls that do something for the caller instead of telling us who that is
_MOVES = re.compile(r"_*(safe)?(transfer|mint|burn|send|approve|deposit|withdraw|pay|swap)(?!e?d|[eo]r|ee)",
                    re.IGNORECASE)
_AMOUNTS = re.compile(r"balance|deposit|stake|share|credit|fund|contribut|invest|amount|reward|allowance|allowed",
                      re.IGNORECASE)
# names[key] += x, names[key]--, names[key] = <anything>
_ENTRY_WRITTEN = re.compile(r"([A-Za-z_$][\w$]*)\s*(?:\[[^\[\];=]*(?:\[[^\[\];=]*\][^\[\];=]*)*\]\s*)+"
                            r"(?:(\+=|-=|\+\+|--)|=(?!=)([^;]*))")


@dataclass(frozen=True)
class Fact:
    """A condition known to hold: left >= right, left > right, left == right, left != right, or left is true/false."""
    op: str
    left: Expr
    right: Expr | None = None

    @property
    def sides(self) -> tuple[Expr, ...]:
        return (self.left,) if self.right is None else (self.left, self.right)

    def as_caller(self, names: Collection[str]) -> Fact:
        """The same condition with msg.sender in the place of these."""
        return Fact(self.op, *(side.replace(names, MSG_SENDER) for side in self.sides))

    def mentions(self, text: str) -> bool:
        return any(str(node) == text for side in self.sides for node in side.walk())


@dataclass(eq=False)  # compared by identity, which also makes it a dictionary key
class Contract:
    info: ContractInfo
    source: SoliditySource
    file: str  # "" for the audited file
    functions: list[FunctionInfo]
    version: tuple[int, ...]
    by_name: dict[str, list[FunctionInfo]] = field(default_factory=dict)
    _statements: dict[tuple[int, int] | None, list[Statement]] = field(default_factory=dict)
    _words: dict[tuple[int, int] | None, Counter[str]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for f in self.functions:
            self.by_name.setdefault(f.name, []).append(f)

    def statements(self, f: FunctionInfo) -> list[Statement]:
        if f.body_span not in self._statements:
            self._statements[f.body_span] = self.source.statements(f)
        return self._statements[f.body_span]

    def words(self, f: FunctionInfo) -> Counter[str]:
        """How often each name occurs in the body."""
        if f.body_span not in self._words:
            self._words[f.body_span] = Counter(re.findall(r"\w+", _code(self, f)))
        return self._words[f.body_span]

    @property
    def name(self) -> str:
        return self.info.name


@dataclass
class Event:
    """Something the function does: an assignment, a call, an operation. Names in `expr` are resolved."""
    expr: Expr
    raw: Expr  # the same expression with the names as written
    code: str  # source text
    line: int
    owner: Contract  # where the code is, which can be a base contract or a library
    function: FunctionInfo
    facts: tuple[Fact, ...]
    in_loop: bool
    checked: bool  # does arithmetic revert on overflow here?
    context: str  # statement (its result is dropped) | assigned | condition | return | emit | update | "" if nested


@dataclass
class _Frame:
    contract: Contract
    function: FunctionInfo
    env: dict[str, Expr] = field(default_factory=dict)
    types: dict[str, str] = field(default_factory=dict)
    returns: list[Expr] = field(default_factory=list)
    placeholder: tuple[Fact, ...] | None = None  # facts at the `_;` of a modifier


@dataclass(frozen=True)
class _At:
    """Where we are inside a function."""
    offset: int = 0
    in_loop: bool = False
    unchecked: bool = False
    context: str = ""


def _ignore_header_comments(f: FunctionInfo) -> FunctionInfo:
    """FunctionInfo reads modifiers and visibility off the raw header, where a comment can fake either."""
    header = f.masked_header
    tail = header[_closing(header, header.find("(")) + 1:] if "(" in header else header
    visibility = next((v for v in ("public", "external", "internal", "private") if re.search(rf"\b{v}\b", tail)),
                      "default")
    return replace(f, modifiers=_header_modifiers(header), visibility=visibility,
                   payable=bool(re.search(r"\bpayable\b", tail.split("returns")[0])))


def _closing(text: str, start: int) -> int:
    """Offset of the bracket that closes the one at `start`."""
    depth = 0
    for i in range(max(start, 0), len(text)):
        depth += (text[i] == "(") - (text[i] == ")")
        if depth == 0:
            return i
    return len(text)


class Project:
    """All contracts of the audited file and its imports."""

    def __init__(self, files: dict[str, SoliditySource], default_version: str, deadline: float | None = None):
        self.deadline = deadline  # on the time.monotonic() clock
        self.contracts: dict[str, Contract] = {}
        self._lineages: dict[Contract, list[Contract]] = {}
        self._amounts: dict[Contract, set[str]] = {}
        self.events = 0  # seen so far
        self.walks: dict[Contract, list[Walk]] = {}  # filled by the detectors
        self.reverting: dict[tuple, bool] = {}  # helpers that do nothing but revert, by contract and body
        self.words = Counter(w for src in files.values() for w in re.findall(r"[A-Za-z_$][\w$]*", src.masked))
        for i, (file, src) in enumerate(files.items()):
            version = _version_of(src.pragma, default_version)
            for info in src.contracts:
                functions, bodies = [], set()
                for f in src.functions:
                    if f.contract != info.name or not info.start_line <= f.start_line <= info.end_line:
                        continue
                    if f.body_span is None or f.body_span not in bodies:  # a repeated body: a function-type parameter
                        functions.append(_ignore_header_comments(f))
                        bodies.add(f.body_span)
                self.contracts.setdefault(info.name, Contract(info, src, file if i else "", functions, version))

    def check_time(self) -> None:
        """Called from everything that repeats, so that no input can keep an audit waiting."""
        if self.deadline is not None and time.monotonic() > self.deadline:
            raise TimeoutError("ran out of time")

    def lineage(self, contract: Contract) -> list[Contract]:
        """The contract, then its bases, most derived first. Bases we don't have are left out."""
        if contract not in self._lineages:
            out, queue = {}, [contract]
            while queue:
                current = queue.pop(0)
                if current not in out:
                    out[current] = True
                    queue += [self.contracts[b] for b in reversed(current.info.bases) if b in self.contracts]
            self._lineages[contract] = list(out)
        return self._lineages[contract]

    def complete(self, contract: Contract) -> bool:
        """Do we have the source of every base contract?"""
        return all(b in self.contracts for c in self.lineage(contract) for b in c.info.bases)

    def state_vars(self, contract: Contract) -> dict[str, Variable]:
        return {v.name: v for c in reversed(self.lineage(contract)) for v in c.info.state_vars}

    def find(self, contracts: list[Contract], wanted: str, kind: str, arity: int | None = None
             ) -> tuple[Contract, FunctionInfo] | None:
        for c in contracts:
            for f in c.by_name.get(wanted, ()):
                if (f.kind == "modifier") == (kind == "modifier") and f.body_span and (
                        arity is None or len(f.params) == arity):
                    return c, f
        return None

    def is_hook(self, contracts: list[Contract], wanted: str) -> bool:
        """Declared without a body, for a derived contract to fill in, and not returning anything."""
        return any(f.body_span is None and not f.returns for c in contracts for f in c.by_name.get(wanted, ()))

    def amounts(self, contract: Contract) -> set[str]:
        """Mappings with entries that are added to or subtracted from, so they hold amounts and not roles."""
        if contract not in self._amounts:
            self._amounts[contract] = {
                m.group(1) for f in contract.functions if f.body_span
                for m in _ENTRY_WRITTEN.finditer(contract.source.masked, *f.body_span)
                if m.group(2) or re.search(r"[-+]|\.\s*(add|sub)\s*\(|msg\s*\.\s*value", m.group(3))}
        return self._amounts[contract]

    def libraries(self) -> list[Contract]:
        return [c for c in self.contracts.values() if c.info.kind == "library"]


def _version_of(pragma: str | None, default: str) -> tuple[int, ...]:
    version = resolve_solc_version(pragma)
    if version is None:  # newer than the compilers we know of: take the pragma at its word
        stated = [v for op, v in re.findall(r"([<>=^~]*)\s*v?(\d+\.\d+(?:\.\d+)?)", pragma or "") if "<" not in op]
        version = stated[0] if stated else default
    return tuple(map(int, version.split(".")))


def facts_of(condition: Expr, truth: bool = True, defs: dict[str, Expr] | None = None,
             seen: set[tuple[str, bool]] | None = None) -> list[Fact]:
    """What a condition tells us once it holds (or, with truth=False, once it doesn't)."""
    c, a = condition, condition.args
    seen = set() if seen is None else seen
    if (c.text, truth) in seen or len(seen) > MAX_FACTS:  # `b = a && a; c = b && b; ...` doubles with every line
        return []
    seen.add((c.text, truth))
    if c.kind == "unary" and c.value == "!":
        return facts_of(a[0], not truth, defs, seen)
    if c.kind == "binary" and c.value in ("&&", "||"):
        return facts_of(a[0], truth, defs, seen) + facts_of(a[1], truth, defs, seen)
    if c.kind == "binary" and c.value in COMPARISONS:
        for side, other in (a, a[::-1]):
            if other.kind == "literal" and other.value in ("true", "false") and c.value in ("==", "!="):
                return facts_of(side, truth == ((other.value == "true") == (c.value == "==")), defs, seen)
        op = c.value if truth else _FLIP[c.value]
        return [Fact(_SWAP[op], a[1], a[0]) if op in _SWAP else Fact(op, a[0], a[1])]
    fact = [Fact("true" if truth else "false", c)]
    if defs and c.kind == "name" and c.value in defs:
        fact += facts_of(defs[c.value], truth, defs, seen)
    return fact


class Walk:
    """What one externally callable function (or modifier) does, including the internal functions it calls."""

    def __init__(self, project: Project, contract: Contract, entry: FunctionInfo, owner: Contract | None = None):
        self.project, self.contract, self.entry = project, contract, entry
        self.owner = owner or contract  # where the entry is declared, if `contract` inherits it
        self.lineage = project.lineage(contract)
        self.state = project.state_vars(contract)
        self.events: list[Event] = []
        self.required: list[Fact] = []  # facts from any require/assert/revert on the way, whatever their position
        self.chosen: set[str] = set()  # names whose value the caller picks
        self.defs: dict[str, Expr] = {}  # how a local was computed, unless it's a plain copy
        self.types: dict[str, str] = {}
        self.unseen: list[str] = []  # modifiers and checking helpers that we don't have the code of
        self.hooks: set[str] = set()  # those among them that a derived contract fills in
        self.once = False  # behind an `initializer` modifier
        self.modifiers: list[tuple[Contract, FunctionInfo, tuple[Fact, ...]]] = []  # and what each of them checks
        self._counter = 0
        self._stack: list[FunctionInfo] = []
        frame = _Frame(self.owner, entry)
        for p in entry.params:
            if p.name:
                frame.env[p.name] = self._fresh(p.name, p.type)
                if entry.kind != "modifier":  # its arguments come from the function that uses it
                    self.chosen.add(frame.env[p.name].value)
        facts = () if entry.kind == "modifier" else self._modifiers(frame)
        self._stack.append(entry)
        self.facts = self._block(self.owner.statements(entry), frame, facts, _At())
        self.placeholder = frame.placeholder
        project.events += len(self.events)

    # ---- questions the detectors ask

    def expand(self, expr: Expr) -> Expr:
        """The computation behind a local variable, or the expression itself."""
        return self.defs.get(expr.value, expr) if expr.kind == "name" else expr

    def deep(self, expr: Expr, depth: int = 6) -> list[Expr]:
        """All nodes of an expression, looking through local variables. Repeated ones are listed once."""
        out: dict[Expr, None] = {}
        level = [expr]
        for _ in range(depth + 1):
            self.project.check_time()
            new = {node: None for e in level for node in e.walk() if node not in out}
            out |= new
            level = [self.defs[n.value] for n in new if n.kind == "name" and n.value in self.defs]
        return list(out)

    def is_chosen(self, expr: Expr) -> bool:
        """Can the caller give this number (nearly) any value? Lengths, quotients and msg.value are bounded."""
        kind, a = expr.kind, expr.args
        if kind == "name":
            return expr.value in self.chosen
        if kind == "member":
            return expr.value != "length" and self.is_chosen(a[0])
        if kind == "index":
            return self.is_chosen(a[0])
        if kind == "binary":
            return expr.value in ("+", "-", "*", "**", "|", "^", "<<") and any(map(self.is_chosen, a))
        if kind == "ternary":
            return any(map(self.is_chosen, a[1:]))
        return kind in ("unary", "tuple") and any(map(self.is_chosen, a))

    @functools.cached_property
    def every_fact(self) -> tuple[Fact, ...]:
        """Facts from all branches, for asking whether something is checked at all."""
        distinct = {id(f): f for e in self.events for f in e.facts}  # events share most of theirs; hashing all is slow
        return tuple(dict.fromkeys([*distinct.values(), *self.required]))

    def is_state(self, expr: Expr) -> bool:
        return root_name(expr) in self.state

    def type_of(self, expr: Expr) -> str:
        """Declared type of a name, member of nothing we know, or mapping/array element; "" if we can't tell."""
        if expr.kind == "name":
            var = self.state.get(expr.value)
            return var.type if var else self.types.get(expr.value, "")
        if expr.kind == "index":
            base = self.type_of(expr.args[0])
            if base.startswith("mapping("):
                return base[8:-1].split("=>", 1)[1].strip()
            return base[:base.rfind("[")].strip() if base.endswith("]") else ""
        return ""

    def caller_checked(self, facts: tuple[Fact, ...] = ()) -> bool:
        """Does something on the way restrict who may call this?"""
        self.project.check_time()
        if any(not _NOT_ABOUT_CALLER.search(m) for m in self.unseen):
            return True
        known = (*facts, *self.required)
        # require(user == msg.sender) makes a check of `user` as good as one of msg.sender
        same = {str(b) for f in known if f.op == "==" for a, b in (f.sides, f.sides[::-1])
                if _is_caller(a) and self.is_chosen(b)}
        return any(self.about_caller(f.as_caller(same) if same else f) for f in known)

    def about_caller(self, fact: Fact) -> bool:
        if fact.op == "true":
            return self._looked_up(fact.left)
        if fact.op == "==":
            for side, other in (fact.sides, fact.sides[::-1]):
                if _is_caller(side) and not is_literal(other) and not self.is_chosen(other) and not _is_caller(other):
                    return True
        if fact.right is None:
            return False
        # role levels and flags: rank[msg.sender] >= 2, roles[msg.sender] & ADMIN != 0
        pairs = [fact.sides, fact.sides[::-1]] if fact.op in ("==", "!=") else [fact.sides]
        return any(self._looked_up(side, numeric=True) and self._excludes_zero(fact.op, limit)
                   and not (fact.op == "!=" and self.type_of(side).startswith("address")) for side, limit in pairs)

    def _looked_up(self, e: Expr, numeric: bool = False) -> bool:
        """isAdmin[msg.sender], hasRole(ADMIN, msg.sender), acl.canCall(msg.sender, ...), but not how much an account
        has or whether a payment went through."""
        if e.kind == "call" and (address_call(e) is not None or _MOVES.match(e.args[0].value)):
            return False
        if e.kind in ("index", "call") and any(map(_is_caller, e.args[1:])):
            table = e.args[0].value if e.kind == "call" else root_name(e)
            return not numeric or not _AMOUNTS.search(table) and not any(
                table in self.project.amounts(c) for c in self.lineage)
        return any(self._looked_up(a, numeric) for a in e.args)

    def _excludes_zero(self, op: str, limit: Expr) -> bool:
        """Is this a fixed limit that an address nobody ever listed, which has 0, doesn't meet?"""
        if is_literal(limit):
            return op in (">", "!=") if re.fullmatch(r"0(x0+)?", limit.value) else op != "!="
        if limit.kind == "name":
            fixed = self.state[limit.value].constant if limit.value in self.state else self.entry.kind == "modifier"
        else:
            fixed = limit.kind == "member" and root_name(limit)[:1].isupper() and not self.is_state(limit)  # Role.ADMIN
        return fixed and op != "!="

    @functools.cached_property
    def writes(self) -> list[tuple[Event, Expr, Expr | None]]:
        """(event, target, new value) of everything written to storage; the value is None for ++ and --."""
        out = []
        for e in self.events:
            x = e.expr
            if x.kind == "assign":
                targets = x.args[0].args if x.args[0].kind == "tuple" else x.args[:1]
                value = x.args[1] if x.value == "=" else Expr("binary", x.value[:-1], x.args)
                out += [(e, t, value) for t in targets if self.is_state(t)]
            elif x.kind == "unary" and x.value in ("++", "--", "delete ") and self.is_state(x.args[0]):
                out.append((e, x.args[0], Expr("literal", "0") if x.value == "delete " else None))
        return out

    @functools.cached_property
    def written(self) -> set[str]:
        """State variables that get a new value; mappings and arrays aside."""
        return {target.value for _, target, _ in self.writes if target.kind == "name"}

    # ---- walking

    def _fresh(self, label: str, type_: str = "", value: Expr | None = None) -> Expr:
        self._counter += 1
        new = name(f"{label}#{self._counter}")
        self.types[new.value] = type_
        if value is not None:
            self.defs[new.value] = value
            if self.is_chosen(value):
                self.chosen.add(new.value)
        return new

    def _copy(self, label: str, value: Expr, type_: str = "") -> Expr:
        """What a variable holding `value` stands for: the value itself if it's a plain path, else a new name."""
        plain = (is_path(value) or is_literal(value)) and len(value.text) <= MAX_TEXT
        return value if plain else self._fresh(label, type_, value)

    def _modifiers(self, frame: _Frame) -> tuple[Fact, ...]:
        facts: tuple[Fact, ...] = ()
        for modifier in frame.function.modifiers:
            found = self.project.find(self.lineage, modifier, "modifier")
            if found is None:
                if modifier not in self.project.contracts and modifier not in frame.contract.info.bases:
                    self.unseen.append(modifier)
                    self.once = self.once or _INITIALIZER.fullmatch(modifier) is not None
                continue
            contract, info = found
            args = self._modifier_args(frame, modifier, facts)
            inner = _Frame(contract, info)
            for p, arg in zip(info.params, args, strict=False):
                inner.env[p.name] = self._copy(p.name, arg, p.type)
            events, required, before = len(self.events), len(self.required), len(facts)
            end = self._block(contract.statements(info), inner, facts, _At())
            facts = inner.placeholder if inner.placeholder is not None else end
            self.modifiers.append((contract, info, facts[before:]))
            if _INITIALIZER.fullmatch(modifier):
                checks = (*facts[before:], *self.required[required:])
                self.once = self.once or self._runs_once(checks, self.events[events:], _code(contract, info))
        return facts

    def _runs_once(self, checks: tuple[Fact, ...], events: list[Event], code: str) -> bool:
        """Does an `initializer` keep its name's promise: does it check something that it then changes?"""
        checked = {str(n) for f in checks for side in f.sides for n in self.deep(side)}
        changed = {str(e.expr.args[0]) for e in events if e.expr.kind == "assign"}
        return (bool(checked & changed) or any("initializing" in text.lower() for text in checked)  # onlyInitializing
                or all(word in code for word in ("assembly", "sload(", "revert(")))

    def _modifier_args(self, frame: _Frame, modifier: str, facts: tuple[Fact, ...]) -> list[Expr]:
        header = frame.function.masked_header
        m = re.search(rf"\b{re.escape(modifier)}\s*\(", header)
        if not m:
            return []
        call = parse_expression(header[m.start():_closing(header, m.end() - 1) + 1])
        return [self._evaluate(a, frame, facts, _At())[0] for a in call.args[1:]] if call else []

    def _block(self, statements: list[Statement], frame: _Frame, facts: tuple[Fact, ...], at: _At) -> tuple[Fact, ...]:
        for s in statements:
            facts = self._statement(s, frame, facts, at)
        return facts

    def _statement(self, s: Statement, frame: _Frame, facts: tuple[Fact, ...], at: _At) -> tuple[Fact, ...]:
        self.project.check_time()
        if len(self.events) > MAX_EVENTS or len(facts) > MAX_FACTS:
            return facts
        if s.kind in ("simple", "update"):
            context = "update" if s.kind == "update" else "statement"
            return self._simple(s, frame, facts, _At(s.start, at.in_loop, at.unchecked, context))
        if s.kind == "unchecked":
            return self._block(s.body, frame, facts, _At(s.start, at.in_loop, True))
        if s.kind == "assembly":
            if not _assembly_checks_caller(s.text):
                return facts
            check = Fact("==", MSG_SENDER, name("(assembly)"))
            self.required.append(check)
            return (*facts, check)
        if s.kind == "loop":
            at = _At(s.start, True, at.unchecked)
            self._forget_assigned(s, frame)
        condition = parse_expression(s.text)
        if condition is None:
            self._block(s.body + s.orelse, frame, facts, at)
            return facts
        inner = _At(s.start, at.in_loop, at.unchecked, "condition")
        value, facts = self._evaluate(condition, frame, facts, inner)
        if s.kind == "try":
            self._block(s.body + s.orelse, frame, facts, at)
            return facts
        holds = facts_of(value, True, self.defs)
        before = dict(frame.env)
        self._block(s.body, frame, (*facts, *holds), at)
        after_body, frame.env = frame.env, dict(before)
        if s.kind == "loop":
            frame.env.update({k: v for k, v in after_body.items() if k in before})
            return facts
        fails = facts_of(value, False, self.defs)
        self._block(s.orelse, frame, (*facts, *fails), at)
        if self._leaves(s.body) and self._leaves(s.orelse):
            return facts
        if self._leaves(s.body):
            if len(s.body) <= 2:  # a guard clause, not the main branch ending in `return true`
                self.required += fails
            return (*facts, *fails)
        frame.env.update({k: v for k, v in after_body.items() if k in before and v != before[k]})
        if self._leaves(s.orelse):
            if len(s.orelse) <= 2:
                self.required += holds
            return (*facts, *holds)
        return facts

    def _leaves(self, statements: list[Statement], only_revert: bool = False, depth: int = 3) -> bool:
        """Does this block always end the function (or the loop round)? With only_revert, by undoing everything."""
        ends = r"(throw|revert)\b|(require|assert)\s*\(\s*false\b"
        for s in statements:
            if only_revert and any(re.match(r"return\b", t) for t in _texts(s)):
                return False
            if s.kind == "simple":
                if re.match(ends, s.text) or self._is_reverting_call(s.text, depth):
                    return True
                if re.match(r"(return|break|continue)\b", s.text):
                    return True
            elif s.kind == "assembly":
                top = s.text
                while top != (top := re.sub(r"\{[^{}]*\}", "", top)):
                    pass
                if re.search(r"\b(revert|invalid)\s*\(" + ("" if only_revert else r"|\b(return|stop)\s*\("), top):
                    return True
            elif s.kind == "if" and s.orelse and self._leaves(s.body, only_revert, depth) and self._leaves(
                    s.orelse, only_revert, depth):
                return True
            elif s.kind == "unchecked" and self._leaves(s.body, only_revert, depth):
                return True
        return False

    def _is_reverting_call(self, text: str, depth: int) -> bool:
        """A helper that does nothing but revert: _revert(NotOwner.selector), Errors.throwNotOwner()"""
        m = re.match(r"(?:([\w.]+)\s*\.\s*)?(\w+)\s*\(", text)
        if not m or not depth:
            return False
        library = self.project.contracts.get((m.group(1) or "").split(".")[-1])
        found = self.project.find([library] if library else self.lineage, m.group(2), "function")
        if found is None:
            return "revert" in m.group(2).lower()
        contract, function = found
        known = self.project.reverting
        if (contract, function.body_span) not in known:
            known[contract, function.body_span] = self._leaves(contract.statements(function), True, depth - 1)
        return known[contract, function.body_span]

    def _forget_assigned(self, loop: Statement, frame: _Frame) -> None:
        """Locals that change inside the loop have no fixed value while we walk it."""
        text = " ; ".join(_texts(loop))
        for local, value in list(frame.env.items()):
            if re.search(rf"(?<![\w.]){re.escape(local)}\s*([-+*/%|&^]|<<|>>)?=(?!=)|(?<![\w.]){re.escape(local)}\s*"
                         rf"(\+\+|--)|(\+\+|--)\s*{re.escape(local)}\b", text):
                frame.env[local] = self._fresh(local, frame.types.get(local, "") or self.type_of(value))
                if self.is_chosen(value):
                    self.chosen.add(frame.env[local].value)

    def _simple(self, s: Statement, frame: _Frame, facts: tuple[Fact, ...], at: _At) -> tuple[Fact, ...]:
        text, start = s.text, s.start
        if text == "_":
            frame.placeholder = facts if frame.placeholder is None else frame.placeholder
            return facts
        if text == "throw" or re.match(r"revert\b", text):
            return facts
        m = re.match(r"(return|emit|var(?=\s*\())\b\s*", text)
        if m:
            text, start = text[m.end():], start + m.end()
            context = "statement" if m.group(1) == "var" else m.group(1)
            at = _At(start, at.in_loop, at.unchecked, context)
        expr = parse_expression(text)
        if expr is not None:
            value, facts = self._evaluate(expr, frame, facts, at)
            if at.context == "return":
                frame.returns.append(value)
            return facts
        var = parse_variable(text)
        if var is not None and var.name:
            return self._declare(var, start + len(text) - len(var.value), frame, facts, at)
        return facts

    def _declare(self, var: Variable, offset: int, frame: _Frame, facts: tuple[Fact, ...], at: _At
                 ) -> tuple[Fact, ...]:
        frame.types[var.name] = var.type
        value = parse_expression(var.value) if var.value else None
        if value is not None:
            value, facts = self._evaluate(value, frame, facts, _At(offset, at.in_loop, at.unchecked, "assigned"))
            frame.env[var.name] = self._copy(var.name, value, var.type)
        elif not var.value and re.match(r"u?int", var.type):
            frame.env[var.name] = Expr("literal", "0")
        else:
            frame.env[var.name] = self._fresh(var.name, var.type)
        return facts

    def _record(self, expr: Expr, raw: Expr, frame: _Frame, facts: tuple[Fact, ...], at: _At) -> None:
        source, (start, end) = frame.contract.source, raw.span
        self.events.append(Event(
            expr=expr, raw=raw, code=" ".join(source.text[at.offset + start:at.offset + end].split()),
            line=source.line_of(at.offset + start), owner=frame.contract, function=frame.function, facts=facts,
            in_loop=at.in_loop, checked=_reverts_on_overflow(frame, at), context=at.context))

    def _evaluate(self, expr: Expr, frame: _Frame, facts: tuple[Fact, ...], at: _At
                  ) -> tuple[Expr, tuple[Fact, ...]]:
        """Resolve names, step into internal calls and record what happens."""
        if expr.kind == "name":
            return frame.env.get(expr.value, expr), facts
        if expr.kind == "literal":
            return expr, facts
        inner = _At(at.offset, at.in_loop, at.unchecked)
        if expr.kind == "assign":
            return self._assign(expr, frame, facts, at, inner)
        if expr.kind == "binary" and expr.value in ("&&", "||"):
            left, facts = self._evaluate(expr.args[0], frame, facts, inner)
            known = facts_of(left, expr.value == "&&", self.defs)  # the right side is only reached with these
            right, _ = self._evaluate(expr.args[1], frame, (*facts, *known), inner)
            return Expr("binary", expr.value, (left, right), expr.span), facts
        if expr.kind == "ternary":
            condition, facts = self._evaluate(expr.args[0], frame, facts, inner)
            sides = [self._evaluate(a, frame, (*facts, *facts_of(condition, truth, self.defs)), inner)[0]
                     for a, truth in zip(expr.args[1:], (True, False), strict=True)]
            return Expr("ternary", expr.value, (condition, *sides), expr.span), facts
        args = []
        for i, a in enumerate(expr.args):
            if not (expr.kind == "call" and i == 0 and a.kind == "name"):  # a function's name isn't a variable
                a, facts = self._evaluate(a, frame, facts, inner)
            args.append(a)
        result = Expr(expr.kind, expr.value, tuple(args), expr.span)
        if expr.kind in ("call", "binary", "unary"):
            self._record(result, expr, frame, facts, at)
        if expr.kind == "call":
            return self._call(result, frame, facts, at)
        if expr.kind == "unary" and expr.value in ("++", "--") and expr.args[0].kind == "name":
            local = expr.args[0].value
            if local in frame.env:
                frame.env[local] = self._fresh(local, self.type_of(args[0]))
        if expr.kind == "binary" and _reverts_on_overflow(frame, at):
            facts = (*facts, *_no_overflow(expr.value, *args))
        return result, facts

    def _assign(self, expr: Expr, frame: _Frame, facts: tuple[Fact, ...], at: _At, inner: _At
                ) -> tuple[Expr, tuple[Fact, ...]]:
        target, op = expr.args[0], expr.value
        value, facts = self._evaluate(expr.args[1], frame, facts, _At(at.offset, at.in_loop, at.unchecked, "assigned"))
        if target.kind == "tuple":
            for t in target.args:
                if self._is_local(t, frame):
                    frame.env[t.value] = self._fresh(t.value)
            target, facts = self._evaluate(target, frame, facts, inner)
        elif self._is_local(target, frame):
            if op != "=":
                value = Expr("binary", op[:-1], (frame.env.get(target.value, target), value), expr.span)
                self._record(value, expr, frame, facts, at)
            frame.env[target.value] = self._copy(target.value, value, frame.types.get(target.value, ""))
            return value, facts
        else:
            target, facts = self._evaluate(target, frame, facts, inner)
        result = Expr("assign", op, (target, value), expr.span)
        self._record(result, expr, frame, facts, at)
        if op != "=" and _reverts_on_overflow(frame, at):
            facts = (*facts, *_no_overflow(op[:-1], target, value))
        return result, facts

    def _is_local(self, target: Expr, frame: _Frame) -> bool:
        return target.kind == "name" and (target.value in frame.env or target.value not in self.state)

    def _call(self, call: Expr, frame: _Frame, facts: tuple[Fact, ...], at: _At) -> tuple[Expr, tuple[Fact, ...]]:
        callee, args = call.args[0], call.args[1:]
        found = None
        if callee.kind == "name":
            if callee.value in ("require", "assert") and args:
                new = facts_of(args[0], True, self.defs)
                self.required += new
                return call, (*facts, *new)
            found = self.project.find(self.lineage, callee.value, "function", len(args))
        elif callee.kind == "member":
            base = callee.args[0]
            if base.kind == "name" and base.value in self.project.contracts:
                found = self.project.find([self.project.contracts[base.value]], callee.value, "function", len(args))
            elif base.kind == "name" and base.value in ("super", "this"):
                own = self.lineage[1:] if base.value == "super" else self.lineage
                found = self.project.find(own, callee.value, "function", len(args))
            elif address_call(call) is None:  # using SafeMath for uint256
                args = (base, *args)
                found = self.project.find(self.project.libraries(), callee.value, "function", len(args))
                if found is None and callee.value in _MATH and 2 <= len(args) <= 3:
                    # a SafeMath we don't have the source of: assume it does its job
                    op = _MATH[callee.value]
                    value = Expr("binary", op, args[:2], call.span)
                    return self._fresh(callee.value, "", value), (*facts, *_no_overflow(op, *args[:2]))
        if found is None:
            self._note_unseen(callee, args, at)
            return call, facts
        return self._enter(*found, args, facts, at)

    def _note_unseen(self, callee: Expr, args: tuple[Expr, ...], at: _At) -> None:
        """Remember calls that may check the caller somewhere we can't look: `_checkOwner()` of a base contract that
        isn't here, or a hook like `_authorizeUpgrade(impl);` that a derived contract fills in."""
        checks = at.context == "statement" and callee.kind in ("name", "member") and bool(
            _CHECKS_CALLER.match(callee.value) or _CHECKS.match(callee.value) and any(map(_is_caller, args)))
        if callee.kind == "name" and self.project.is_hook(self.lineage, callee.value):
            self.hooks.add(callee.value)
            if at.context == "statement":
                self.unseen.append(callee.value)
        elif callee.kind == "name":
            if checks or _ASKS_ROLE.match(callee.value):
                self.unseen.append(callee.value)
        elif callee.kind == "member" and checks:
            self.unseen.append(callee.value)

    def _enter(self, contract: Contract, function: FunctionInfo, args: tuple[Expr, ...], facts: tuple[Fact, ...],
               at: _At) -> tuple[Expr, tuple[Fact, ...]]:
        deepest = MAX_DEPTH if self.project.events < MANY_EVENTS else 1
        if len(self._stack) > deepest or any(f is function for f in self._stack):
            return self._fresh(function.name), facts
        frame = _Frame(contract, function)
        for p, arg in zip(function.params, args, strict=False):
            frame.env[p.name] = self._copy(p.name, arg, p.type)
        for r in function.returns:
            if r.name:
                frame.env[r.name] = Expr("literal", "0")
                frame.types[r.name] = r.type
        self._stack.append(function)
        facts = (*facts, *self._modifiers(frame))
        facts = self._block(contract.statements(function), frame, facts, _At(0, at.in_loop))
        self._stack.pop()
        if frame.returns:
            return self._copy(function.name, frame.returns[-1]), facts
        named = [frame.env[r.name] for r in function.returns if r.name]
        return (named[0] if len(named) == 1 else self._fresh(function.name)), facts


def _reverts_on_overflow(frame: _Frame, at: _At) -> bool:
    return frame.contract.version >= (0, 8) and not at.unchecked


def _no_overflow(op: str, a: Expr, b: Expr) -> list[Fact]:
    """What we know after `a op b` went through a checked operation."""
    if op == "-":
        return [Fact(">=", a, b)]
    if op in ("+", "*"):
        total = Expr("binary", op, (a, b))
        return [Fact(">=", total, a), Fact(">=", total, b)]
    return []


def _is_caller(e: Expr) -> bool:
    return str(e) in ("msg.sender", "tx.origin")


def _code(contract: Contract, f: FunctionInfo) -> str:
    return contract.source.masked[slice(*f.body_span)] if f.body_span else ""


def _assembly_checks_caller(code: str) -> bool:
    """if iszero(eq(caller(), sload(slot))) { revert(0, 0) }, also when caller() goes through a variable or, as the
    key of a role table, through memory. Comparing a stored amount (lt, gt) is something else."""
    code = re.sub(r"\s*([(),:={}])\s*", r"\1", code)
    if "caller()" not in code:
        return False
    sender = "|".join([r"caller\(\)", *(rf"{v}\b" for v in re.findall(r"(\w+):=caller\(\)", code))])
    for condition, body in re.findall(r"\b(?:if|switch)\b([^{}]*)\{([^{}]*)\}", code):
        role = "sload(" in condition and "keccak256(" in code
        if "revert(" in body and not re.search(r"\bs?[lg]t\(", condition) and (
                role or re.search(rf"\b({sender})", condition)):
            return True
    return False


def _texts(s: Statement) -> list[str]:
    return [s.text] + [t for child in s.body + s.orelse for t in _texts(child)]
