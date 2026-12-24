"""Follows a call into a contract, statement by statement, for the built-in detectors.

For every externally callable function we walk its modifiers, its body and the internal functions it calls, and
note each assignment, call and arithmetic operation together with the conditions that must hold at that point
("facts") and with which values the caller chose. It's a heuristic, not a proof: loops are walked once, both
sides of an `||` are believed, and anything we can't parse is skipped.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

from .expressions import COMPARISONS, Expr, address_call, is_literal, is_path, name, parse_expression, root_name
from .solidity import (ContractInfo, FunctionInfo, SoliditySource, Statement, Variable, _header_modifiers,
                       parse_variable, resolve_solc_version)

MAX_DEPTH = 5  # nested internal calls
MAX_EVENTS = 1_000  # per entry point; real functions stay in the hundreds
MAX_FACTS = 200
_FLIP = {">=": "<", ">": "<=", "<": ">=", "<=": ">", "==": "!=", "!=": "==", "true": "false", "false": "true"}
_SWAP = {"<": ">", "<=": ">="}
_MATH = {"add": "+", "sub": "-", "mul": "*", "div": "/", "mod": "%", "plus": "+", "minus": "-", "times": "*"}
# modifiers that say nothing about who is calling
_NOT_ABOUT_CALLER = re.compile(r"non_?reentran|lock|mutex|initializ|paus|stop|halt|payload|payable|valid|active|time|"
                               r"after|before|open|close|start|end|live|zero|virtual", re.IGNORECASE)


@dataclass(frozen=True)
class Fact:
    """A condition known to hold: left >= right, left > right, left == right, left != right, or left is true/false."""
    op: str
    left: Expr
    right: Expr | None = None

    @property
    def sides(self) -> tuple[Expr, ...]:
        return (self.left,) if self.right is None else (self.left, self.right)

    def mentions(self, text: str) -> bool:
        return any(str(node) == text for side in self.sides for node in side.walk())


@dataclass
class Contract:
    info: ContractInfo
    source: SoliditySource
    file: str  # "" for the audited file
    functions: list[FunctionInfo]
    version: tuple[int, ...]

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

    def __init__(self, files: dict[str, SoliditySource], default_version: str):
        self.contracts: dict[str, Contract] = {}
        for i, (file, src) in enumerate(files.items()):
            version = tuple(map(int, (resolve_solc_version(src.pragma) or default_version).split(".")))
            for info in src.contracts:
                functions, bodies = [], set()
                for f in src.functions:
                    if f.contract != info.name or not info.start_line <= f.start_line <= info.end_line:
                        continue
                    if f.body_span is None or f.body_span not in bodies:  # a repeated body: a function-type parameter
                        functions.append(_ignore_header_comments(f))
                        bodies.add(f.body_span)
                self.contracts.setdefault(info.name, Contract(info, src, file if i else "", functions, version))

    def lineage(self, contract: Contract) -> list[Contract]:
        """The contract, then its bases, most derived first. Bases we don't have are left out."""
        out, queue = [], [contract]
        while queue:
            current = queue.pop(0)
            if current not in out:
                out.append(current)
                queue += [self.contracts[b] for b in reversed(current.info.bases) if b in self.contracts]
        return out

    def complete(self, contract: Contract) -> bool:
        """Do we have the source of every base contract?"""
        return all(b in self.contracts for c in self.lineage(contract) for b in c.info.bases)

    def state_vars(self, contract: Contract) -> dict[str, Variable]:
        return {v.name: v for c in reversed(self.lineage(contract)) for v in c.info.state_vars}

    def find(self, contracts: list[Contract], wanted: str, kind: str, arity: int | None = None
             ) -> tuple[Contract, FunctionInfo] | None:
        for c in contracts:
            for f in c.functions:
                if f.name == wanted and (f.kind == "modifier") == (kind == "modifier") and f.body_span and (
                        arity is None or len(f.params) == arity):
                    return c, f
        return None

    def libraries(self) -> list[Contract]:
        return [c for c in self.contracts.values() if c.info.kind == "library"]


def facts_of(condition: Expr, truth: bool = True, defs: dict[str, Expr] | None = None) -> list[Fact]:
    """What a condition tells us once it holds (or, with truth=False, once it doesn't)."""
    c, a = condition, condition.args
    if c.kind == "unary" and c.value == "!":
        return facts_of(a[0], not truth, defs)
    if c.kind == "binary" and c.value in ("&&", "||"):
        return facts_of(a[0], truth, defs) + facts_of(a[1], truth, defs)
    if c.kind == "binary" and c.value in COMPARISONS:
        for side, other in (a, a[::-1]):
            if other.kind == "literal" and other.value in ("true", "false") and c.value in ("==", "!="):
                return facts_of(side, truth == ((other.value == "true") == (c.value == "==")), defs)
        op = c.value if truth else _FLIP[c.value]
        return [Fact(_SWAP[op], a[1], a[0]) if op in _SWAP else Fact(op, a[0], a[1])]
    fact = [Fact("true" if truth else "false", c)]
    if defs and c.kind == "name" and c.value in defs:
        fact += facts_of(defs[c.value], truth, defs)
    return fact


class Walk:
    """What one externally callable function (or modifier) does, including the internal functions it calls."""

    def __init__(self, project: Project, contract: Contract, entry: FunctionInfo):
        self.project, self.contract, self.entry = project, contract, entry
        self.lineage = project.lineage(contract)
        self.state = project.state_vars(contract)
        self.events: list[Event] = []
        self.required: list[Fact] = []  # facts from any require/assert/revert on the way, whatever their position
        self.chosen: set[str] = set()  # names whose value the caller picks
        self.defs: dict[str, Expr] = {}  # how a local was computed, unless it's a plain copy
        self.types: dict[str, str] = {}
        self.unknown_modifiers: list[str] = []
        self._counter = 0
        self._stack: list[FunctionInfo] = []
        frame = _Frame(contract, entry)
        for p in entry.params:
            if p.name:
                frame.env[p.name] = self._fresh(p.name, p.type)
                self.chosen.add(frame.env[p.name].value)
        facts = () if entry.kind == "modifier" else self._modifiers(frame)
        self._stack.append(entry)
        self.facts = self._block(contract.source.statements(entry), frame, facts, _At())
        self.placeholder = frame.placeholder

    # ---- questions the detectors ask

    def expand(self, expr: Expr) -> Expr:
        """The computation behind a local variable, or the expression itself."""
        return self.defs.get(expr.value, expr) if expr.kind == "name" else expr

    def deep(self, expr: Expr, depth: int = 6) -> list[Expr]:
        """All nodes of an expression, looking through local variables."""
        out = []
        for node in expr.walk():
            out.append(node)
            if depth and node.kind == "name" and node.value in self.defs:
                out += self.deep(self.defs[node.value], depth - 1)
        return out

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

    def every_fact(self) -> set[Fact]:
        """Facts from all branches, for asking whether something is checked at all."""
        return {f for e in self.events for f in e.facts} | set(self.required)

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
        if any(not _NOT_ABOUT_CALLER.search(m) for m in self.unknown_modifiers):
            return True
        return any(self._about_caller(f) for f in (*facts, *self.required))

    def _about_caller(self, fact: Fact) -> bool:
        def is_caller(e: Expr) -> bool:
            return str(e) in ("msg.sender", "tx.origin")

        def looked_up(e: Expr) -> bool:  # isAdmin[msg.sender], hasRole(ADMIN, msg.sender), acl.canCall(msg.sender)
            return any(n.kind in ("index", "call") and any(map(is_caller, n.args[1:])) for n in e.walk())

        if fact.op == "true":
            return looked_up(fact.left)
        if fact.op == "==":
            for side, other in (fact.sides, fact.sides[::-1]):
                if is_caller(side) and not is_literal(other) and not self.is_chosen(other) and not is_caller(other):
                    return True
        if fact.op == "false" or fact.right is None:
            return False
        # role levels: rank[msg.sender] >= 2
        return fact.op != "!=" and any(looked_up(s) and is_literal(o)
                                       for s, o in (fact.sides, fact.sides[::-1]))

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
        return value if is_path(value) or is_literal(value) else self._fresh(label, type_, value)

    def _modifiers(self, frame: _Frame) -> tuple[Fact, ...]:
        facts: tuple[Fact, ...] = ()
        for modifier in frame.function.modifiers:
            found = self.project.find(self.lineage, modifier, "modifier")
            if found is None:
                if modifier not in self.project.contracts and modifier not in frame.contract.info.bases:
                    self.unknown_modifiers.append(modifier)
                continue
            contract, info = found
            args = self._modifier_args(frame, modifier, facts)
            inner = _Frame(contract, info)
            for p, arg in zip(info.params, args, strict=False):
                inner.env[p.name] = self._copy(p.name, arg, p.type)
            end = self._block(contract.source.statements(info), inner, facts, _At())
            facts = inner.placeholder if inner.placeholder is not None else end
        return facts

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
        if len(self.events) > MAX_EVENTS or len(facts) > MAX_FACTS:
            return facts
        if s.kind in ("simple", "update"):
            context = "update" if s.kind == "update" else "statement"
            return self._simple(s, frame, facts, _At(s.start, at.in_loop, at.unchecked, context))
        if s.kind == "unchecked":
            return self._block(s.body, frame, facts, _At(s.start, at.in_loop, True))
        if s.kind == "assembly":
            return facts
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
        if _leaves(s.body) and _leaves(s.orelse):
            return facts
        if _leaves(s.body):
            if len(s.body) <= 2:  # a guard clause, not the main branch ending in `return true`
                self.required += fails
            return (*facts, *fails)
        frame.env.update({k: v for k, v in after_body.items() if k in before and v != before[k]})
        if _leaves(s.orelse):
            if len(s.orelse) <= 2:
                self.required += holds
            return (*facts, *holds)
        return facts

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
            return call, facts
        return self._enter(*found, args, facts, at)

    def _enter(self, contract: Contract, function: FunctionInfo, args: tuple[Expr, ...], facts: tuple[Fact, ...],
               at: _At) -> tuple[Expr, tuple[Fact, ...]]:
        if len(self._stack) > MAX_DEPTH or any(f is function for f in self._stack):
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
        facts = self._block(contract.source.statements(function), frame, facts, _At(0, at.in_loop))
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


def _leaves(statements: list[Statement]) -> bool:
    """Does this block always end the function (or the loop round)?"""
    for s in statements:
        if s.kind == "simple" and re.match(r"(return|throw|revert|break|continue)\b|require\s*\(\s*false\b", s.text):
            return True
        if s.kind == "if" and s.orelse and _leaves(s.body) and _leaves(s.orelse):
            return True
        if s.kind == "unchecked" and _leaves(s.body):
            return True
    return False


def _texts(s: Statement) -> list[str]:
    return [s.text] + [t for child in s.body + s.orelse for t in _texts(child)]
