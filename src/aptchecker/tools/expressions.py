"""Parser for Solidity expressions, for the built-in detectors.

It turns `balances[to] += uint256(cnt) * _value` into a small tree. Elementary type casts are dropped and
aliases unified (`now` is block.timestamp, `_msgSender()` is msg.sender), so that two spellings of the same
value compare equal with str().
"""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass, field
from typing import Collection, Iterator

_TOKEN_RE = re.compile(
    r"\s*(?:(?P<number>0[xX][0-9a-fA-F_]+|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE]-?\d+)?|\.\d+)|(?P<name>[A-Za-z_$][\w$]*)|"
    r"(?P<string>\"[^\"]*\"|'[^']*')|(?P<op>>>>=|<<=|>>=|>>>|\*\*|=>|==|!=|<=|>=|&&|\|\||\+\+|--|<<|>>|[-+*/%&|^]=|"
    r"[-+*/%&|^!~<>=?:.,;(){}\[\]]))")
_UNITS = {"wei", "gwei", "szabo", "finney", "ether", "seconds", "minutes", "hours", "days", "weeks", "years"}
TIME_UNITS = {"seconds", "minutes", "hours", "days", "weeks", "years"}
_CAST_RE = re.compile(r"(u?int\d*|address|payable|bytes\d+|byte)$")
ASSIGNMENTS = {"=", "+=", "-=", "*=", "/=", "%=", "|=", "&=", "^=", "<<=", ">>=", ">>>="}
COMPARISONS = {"==", "!=", "<", ">", "<=", ">="}
_PRECEDENCE = {**dict.fromkeys(ASSIGNMENTS, 1), "?": 2, "||": 3, "&&": 4, "==": 5, "!=": 5, "<": 6, ">": 6, "<=": 6,
               ">=": 6, "|": 7, "^": 8, "&": 9, "<<": 10, ">>": 10, ">>>": 10, "+": 11, "-": 11, "*": 12, "/": 12,
               "%": 12, "**": 13}
_UNARY = 14
MAX_DEPTH = 150  # deeper nesting than this isn't code anyone wrote


@dataclass(frozen=True)
class Expr:
    """kind: name | literal | member | index | call | options | unary | binary | assign | ternary | tuple

    `value` is the name, literal, member name or operator. For options (`f{value: x}`) it lists the option
    names, and args are the callee followed by the option values.
    """
    kind: str
    value: str
    args: tuple["Expr", ...] = ()
    span: tuple[int, int] = field(default=(0, 0), compare=False)  # offsets in the parsed text
    text: str = field(default="", init=False, compare=False, repr=False)  # str() is needed all the time
    depth: int = field(default=1, init=False, compare=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "text", self._render())
        object.__setattr__(self, "depth", 1 + max((a.depth for a in self.args), default=0))

    def __str__(self) -> str:
        return self.text

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Expr) and self.kind == other.kind and self.text == other.text

    def __hash__(self) -> int:  # the generated one would visit every part each time
        return hash(self.text)

    def _render(self) -> str:
        a = self.args
        if self.kind in ("name", "literal"):
            return self.value
        if self.kind == "member":
            return f"{a[0]}.{self.value}"
        if self.kind == "index":
            return f"{a[0]}[{', '.join(map(str, a[1:]))}]"
        if self.kind == "call":
            return f"{a[0]}({', '.join(map(str, a[1:]))})"
        if self.kind == "options":
            return f"{a[0]}{{{', '.join(f'{k}: {v}' for k, v in zip(self.value.split(), a[1:], strict=False))}}}"
        if self.kind == "unary":
            return f"{self.value}{a[0]}"
        if self.kind in ("binary", "assign"):
            return f"({a[0]} {self.value} {a[1]})"
        if self.kind == "ternary":
            return f"({a[0]} ? {a[1]} : {a[2]})"
        return f"({f' {self.value} '.join(map(str, a))})"

    def walk(self) -> Iterator["Expr"]:
        """This expression and all its parts."""
        stack = [self]
        while stack:
            node = stack.pop()
            yield node
            stack.extend(reversed(node.args))

    def replace(self, texts: Collection[str], new: "Expr") -> "Expr":
        """A copy with `new` in the place of every part that reads like one of `texts`."""
        if self.text in texts:
            return new
        return Expr(self.kind, self.value, tuple(a.replace(texts, new) for a in self.args), self.span)


def name(value: str) -> Expr:
    return Expr("name", value)


MSG_SENDER = Expr("member", "sender", (name("msg"),))
_TIMESTAMP = Expr("member", "timestamp", (name("block"),))


@functools.lru_cache(maxsize=4096)  # a function called from several places is walked once for each
def parse_expression(text: str) -> Expr | None:
    """None if this isn't an expression we understand; the detectors then skip the statement."""
    try:
        parser = _Parser(text)
        expr = parser.expression(0)
        return expr if parser.kind == "end" else None
    except (SyntaxError, RecursionError):
        return None


class _Parser:
    def __init__(self, text: str):
        self.text = text
        self.pos = self.last_end = 0
        self.advance()

    def advance(self) -> str:
        """Move to the next token and return the current one."""
        current, self.last_end = getattr(self, "token", ""), self.pos
        m = _TOKEN_RE.match(self.text, self.pos)
        if m:
            self.kind, self.token = m.lastgroup, m.group(m.lastgroup)
            self.start, self.pos = m.start(m.lastgroup), m.end()
        elif self.text[self.pos:].strip():
            raise SyntaxError(f"unexpected {self.text[self.pos:self.pos + 10]!r}")
        else:
            self.kind, self.token, self.start = "end", "", len(self.text)
        return current

    def node(self, kind: str, value: str, args: tuple[Expr, ...], start: int) -> Expr:
        expr = Expr(kind, value, args, (start, self.last_end))
        if expr.depth > MAX_DEPTH:  # now and not at the end: every node keeps its text, so long chains add up
            raise SyntaxError("nested too deeply")
        return expr

    def expect(self, token: str) -> None:
        if self.token != token:
            raise SyntaxError(f"expected {token!r}, got {self.token!r}")
        self.advance()

    def expression(self, min_precedence: int) -> Expr:
        start = self.start
        left = self.unary()
        while self.kind == "op" and (precedence := _PRECEDENCE.get(self.token, 0)) > min_precedence:
            op = self.advance()
            if op == "?":
                middle = self.expression(0)
                self.expect(":")
                left = self.node("ternary", "?", (left, middle, self.expression(precedence - 1)), start)
                continue
            right_associative = op in ASSIGNMENTS or op == "**"
            right = self.expression(precedence - 1 if right_associative else precedence)
            left = self.node("assign" if op in ASSIGNMENTS else "binary", op, (left, right), start)
        return left

    def unary(self) -> Expr:
        start = self.start
        if self.kind == "op" and self.token in ("!", "~", "-", "+", "++", "--"):
            op = self.advance()
            return self.node("unary", op, (self.expression(_UNARY - 1),), start)
        if self.kind == "name" and self.token == "delete":
            self.advance()
            return self.node("unary", "delete ", (self.expression(_UNARY - 1),), start)
        return self.postfix(start)

    def primary(self) -> Expr:
        start = self.start
        if self.kind == "number":
            value = self.advance()
            if self.kind == "name" and self.token in _UNITS:
                value += f" {self.advance()}"
            return self.node("literal", value, (), start)
        if self.kind == "string":
            value = self.advance()
            while self.kind == "string":  # adjacent literals are concatenated
                value += self.advance()
            return self.node("literal", value, (), start)
        if self.kind == "name":
            value = self.advance()
            if value == "new":
                value = f"new {self.advance()}"
                while self.token == ".":
                    self.advance()
                    value += f".{self.advance()}"
            elif self.kind == "string" and value in ("hex", "unicode"):
                return self.node("literal", value + self.advance(), (), start)
            if value in ("true", "false"):
                return self.node("literal", value, (), start)
            if value == "now":
                return self.node(_TIMESTAMP.kind, _TIMESTAMP.value, _TIMESTAMP.args, start)
            return self.node("name", value, (), start)
        if self.token in ("(", "["):
            close = ")" if self.advance() == "(" else "]"
            items = self.items(close)
            if close == ")" and len(items) == 1:
                return items[0]
            return self.node("tuple", ",", tuple(items), start)
        raise SyntaxError(f"unexpected {self.token!r}")

    def items(self, close: str) -> list[Expr]:
        """Comma separated expressions up to `close`; empty tuple slots are left out."""
        out = []
        while self.token != close:
            if self.token == ",":
                self.advance()
                continue
            if self.token == "{":  # named arguments: f({to: x, amount: y})
                self.advance()
                out += self.named()[1]
                continue
            item = self.expression(0)
            if self.kind == "name":  # declaration inside a tuple: (bool ok, ) = ...
                while self.kind == "name":
                    item = name(self.advance())
            out.append(item)
            if self.token not in (",", close):
                raise SyntaxError(f"unexpected {self.token!r}")
        self.advance()
        return out

    def named(self) -> tuple[list[str], list[Expr]]:
        names, values = [], []
        while self.token != "}":
            names.append(self.advance())
            self.expect(":")
            values.append(self.expression(0))
            if self.token == ",":
                self.advance()
        self.advance()
        return names, values

    def postfix(self, start: int) -> Expr:
        expr = self.primary()
        while self.kind == "op":
            if self.token == ".":
                self.advance()
                if self.kind != "name":
                    raise SyntaxError("member name expected")
                expr = self.node("member", self.advance(), (expr,), start)
            elif self.token == "[":
                self.advance()
                parts = []
                while self.token != "]":
                    if self.token == ":":
                        self.advance()
                        continue
                    parts.append(self.expression(0))
                self.advance()
                expr = self.node("index", "[]", (expr, *parts), start)
            elif self.token == "(":
                self.advance()
                expr = _call(expr, self.items(")"), (start, self.last_end))
            elif self.token == "{" and expr.kind in ("member", "name"):
                self.advance()
                names, values = self.named()
                expr = self.node("options", " ".join(names), (expr, *values), start)
            elif self.token in ("++", "--"):
                expr = self.node("unary", self.advance(), (expr,), start)
            else:
                break
        return expr


def _call(callee: Expr, args: list[Expr], span: tuple[int, int]) -> Expr:
    if callee.kind == "name":
        if len(args) == 1 and _CAST_RE.match(callee.value):
            inner = args[0]
            return Expr(inner.kind, inner.value, inner.args, span)
        if callee.value == "_msgSender" and not args:
            return Expr(MSG_SENDER.kind, MSG_SENDER.value, MSG_SENDER.args, span)
    return Expr("call", "()", (callee, *args), span)


def is_literal(expr: Expr) -> bool:
    """A number, string or bool, or arithmetic on nothing but those."""
    if expr.kind in ("binary", "unary"):
        return all(map(is_literal, expr.args))
    return expr.kind == "literal"


def root_name(expr: Expr) -> str:
    """The variable a path starts from: 'investors' for investors[msg.sender].amount."""
    while expr.kind in ("member", "index"):
        expr = expr.args[0]
    return expr.value if expr.kind == "name" else ""


def is_path(expr: Expr) -> bool:
    """Only names, members and indexes: something we can substitute without repeating a computation."""
    if expr.kind == "index":
        return all(is_path(a) or is_literal(a) for a in expr.args)
    return expr.kind == "name" or expr.kind == "member" and is_path(expr.args[0])


@dataclass(frozen=True)
class MoneyCall:
    """An address-level call: x.send(v), x.transfer(v), x.call.value(v)(), x.call{value: v}(""), x.delegatecall(d)."""
    kind: str  # send | transfer | call | delegatecall | callcode | staticcall
    target: Expr
    value: Expr | None
    gas: Expr | None
    data: tuple[Expr, ...]


def address_call(expr: Expr) -> MoneyCall | None:
    if expr.kind != "call":
        return None
    callee, args = expr.args[0], expr.args[1:]
    if callee.kind == "member" and callee.value in ("send", "transfer") and len(args) == 1:
        return MoneyCall(callee.value, callee.args[0], args[0], None, ())
    options: dict[str, Expr] = {}
    while True:
        if callee.kind == "options":
            options.update(zip(callee.value.split(), callee.args[1:], strict=False))
            callee = callee.args[0]
        elif callee.kind == "call" and callee.args[0].kind == "member" and callee.args[0].value in ("value", "gas"):
            if len(callee.args) == 2:
                options[callee.args[0].value] = callee.args[1]
            callee = callee.args[0].args[0]
        else:
            break
    if callee.kind == "member" and callee.value in ("call", "delegatecall", "callcode", "staticcall"):
        return MoneyCall(callee.value, callee.args[0], options.get("value"), options.get("gas"), args)
    return None
