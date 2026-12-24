"""Built-in detectors: source-level checks that need neither a compiler nor an install.

They complement Slither, which has no check for overflow in pre-0.8 code, misnamed constructors or most missing
access control, and which gives up on files that don't compile. Every check follows the general definition of a
weakness in the SWC registry. Bugs are reported once per function and code-quality checks once per contract.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator

from ..models import Finding, StaticRun, sort_static
from .expressions import (COMPARISONS, TIME_UNITS, Expr, address_call, is_literal, parse_expression, root_name)
from .flow import Contract, Event, Fact, Project, Walk
from .solidity import FunctionInfo, SoliditySource, Statement, parse_variable


@dataclass(frozen=True)
class Check:
    title: str
    category: str
    severity: str
    confidence: str
    recommendation: str


CHECKS: dict[str, Check] = {
    "unchecked-arithmetic": Check(
        "Unchecked arithmetic on a caller-supplied value can overflow", "integer_overflow", "high", "medium",
        "Use SafeMath or Solidity 0.8 checked arithmetic, or bound the operands with require()."),
    "misnamed-constructor": Check(
        "Misnamed constructor: anyone can call it and take over the contract", "constructor_naming", "high", "high",
        "Declare it with the constructor keyword (0.4.22 or later)."),
    "unprotected-ownership": Check(
        "Anyone can change a privileged address", "access_control", "high", "high",
        "Only let the current owner change it."),
    "broken-owner-modifier": Check(
        "Owner modifier doesn't restrict the caller (broken access control)", "access_control", "high", "high",
        "Require msg.sender to equal the owner."),
    "unprotected-mint": Check(
        "Anyone can credit token balances (missing access control)", "access_control", "high", "medium",
        "Restrict who may mint."),
    "unauthorized-debit": Check(
        "Anyone can move or burn another account's balance (missing allowance check)", "access_control", "high",
        "medium", "Require and reduce the allowance the account gave to msg.sender."),
    "allowance-not-reduced": Check(
        "Allowance is checked but never reduced, so it can be spent again", "logic_error", "high", "medium",
        "Subtract the amount from allowance[from][msg.sender]."),
    "arbitrary-token-source": Check(
        "Anyone can pull tokens from an arbitrary address that approved this contract", "access_control", "high",
        "medium", "Pull tokens from msg.sender only, or check that the source agreed."),
    "unprotected-setter": Check(
        "Unprotected setter for a value that is owner-only elsewhere", "access_control", "medium", "medium",
        "Add the same caller check as in the other function."),
    "unprotected-withdrawal": Check(
        "Unprotected withdrawal: anyone can take Ether or tokens out", "unprotected_withdrawal", "high", "medium",
        "Check the caller, or pay out only what is recorded for them."),
    "balance-not-reduced": Check(
        "Withdrawal can be repeated: the recorded balance is never reduced", "unprotected_withdrawal", "high", "medium",
        "Set the balance to zero before paying it out."),
    "unprotected-selfdestruct": Check(
        "Unprotected selfdestruct", "unprotected_selfdestruct", "high", "high", "Restrict who may call it."),
    "delegatecall-to-input": Check(
        "Delegatecall to an address the caller supplies", "delegatecall", "high", "high",
        "Only delegate to a fixed, trusted address."),
    "reentrancy": Check(
        "Reentrancy: Ether is sent before the state is updated", "reentrancy", "high", "high",
        "Update the state before the call, or add a reentrancy guard."),
    "weak-randomness": Check(
        "Predictable randomness from block attributes", "bad_randomness", "high", "medium",
        "Use a commit-reveal scheme or a randomness oracle."),
    "exact-timestamp": Check(
        "Exact comparison with the block timestamp", "timestamp_dependency", "low", "medium",
        "Compare with a range; miners can move the timestamp by seconds."),
    "tx-origin": Check(
        "Authorization through tx.origin", "tx_origin", "medium", "high", "Use msg.sender."),
    "unchecked-call": Check(
        "Unchecked return value of a low-level call", "unchecked_call", "medium", "high",
        "Check the returned bool, or use transfer()."),
    "payment-dos": Check(
        "Denial of service: one failing payment blocks the function", "dos", "medium", "medium",
        "Let recipients withdraw their funds themselves."),
    "swallowed-inner-call": Check(
        "Failed inner call still counts as done (insufficient gas griefing)", "dos", "medium", "medium",
        "Require the inner call to succeed, or check that enough gas was supplied."),
    "strict-balance": Check(
        "Exact comparison with the contract's Ether balance", "unexpected_balance", "medium", "high",
        "Ether can be forced into a contract: use >= or track deposits yourself."),
    "array-length": Check(
        "Caller controls an array length, so writes can reach arbitrary storage", "arbitrary_storage_write", "high",
        "medium", "Check the length before shrinking, and don't assign it directly."),
    "uninitialized-storage": Check(
        "Uninitialized storage pointer", "uninitialized_storage", "high", "high",
        "Initialize it, or declare the variable as memory."),
    "packed-hash-collision": Check(
        "Hash collision: several dynamic arguments are packed together", "hash_collision", "medium", "high",
        "Use abi.encode() instead of tight packing."),
    "signature-malleability": Check(
        "Signature malleability: a used signature can be altered and used again", "signature", "medium", "medium",
        "Record the signed message instead of the signature, or reject high s values."),
    "signature-replay": Check(
        "Signature can be replayed", "signature", "medium", "medium", "Sign a nonce and increase it on use."),
    "ecrecover-zero": Check(
        "Invalid signatures pass for the zero address (ecrecover result isn't checked)", "signature", "low", "medium",
        "Require the recovered address to be non-zero."),
    "bidi-character": Check(
        "Right-to-left override or other bidirectional control character", "rtlo", "high", "high",
        "Remove the character; it makes the code read differently from what is compiled."),
    "locked-ether": Check(
        "Contract accepts Ether but has no way to send it (locked Ether)", "locked_ether", "medium", "high",
        "Add a withdrawal function or stop accepting Ether."),
    "secret-on-chain": Check(
        "Secret stored in a state variable (private data is readable on-chain)", "private_data", "low", "medium",
        "Store a salted hash, or keep the value off-chain."),
    "shadowed-state": Check(
        "State variable shadows one of a base contract", "shadowing", "medium", "high", "Rename or remove one."),
    "unary-typo": Check(
        "Mistyped compound assignment (=+ or =-)", "logic_error", "medium", "high", "Write += or -=."),
    "no-effect": Check(
        "Statement has no effect", "unused_code", "low", "high", "Remove it, or write what was meant."),
    "assert-on-input": Check(
        "assert() used to validate input", "assert_violation", "low", "medium",
        "Use require(); assert() is for conditions that can never fail."),
    "hardcoded-gas": Check(
        "Call with a hard-coded gas amount", "hardcoded_gas", "low", "high",
        "Gas costs change between forks; don't fix the amount."),
    "default-visibility": Check(
        "Functions without a visibility are public by default", "visibility", "low", "high",
        "State the visibility of every function."),
    "deprecated": Check(
        "Deprecated Solidity constructs", "deprecated", "informational", "high", "Use the current equivalents."),
    "unused-variable": Check(
        "Unused variables", "unused_code", "informational", "high", "Remove them."),
}

_OWNER_NAME = re.compile(r"owner|admin|govern|controller|minter|operator|authority|master", re.IGNORECASE)
_ROLE = r"(owner|admin|govern|controller|minter|operator|master|creator|manager)"
_OWNER_MODIFIER = re.compile(rf"^_?(only|is|if|must|require|by)\w*{_ROLE}|{_ROLE}_?only|^_?auth", re.IGNORECASE)
_NOT_OWNER = re.compile(rf"(not|non|un|valid)_?(an?_?|the_?)?{_ROLE}", re.IGNORECASE)
_BLOCK_VALUES = {"block.timestamp", "block.number", "block.difficulty", "block.prevrandao", "block.coinbase",
                 "block.gaslimit"}
_LOCK = re.compile(r"non_?reentran|lock|mutex", re.IGNORECASE)
_PERIOD = re.compile(r"epoch|period|interval|duration|second|minute|hour|day|week|month|cycle", re.IGNORECASE)
_HASHES = {"keccak256", "sha3", "sha256", "ripemd160"}
_RANDOM_NAME = re.compile(r"rand|seed|lucky|winner|lottery|dice|roll", re.IGNORECASE)
_SECRET_NAME = re.compile(r"passw|passphrase|secret|priv(ate)?_?key|seed|pin_?code|mnemonic", re.IGNORECASE)
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
_DEPRECATED = {
    r"\bsuicide\s*\(": "suicide()", r"\bsha3\s*\(": "sha3()", r"\bthrow\s*;": "throw",
    r"\bblock\s*\.\s*blockhash\b": "block.blockhash()", r"\.\s*callcode\b": "callcode()",
    r"\bmsg\s*\.\s*gas\b": "msg.gas",
    r"\d\s+years\b": "years",
}
_SENDS_ETHER = re.compile(r"\.\s*(send|transfer|call|delegatecall|callcode)\b|\b(selfdestruct|suicide|assembly)\b|"
                          # a library we may not have the source of: Address.sendValue, safeTransferETH
                          r"\b\w*([sS]end|[tT]ransfer|[wW]ithdraw|[rR]efund|[pP]ay|[cC]all)\w*(ETH|Ether|Value|Native)\b")


@dataclass
class _Hit:
    check: str
    contract: Contract
    function: FunctionInfo | None  # None for something about the whole contract
    line: int
    reason: str
    severity: str = ""  # these two override the defaults of the check
    confidence: str = ""
    via: str = ""  # contract and entry point, if the location doesn't tell


def _inside(check: str, e: Event, reason: str, severity: str = "", confidence: str = "") -> _Hit:
    """Reported in the function that contains the code."""
    return _Hit(check, e.owner, e.function, e.line, reason, severity, confidence)


def _at(check: str, walk: Walk, e: Event, reason: str, severity: str = "", confidence: str = "") -> _Hit:
    """Reported in the entry point that leads to the code, unless that is in another file: then a line number of
    one file would go with a function of the other."""
    via = f"{walk.contract.name}.{walk.entry.name}"
    if e.owner.file == walk.owner.file:
        return _Hit(check, walk.owner, walk.entry, e.line, reason, severity, confidence,
                    via="" if walk.contract is walk.owner else via)
    return _Hit(check, e.owner, e.function, e.line, reason, severity, confidence, via)


def _walks(project: Project, contract: Contract) -> list[Walk]:
    """Walks of the entry points of a contract, and of the inherited ones that call a hook it fills in."""
    if contract not in project.walks:
        walks = [Walk(project, contract, f) for f in contract.functions if _is_entry(f, contract)]
        lineage = project.lineage(contract)
        for base in lineage[1:]:
            for w in _walks(project, base):
                current = project.find(lineage, w.entry.name, "function", len(w.entry.params))
                if w.owner is base and current is not None and current[1] is w.entry and any(
                        project.find(lineage, hook, "function") for hook in w.hooks):
                    walks.append(Walk(project, contract, w.entry, base))
        project.walks[contract] = walks
    return project.walks[contract]


class _Subject:
    """One contract with the walks of all its entry points."""

    def __init__(self, project: Project, contract: Contract):
        self.project, self.contract = project, contract
        self.lineage = project.lineage(contract)
        self.state = project.state_vars(contract)
        self.legacy = contract.version < (0, 5)
        self.all_walks = _walks(project, contract)
        self.modifiers = [Walk(project, contract, f) for f in contract.functions
                          if f.kind == "modifier" and f.body_span]
        lowered = [(target, value, walk) for walk in self.walks for _, target, value in walk.writes
                   if _decrease(target, value, walk)]
        self.zeroed = {root_name(target) for target, value, _ in lowered if _is_zero(value)}
        self.spent = {root_name(target) for target, value, walk in lowered
                      if not _is_zero(value) or _is_paid_out(target, walk)}

    @property
    def walks(self) -> Iterator[Walk]:
        for walk in self.all_walks:
            self.project.check_time()
            yield walk

    def code(self, f: FunctionInfo) -> str:
        """The body without comments and string contents."""
        return self.contract.source.masked[slice(*f.body_span)] if f.body_span else ""

    def is_ledger(self, target: Expr, walk: Walk, value: Expr | None = None) -> bool:
        """Is this one account's entry in a token balance table, like balances[to]?

        A table that is only ever reset to 0 counts too, except where an account sets its own entry to `value`: that
        can be a limit or a preference."""
        if target.kind != "index" or target.args[0].kind != "name" or len(target.args) != 2 or not re.match(
                r"mapping\(\s*address\b[^=]*=>\s*uint", walk.type_of(target.args[0])):
            return False
        table, own = root_name(target), str(target.args[1]) == "msg.sender"
        return (table in self.spent or "balance" in table.lower()
                or table in self.zeroed and not (own and (value is None or target not in value.walk())))


def _is_entry(f: FunctionInfo, contract: Contract) -> bool:
    if not f.body_span or f.kind in ("modifier", "constructor", "legacy_constructor"):
        return False
    return f.visibility in ("public", "external", "default") and contract.info.kind not in ("interface", "library")


def _is_view(f: FunctionInfo) -> bool:
    return re.search(r"\)[^()]*\b(view|pure|constant)\b", f.masked_header) is not None


def _has_effects(walk: Walk) -> bool:
    return bool(walk.writes) or any(address_call(e.expr) or _is_external(e) for e in walk.events)


def _is_zero(value: Expr | None) -> bool:
    return value is not None and value.kind == "literal" and value.value == "0"


def _is_paid_out(target: Expr, walk: Walk) -> bool:
    """Does the function send what the entry held, so that setting it to 0 spends it?"""
    paid = [c.value for e in walk.events if (c := address_call(e.expr)) and c.value is not None]
    paid += [t[1] for e in walk.events if (t := _token_transfer(e.expr))]
    return any(root_name(n) == root_name(target) for amount in paid for n in walk.deep(amount) if n.kind == "index")


def _decrease(target: Expr, value: Expr | None, walk: Walk) -> bool:
    """balances[x] = balances[x] - v, or balances[x] = 0"""
    value = walk.expand(value) if value is not None else None
    return _is_zero(value) or value is not None and (
        value.kind == "binary" and value.value == "-" and str(value.args[0]) == str(target))


def _same(a: Expr, b: Expr, walk: Walk) -> bool:
    return str(a) == str(b) or str(walk.expand(a)) == str(walk.expand(b))


# ---- arithmetic

def _bounded(value: Expr, facts: tuple[Fact, ...], walk: Walk, depth: int = 3) -> bool:
    """Is there a check that `value` is at most something the caller can't choose?"""
    computed = walk.expand(value)
    if depth and computed.kind == "binary" and computed.value in ("-", "+", "*", "<<"):
        # each operation is judged separately; what matters here is whether its operands are limited
        parts = computed.args[:1] if computed.value == "-" else computed.args
        if all(not walk.is_chosen(p) or _bounded(p, facts, walk, depth - 1) for p in parts):
            return True
    for f in facts:
        if f.right is None or f.op == "!=":
            continue
        pairs = [(f.left, f.right)] + ([(f.right, f.left)] if f.op == "==" else [])
        for limit, small in pairs:
            if not _same(small, value, walk) or _same(limit, value, walk):
                continue
            if not walk.is_chosen(limit) or depth and _bounded(limit, facts, walk, depth - 1):
                return True
            if limit.kind == "binary" and limit.value == "+" and any(map(walk.is_state, limit.args)):
                return True  # adding it to a total didn't overflow, so adding it to a part won't either
    return False


def _comparisons(walk: Walk) -> Iterator[Expr]:
    return (e.expr for e in walk.events if e.expr.kind == "binary" and e.expr.value in COMPARISONS)


def _sum_checked(a: Expr, b: Expr, walk: Walk) -> bool:
    """Is a + b compared with a or b somewhere, or balances[to] with b after balances[to] += b?"""
    sums = {f"({a} + {b})", f"({b} + {a})", str(a)}
    parts = {str(walk.expand(a)), str(walk.expand(b))}
    for c in _comparisons(walk):
        left, right = (str(walk.expand(side)) for side in c.args)
        if left != right and (left in sums and right in parts or right in sums and left in parts):
            return True
    return False


def _difference_checked(a: Expr, b: Expr, walk: Walk) -> bool:
    """Is a - b compared with a afterwards, as in require((z = x - y) <= x)?"""
    pair = {f"({a} - {b})", str(walk.expand(a))}
    return any({str(walk.expand(side)) for side in c.args} == pair for c in _comparisons(walk))


def _divided_back(a: Expr, b: Expr, walk: Walk) -> bool:
    """Is there a comparison like c / a == b for c = a * b?"""
    operands = {str(a), str(b)}
    return any(n.kind == "binary" and n.value == "/" and operands & {str(m) for m in walk.deep(n)}
               for c in _comparisons(walk) for n in walk.deep(c))


def _bits(expr: Expr, walk: Walk) -> int:
    m = re.match(r"u?int(\d*)", walk.type_of(expr))
    return int(m.group(1) or 256) if m else 256


def _can_overflow(op: str, a: Expr, b: Expr, facts: tuple[Fact, ...], walk: Walk) -> int | None:
    """Which operand (0 or 1) lets the caller make `a op b` wrap around, if nothing prevents it."""
    if op == "-":
        if is_literal(b) or not (walk.is_chosen(a) or walk.is_chosen(b)):
            return None
        if any(f.right is not None and f.op in (">=", ">", "==") and _same(f.left, a, walk) and _same(f.right, b, walk)
               for f in facts):
            return None
        if str(a) in {str(n) for n in walk.deep(b)}:  # amount - amount * fee / 100
            return None
        if a.kind == "name" and walk.is_state(a) and _bounded(b, (*facts, *walk.required), walk):
            return None  # a total, minus something that one account was shown to have
        if _difference_checked(a, b, walk):
            return None
        return 1 if walk.is_chosen(b) else 0
    for i, value, other in ((0, a, b), (1, b, a)):
        if not walk.is_chosen(value) or _bounded(value, facts, walk):
            continue
        if _bits(value, walk) <= 64 and _bits(other, walk) >= 128:
            continue
        if op == "+" and not is_literal(other) and not _sum_checked(a, b, walk):
            return i
        if op == "*" and not _divided_back(a, b, walk):
            return i
    return None


def _arithmetic(s: _Subject) -> Iterator[_Hit]:
    for walk in s.walks:
        if _is_view(walk.entry) or not _has_effects(walk):
            continue
        for e in walk.events:
            op = e.expr.value.rstrip("=")
            if e.checked or e.context == "update" or op not in ("+", "-", "*") or len(e.expr.args) != 2:
                continue
            wraps = e.owner.version < (0, 8)
            operand, doubtful = _can_overflow(op, *e.expr.args, e.facts, walk), False
            if operand is not None and not wraps and _can_overflow(op, *e.expr.args, walk.every_fact, walk) is None:
                # Whoever wrote `unchecked` had overflow in mind, so a check in another branch may be enough. For a
                # sum it usually is: what the receiver gets was limited where it was taken from the sender.
                if op != "-":
                    continue
                doubtful = True
            if operand is None:
                continue
            why = "is compiled to wrapping arithmetic" if wraps else "is in an unchecked block"
            restricted = walk.caller_checked(e.facts)
            who = "a privileged caller" if restricted else "the caller"
            yield _inside("unchecked-arithmetic", e,
                          f"`{e.code}` on line {e.line} {why}. `{e.raw.args[operand]}` is chosen by {who} and no check "
                          f"on the way rules out {'an underflow' if op == '-' else 'an overflow'}.",
                          severity="low" if restricted or doubtful else "", confidence="low" if doubtful else "")


def _label(expr: Expr) -> str:
    return re.sub(r"#\d+", "", str(expr))


# ---- access control

def _owner_vars(s: _Subject) -> dict[str, str]:
    """Address variables that decide who is privileged, and how sure we are. They are named like an owner,
    compared with msg.sender in an owner-like modifier, or (less certain) in any other function."""
    addresses = {n for n, v in s.state.items() if v.type.startswith("address") and "[" not in v.type
                 and not v.constant}
    found = {n: "high" for n in addresses if _OWNER_NAME.search(n)}
    for walk in (*s.modifiers, *s.walks):
        confidence = "high" if _OWNER_MODIFIER.search(walk.entry.name) else "medium"
        for f in (*walk.required, *(walk.placeholder or ())):
            if f.op == "==" and "msg.sender" in map(str, f.sides):
                for n in addresses & set(map(str, f.sides)):
                    found.setdefault(n, confidence)
    return found


def _allowed(walk: Walk, facts: tuple[Fact, ...]) -> bool:
    """Is the action restricted: by a caller check, a signature or secret, or because it can only happen once?"""
    if walk.once or walk.caller_checked(facts):
        return True
    for f in (*facts, *walk.required):
        nodes = [n for side in f.sides for n in walk.deep(side)]
        if any(n.kind == "call" and re.search(r"ecrecover|recover|verify|isValid|keccak256|sha3|sha256", str(n.args[0]))
               for n in nodes):
            return True
        if (f.op == "false" or f.op == "==" and not any(map(walk.is_chosen, f.sides))) and any(
                n.kind == "name" and n.value in walk.written for n in nodes):
            return True  # require(owner == 0) or require(!initialized), and then sets it
        if f.right is not None and any(str(n) == "msg.value" for n in nodes) and not all(map(is_literal, f.sides)):
            return True  # bought, not taken
    return False


def _misnamed_constructor(s: _Subject) -> Iterator[_Hit]:
    kinds = {f.kind for f in s.contract.functions}
    if s.contract.info.kind != "contract":
        return
    owners, misnamed = _owner_vars(s), []
    for walk in s.walks:
        f = walk.entry
        if f.kind != "function" or f.returns or _is_view(f) or _allowed(walk, ()):
            continue
        keyword = f.name == "constructor"  # `function constructor()` declares an ordinary function
        if not keyword and (kinds & {"constructor", "legacy_constructor"} or not s.legacy):
            continue
        scalars = [(e, t, v) for e, t, v in walk.writes if t.kind == "name" and e.expr.value in ("=", "[]")]
        takes_owner = any(t.value in owners and v is not None and str(v) == "msg.sender" for _, t, v in scalars)
        credits = any(t.kind == "index" and str(t.args[-1]) == "msg.sender" and e.expr.value == "="
                      and s.is_ledger(t, walk) for e, t, _ in walk.writes)
        near = keyword or _near(f.name, s.contract.name)
        # a capitalised name follows the convention for contracts, so it was probably the contract's old name
        renamed = f.name[0].isupper() and (takes_owner or credits and scalars)
        if not (near and (scalars or credits or keyword) or renamed):
            continue
        misnamed.append(walk)
        effect = ("makes the caller the owner" if takes_owner else "credits the caller with tokens" if credits else
                  "sets up the contract's state")
        yield _Hit("misnamed-constructor", s.contract, f, f.start_line,
                   f"`{f.name}` on line {f.start_line} looks like the constructor of `{s.contract.name}`, but isn't "
                   f"declared as one, so it's an ordinary public function. It {effect}, and anyone can call it at "
                   f"any time.",
                   confidence="high" if takes_owner or credits or keyword else "medium")
    s.all_walks = [w for w in s.all_walks if w not in misnamed]  # one report is enough: other checks skip these


def _near(a: str, b: str) -> bool:
    """Same word apart from case, underscores or a typo or two."""
    a, b = (re.sub(r"_", "", x).lower() for x in (a, b))
    limit = 0 if min(len(a), len(b)) < 4 else 1 if min(len(a), len(b)) < 6 else 2
    row = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        previous, row[0] = row[0], i
        for j, y in enumerate(b, 1):
            previous, row[j] = row[j], min(row[j] + 1, row[j - 1] + 1, previous + (x != y))
    return row[-1] <= limit


def _ownership(s: _Subject) -> Iterator[_Hit]:
    owners = _owner_vars(s)
    for walk in s.walks:
        for e, target, value in walk.writes:
            if target.kind != "name" or target.value not in owners or value is None or _allowed(walk, e.facts):
                continue
            if str(value) == "msg.sender" or walk.expand(value).kind == "literal" or root_name(value) in walk.chosen:
                yield _at("unprotected-ownership", walk, e,
                          f"`{e.code}` on line {e.line} changes `{target.value}`, and `{walk.entry.name}` never "
                          f"checks who is calling.", confidence=owners[target.value])


def _names_owner(modifier: FunctionInfo) -> bool:
    return bool(_OWNER_MODIFIER.search(modifier.name)) and not _NOT_OWNER.search(modifier.name)


def _broken_modifier(s: _Subject) -> Iterator[_Hit]:
    for walk in s.modifiers:
        f, body = walk.entry, s.code(walk.entry)
        facts = walk.placeholder or ()
        if not _names_owner(f) or walk.caller_checked(facts):
            continue
        if any(f.right is not None and not any(map(is_literal, f.sides)) and any(
                walk.types.get(str(side), "").startswith("address") for side in f.sides) for f in facts):
            continue  # isOperator(address who): it's about an address the function passes in
        if _would_check_caller(walk, facts, {n for n, t in walk.types.items() if t.startswith("address")}):
            continue  # the same, and whether that is msg.sender is looked at below
        calls = [e for e in walk.events if e.expr.kind == "call" and str(e.expr.args[0]) not in ("require", "assert")]
        if "msg.sender" not in re.sub(r"\s", "", body) and (calls or "assembly" in body):
            continue  # it may be checked there
        yield _Hit("broken-owner-modifier", s.contract, f, f.start_line,
                   f"Modifier `{f.name}` (line {f.start_line}) reaches `_;` without requiring msg.sender to be a "
                   f"privileged address, so every function that relies on it is open.")
    for walk in s.walks:
        if _is_view(walk.entry) or not _changes_more_than_own_entries(walk) or _allowed(walk, walk.facts):
            continue
        chosen = {n for n in walk.chosen if walk.types.get(n, "").startswith("address")}
        for owner, f, checks in walk.modifiers:
            if _names_owner(f) and _would_check_caller(walk, checks, chosen):
                yield _Hit("broken-owner-modifier", owner, f, f.start_line,
                           f"Modifier `{f.name}` (line {f.start_line}) checks an address that it is given, and "
                           f"`{walk.entry.name}` passes one that the caller supplies. That can be the owner's, so "
                           f"it doesn't show who is calling.")


def _would_check_caller(walk: Walk, facts: tuple[Fact, ...], addresses: set[str]) -> bool:
    """If one of these addresses were msg.sender, would the facts be a check of the caller?"""
    return any(walk.about_caller(f.as_caller(addresses)) for f in facts)


def _changes_more_than_own_entries(walk: Walk) -> bool:
    """Setting approvals[msg.sender][operator] is up to the caller."""
    return any("msg.sender" not in map(str, target.walk()) for _, target, _ in walk.writes) or any(
        address_call(e.expr) or _token_transfer(e.expr) for e in walk.events)


def _ledger_changes(s: _Subject) -> Iterator[_Hit]:
    """Minting, and spending someone else's balance."""
    for walk in s.walks:
        writes = [(e, t, v) for e, t, v in walk.writes]
        ledger = [(e, t, v) for e, t, v in writes if s.is_ledger(t, walk, v)]
        debits = [(e, t) for e, t, v in ledger if _decrease(t, v, walk)]
        for e, target in debits:
            yield from _debit(s, walk, e, target, [t for _, t, _ in writes])
        moves_value = any(_is_external(x) or str(x.expr).startswith("msg.value") for x in walk.events) or any(
            str(n) == "msg.value" for _, _, v in ledger if v is not None for n in walk.deep(v))
        if debits or moves_value:
            continue
        for e, target, value in ledger:
            value = walk.expand(value) if value is not None else target
            amount = value.args[1] if value.kind == "binary" and str(value.args[0]) == str(target) else value
            if walk.is_chosen(amount) and not _allowed(walk, e.facts):
                yield _at("unprotected-mint", walk, e,
                          f"`{e.code}` on line {e.line} credits an amount the caller chooses. Nothing is taken from "
                          f"another balance, and `{walk.entry.name}` never checks who is calling.")


def _debit(s: _Subject, walk: Walk, e: Event, target: Expr, written: list[Expr]) -> Iterator[_Hit]:
    account = target.args[1]
    if root_name(account) not in walk.chosen or _allowed(walk, e.facts):
        return
    facts = walk.every_fact
    if any(f.op == "==" and str(account) in map(str, f.sides) for f in facts):
        return
    allowances = {str(f.left) for f in facts if f.op in (">=", ">", "==") and _is_allowance(f.left, account)}
    if not allowances:
        yield _at("unauthorized-debit", walk, e,
                  f"`{e.code}` on line {e.line} reduces the balance of `{_label(account)}`, an address the caller "
                  f"supplies, without requiring that it allowed msg.sender to spend the amount.")
    elif not any(_is_allowance(t, account) and str(t) in allowances for t in written):
        yield _at("allowance-not-reduced", walk, e,
                  f"`{walk.entry.name}` checks {_label(Expr('name', sorted(allowances)[0]))} but never lowers it, so "
                  f"the same allowance can be spent repeatedly (line {e.line}).")


def _is_allowance(expr: Expr, account: Expr) -> bool:
    """allowance[account][msg.sender], or the same with the keys swapped"""
    keys = []
    while expr.kind == "index":
        keys += map(str, expr.args[1:])
        expr = expr.args[0]
    return {str(account), "msg.sender"} <= set(keys)


def _is_external(e: Event) -> bool:
    """A call into another contract, other than plain Ether transfers."""
    x = e.expr
    if x.kind != "call" or x.args[0].kind != "member" or address_call(x) is not None:
        return False
    return str(x.args[0].args[0]) not in ("abi", "super", "this", "block", "type") and (
        x.args[0].value not in ("push", "pop", "add", "sub", "mul", "div", "mod"))


def _payouts(s: _Subject) -> Iterator[_Hit]:
    for walk in s.walks:
        for e in walk.events:
            call = address_call(e.expr)
            token = _token_transfer(e.expr)
            if call and call.kind in ("send", "transfer", "call") and call.value is not None:
                target, amount, what = call.target, call.value, "Ether"
            elif token:
                target, amount, what = *token, "tokens"
            else:
                continue
            if str(target) != "msg.sender" and root_name(target) not in walk.chosen:
                continue
            if amount.kind == "literal" and amount.value == "0":
                continue
            record = _unreduced_record(walk, e, target, amount)
            if record:
                yield _at("balance-not-reduced", walk, e,
                          f"`{e.code}` on line {e.line} pays out `{record}`, but `{walk.entry.name}` never lowers it "
                          f"or marks it as paid, so it can be withdrawn again and again.")
            whole = any(n.kind == "member" and n.value == "balance" or n.kind == "call" and
                        str(n.args[0]).endswith("balanceOf") for n in walk.deep(amount))
            if record or _earned(walk, e, target, amount, whole):
                continue
            yield _at("unprotected-withdrawal", walk, e,
                      f"`{e.code}` on line {e.line} sends {what} to {_label(target)}, and `{walk.entry.name}` neither "
                      f"checks who is calling nor looks up what they are owed.",
                      confidence="high" if whole or walk.is_chosen(amount) else "medium")


def _unreduced_record(walk: Walk, e: Event, target: Expr, amount: Expr) -> str:
    """The receiver's own balance that is paid out but stays as it was."""
    if walk.caller_checked(e.facts):
        return ""
    records = [n for n in walk.deep(amount) if n.kind == "index" and str(n.args[-1]) == str(target)
               and walk.is_state(n)]
    touched = any(f"[{target}]" in str(t) or records and root_name(t) == root_name(records[0])
                  for _, t, _ in walk.writes)
    return _label(records[0]) if records and not touched else ""


def _token_transfer(x: Expr) -> tuple[Expr, Expr] | None:
    if x.kind == "call" and x.args[0].kind == "member" and x.args[0].value in ("transfer", "safeTransfer") and (
            len(x.args) == 3 and str(x.args[0].args[0]) not in ("this", "super")):
        return x.args[1], x.args[2]
    return None


def _earned(walk: Walk, e: Event, target: Expr, amount: Expr, whole: bool) -> bool:
    """Does the function tie the payment to the receiver: a caller check, their own record, or what they just paid?
    For the whole balance it isn't enough to look at their record, it has to be part of the amount or change."""
    if _allowed(walk, e.facts) or any(str(n) == "msg.value" for n in walk.deep(amount)):
        return True
    receiver = {str(target), "msg.sender"}
    changed = [x for _, t, _ in walk.writes for x in t.walk()]
    for n in [*walk.deep(amount), *changed] if whole else [n for o in walk.events for n in o.expr.walk()]:
        if n.kind == "index" and str(n.args[-1]) in receiver:
            return True
    for other in walk.events:
        x = other.expr
        if x.kind == "call" and x.args[0].kind == "member" and re.search(r"transferFrom|burn", x.args[0].value,
                                                                         re.IGNORECASE):
            return True
    # a guess that has to be right (an address is no secret), or a receiver that is
    return any(f.op == "==" and any(walk.is_chosen(side) and (
        side == target or not walk.type_of(side).startswith("address")) for side in f.sides)
        for f in (*e.facts, *walk.required))


def _dangerous_calls(s: _Subject) -> Iterator[_Hit]:
    """selfdestruct, delegatecall and transferFrom that anyone can trigger or aim."""
    for walk in s.walks:
        for e in walk.events:
            x = e.expr
            if x.kind != "call":
                continue
            call, callee = address_call(x), x.args[0]
            if str(callee) in ("selfdestruct", "suicide"):
                if not _allowed(walk, e.facts):
                    yield _at("unprotected-selfdestruct", walk, e,
                              f"`{e.code}` on line {e.line} destroys the contract, and `{walk.entry.name}` never "
                              f"checks who is calling.")
            elif call and call.kind in ("delegatecall", "callcode") and root_name(call.target) in walk.chosen:
                if not _allowed(walk, e.facts):
                    yield _at("delegatecall-to-input", walk, e,
                              f"`{e.code}` on line {e.line} runs code from `{_label(call.target)}`, an address the "
                              f"caller supplies, with this contract's storage and balance.")
            elif callee.kind == "member" and callee.value in ("transferFrom", "safeTransferFrom") and len(x.args) == 4:
                source = x.args[1]
                if str(callee.args[0]) in ("super", "this"):
                    continue
                if root_name(source) in walk.chosen and not _allowed(walk, e.facts) and not any(
                        str(source) in map(str, f.sides) or _agreed(source, f) for f in (*e.facts, *walk.required)):
                    yield _at("arbitrary-token-source", walk, e,
                              f"`{e.code}` on line {e.line} takes tokens from `{_label(source)}`, which the caller "
                              f"chooses. Anyone who approved this contract can lose their tokens.")


def _agreed(account: Expr, f: Fact) -> bool:
    """Did the account confirm in a callback, as in require(borrower.onFlashLoan(...) == SUCCESS)?"""
    return any(side.kind == "call" and side.args[0].kind == "member" and side.args[0].args[0] == account
               and address_call(side) is None for side in f.sides)


def _setters(s: _Subject) -> Iterator[_Hit]:
    """State that one function only lets the owner set and another lets anyone set."""
    protected: dict[str, str] = {}
    opened: list[tuple[Walk, Event, Expr]] = []
    owners = _owner_vars(s)
    for walk in s.walks:
        for e, target, value in walk.writes:
            if target.kind != "name" or value is None or e.expr.value != "=" or target.value in owners:
                continue
            if walk.caller_checked(e.facts):
                protected.setdefault(target.value, walk.entry.name)
            elif root_name(value) in walk.chosen - walk.defs.keys() and not _allowed(walk, e.facts):
                opened.append((walk, e, target))
    for walk, e, target in opened:
        if target.value in protected:
            yield _at("unprotected-setter", walk, e,
                      f"`{e.code}` on line {e.line} lets any caller set `{target.value}`, which "
                      f"`{protected[target.value]}` only lets a privileged caller change.")


# ---- calls and block values

def _reentrancy(s: _Subject) -> Iterator[_Hit]:
    for walk in s.walks:
        if any(map(_LOCK.search, (*walk.entry.modifiers, *walk.unseen))):
            continue
        writes = [(walk.events.index(e), t) for e, t, _ in walk.writes]
        for i, e in enumerate(walk.events):
            call = address_call(e.expr)
            if not call or call.kind != "call" or call.value is None or call.gas is not None and is_literal(call.gas):
                continue
            if any(map(_LOCK.search, e.function.modifiers)):
                continue
            # what decided this payment: the conditions so far and the amount
            used = {root_name(n) for f in e.facts for side in f.sides for n in walk.deep(side) if walk.is_state(n)}
            used |= {root_name(n) for n in walk.deep(call.value) if walk.is_state(n)}
            if any(j < i and t.kind == "name" and t.value in used for j, t in writes):
                continue  # a hand-written lock: checked and set before the call
            before = {str(t) for j, t in writes if j < i}  # already updated; a later write only undoes that
            late = next((t for j, t in writes if j > i and root_name(t) in used and str(t) not in before), None)
            if late is not None:
                yield _inside("reentrancy", e,
                              f"`{e.code}` on line {e.line} hands control to the receiver before `{_label(late)}` is "
                              f"updated. The receiver can call `{walk.entry.name}` again while the old value still "
                              f"holds.",
                              severity="low" if walk.caller_checked(e.facts) else "")


def _unchecked_calls(s: _Subject) -> Iterator[_Hit]:
    for walk in s.walks:
        for e in walk.events:
            call = address_call(e.expr)
            if not call or call.kind not in ("send", "call", "delegatecall", "callcode"):
                continue
            if e.context == "statement" or e.context == "assigned" and _never_read(e, s):
                yield _inside("unchecked-call", e,
                              f"`{e.code}` on line {e.line} returns false when it fails, and the result is ignored, so "
                              f"the function carries on as if the call had worked.")


def _swallowed_calls(s: _Subject) -> Iterator[_Hit]:
    """A relayer marks a message as executed, then forwards it without insisting that it worked."""
    for walk in s.walks:
        marks = [(e, t) for e, t, v in walk.writes if v is not None and str(v) == "true" and t.kind != "name"]
        facts = walk.every_fact
        for e in walk.events:
            call = address_call(e.expr)
            if not call or call.kind != "call" or not any(n.kind == "name" and n.value in walk.chosen
                                                          for d in call.data for n in walk.deep(d)):
                continue
            if marks and not any(n == e.expr for f in facts for side in f.sides for n in walk.deep(side)):
                yield _inside("swallowed-inner-call", e,
                              f"`{e.code}` on line {e.line} forwards data from the caller, and `{_label(marks[0][1])}` "
                              f"is set to true even if that call fails. Whoever submits it can supply too little gas "
                              f"on purpose, and the message can't be sent again.")


def _never_read(e: Event, s: _Subject) -> bool:
    line = e.owner.source.masked_lines[e.line - 1]
    m = re.search(r"\bbool\s+(\w+)", line)
    return m is not None and e.owner.words(e.function)[m.group(1)] == 1


def _hardcoded_gas(s: _Subject) -> Iterator[_Hit]:
    for walk in s.walks:
        for e in walk.events:
            call = address_call(e.expr)
            gas = call.gas if call else None
            callee = e.expr.args[0] if e.expr.kind == "call" else None
            if gas is None and callee is not None and callee.kind == "options" and "gas" in callee.value.split():
                gas = callee.args[1 + callee.value.split().index("gas")]
            if gas is not None and is_literal(gas):
                yield _inside("hardcoded-gas", e,
                              f"`{e.code}` on line {e.line} forwards exactly {gas} gas.")


def _payment_dos(s: _Subject) -> Iterator[_Hit]:
    for walk in s.walks:
        required = {str(n) for f in walk.required for side in f.sides for n in side.walk() if n.kind == "call"}
        taken = {str(t) for _, t, v in walk.writes if v is not None and str(v) == "msg.sender"}
        for e in walk.events:
            call = address_call(e.expr)
            if not call or call.value is None or call.kind != "transfer" and str(e.expr) not in required:
                continue
            if str(call.target) in taken and not walk.caller_checked(e.facts):
                yield _at("payment-dos", walk, e,
                          f"`{e.code}` on line {e.line} has to succeed before anyone else can take the place of "
                          f"`{_label(call.target)}`. A contract that rejects Ether can hold that place forever.")
            elif e.in_loop and walk.is_state(call.target):
                yield _at("payment-dos", walk, e,
                          f"`{e.code}` on line {e.line} pays several addresses in a loop; if one of them rejects the "
                          f"Ether, nobody is paid.", severity="low")


def _block_value(expr: Expr, walk: Walk) -> str:
    """The block attribute an expression is built from, if any."""
    for n in walk.deep(expr):
        if str(n) in _BLOCK_VALUES:
            return str(n)
        if n.kind == "call" and str(n.args[0]) in ("blockhash", "block.blockhash"):
            return "blockhash"
    return ""


def _randomness(s: _Subject) -> Iterator[_Hit]:
    """Block values that are hashed, or reduced with %, to pick a number."""
    for walk in s.walks:
        for e in walk.events:
            x, source = e.expr, ""
            if x.kind == "binary" and x.value == "%":
                if _is_period(x.args[1], walk):
                    continue  # now % 1 days is a calendar, not a dice
                if re.fullmatch(r"\(2 \*\* \d+\)", str(x.args[1])):
                    continue  # now % 2**32 cuts it to size
                source = _block_value(x.args[0], walk)
            elif x.kind == "call" and str(x.args[0]) in _HASHES and e.context != "emit":
                if _is_number(e, walk):
                    source = _block_value(x, walk)
            elif x.kind == "call" and str(x.args[0]) in ("blockhash", "block.blockhash"):
                # hardly used for anything but randomness, unless a proof is compared with it
                if not any(o.line == e.line and str(x) in map(str, o.expr.args) for o in walk.events
                           if o.expr.kind == "binary" and o.expr.value in ("==", "!=")):
                    source = "blockhash"
            if source and not _is_exact_time(e, walk):
                yield _inside("weak-randomness", e,
                              f"`{e.code}` on line {e.line} derives a number from {source}. Miners influence it, and "
                              f"any contract called in the same block can compute the same number.")


def _is_period(modulus: Expr, walk: Walk) -> bool:
    """1 days, EPOCH_LENGTH, or a state variable that is set to `7 days`"""
    for n in walk.deep(modulus):
        value = walk.state[n.value].value if n.kind == "name" and n.value in walk.state else str(n)
        if TIME_UNITS & set(value.split()) or n.kind == "name" and _PERIOD.search(n.value):
            return True
    return False


def _is_number(e: Event, walk: Walk) -> bool:
    """Is this hash used to calculate or decide something, and not just as an identifier?"""
    line = e.owner.source.lines[e.line - 1]
    if _RANDOM_NAME.search(line) or _RANDOM_NAME.search(e.function.name) or re.search(r"\buint(8|16|32|64)\s*\(", line):
        return True
    return any(o.expr.kind == "binary" and o.expr.value in ("%", "/", "&", ">>", "<", ">", "<=", ">=")
               and e.expr in walk.deep(o.expr.args[0]) + walk.deep(o.expr.args[1]) for o in walk.events)


def _is_exact_time(e: Event, walk: Walk) -> bool:
    """now % 15 == 0 is a question about the time, not a draw."""
    x = e.expr
    return (x.kind == "binary" and str(x.args[0]) == "block.timestamp" and is_literal(x.args[1])
            and any(str(x) in map(str, f.sides) for f in walk.required) or _in_condition(e, walk))


def _in_condition(e: Event, walk: Walk) -> bool:
    return any(o.expr.kind == "binary" and o.expr.value in ("==", "!=") and o.line == e.line
               and str(e.expr) in map(str, o.expr.args) and any(map(is_literal, o.expr.args))
               and str(e.expr.args[0]) == "block.timestamp" for o in walk.events)


def _exact_timestamp(s: _Subject) -> Iterator[_Hit]:
    for walk in s.walks:
        for e in walk.events:
            if e.expr.kind != "binary" or e.expr.value not in ("==", "!="):
                continue
            a, b = e.expr.args
            for side, other in ((a, b), (b, a)):
                exact = str(side) == "block.timestamp" and not is_literal(other)
                modulo = side.kind == "binary" and side.value == "%" and str(side.args[0]) == "block.timestamp"
                if exact or modulo:
                    yield _inside("exact-timestamp", e,
                                  f"`{e.code}` on line {e.line} depends on the exact block timestamp, which the miner "
                                  f"of the block chooses within limits.")
                    break


def _tx_origin(s: _Subject) -> Iterator[_Hit]:
    for walk in (*s.walks, *s.modifiers):
        for e in walk.events:
            if e.expr.kind != "binary" or e.expr.value not in COMPARISONS:
                continue
            sides = set(map(str, e.expr.args))
            if "tx.origin" in sides and "msg.sender" not in sides and not any(map(is_literal, e.expr.args)):
                yield _inside("tx-origin", e,
                              f"`{e.code}` on line {e.line} trusts tx.origin. A malicious contract that the owner "
                              f"calls passes this check too.")


def _strict_balance(s: _Subject) -> Iterator[_Hit]:
    for walk in (*s.walks, *s.modifiers):
        for e in walk.events:
            if e.expr.kind == "binary" and e.expr.value in ("==", "!=") and "this.balance" in {
                    str(walk.expand(a)) for a in e.expr.args} and "0" not in map(str, e.expr.args):
                yield _inside("strict-balance", e,
                              f"`{e.code}` on line {e.line} can be made false for good by forcing Ether into the "
                              f"contract, for example with selfdestruct.")


# ---- hashes and signatures

def _packed_hash(s: _Subject) -> Iterator[_Hit]:
    for walk in s.walks:
        for e in walk.events:
            if e.expr.kind != "call" or str(e.expr.args[0]) not in _HASHES:
                continue
            args = e.expr.args[1:]
            if len(args) == 1 and args[0].kind == "call" and str(args[0].args[0]) == "abi.encodePacked":
                args = args[0].args[1:]
            dynamic = [a for a in args if re.search(r"^(string|bytes)$|\[\]$", walk.type_of(a)) or str(a) == "msg.data"]
            if len(dynamic) > 1:
                names = " and ".join(f"`{_label(a)}`" for a in dynamic[:3])
                yield _inside("packed-hash-collision", e,
                              f"`{e.code}` on line {e.line} packs {names} without their lengths, so moving bytes from "
                              f"one to the other gives the same hash.")


def _signatures(s: _Subject) -> Iterator[_Hit]:
    for walk in s.walks:
        for e in walk.events:
            if e.expr.kind != "call" or str(e.expr.args[0]) != "ecrecover" or len(e.expr.args) != 5:
                continue
            facts = walk.every_fact
            parts = {str(a) for a in e.expr.args[2:]} | {n for n in walk.chosen if walk.types.get(n) == "bytes"
                                                         and "sig" in n.lower()}
            keys = [(n, walk.deep(n.args[-1])) for o in walk.events for n in o.expr.walk()
                    if n.kind == "index" and walk.is_state(n)]
            key = next((n for n, made_of in keys if e.expr not in made_of and parts & set(map(str, made_of))), None)
            if key is not None:
                yield _at("signature-malleability", walk, e,
                          f"`{walk.entry.name}` remembers used signatures in `{root_name(key)}` by the signature "
                          f"itself. ecrecover (line {e.line}) also accepts the mirrored s value, which gives a second "
                          f"valid signature for the same message.")
            checked = {root_name(n) for f in facts for side in f.sides for n in walk.deep(side) if walk.is_state(n)}
            checked |= {root_name(n) for n in walk.deep(e.expr.args[1]) if walk.is_state(n)}
            used = any(n == e.expr for f in facts for side in f.sides for n in walk.deep(side))
            if used and _has_effects(walk) and not any(root_name(t) in checked for _, t, _ in walk.writes):
                yield _at("signature-replay", walk, e,
                          f"`{walk.entry.name}` acts on a signature (line {e.line}) without a nonce or a record of "
                          f"used messages, so the same signature works again.")
            for f in facts:
                for signer, other in (f.sides, f.sides[::-1]) if f.op == "==" else ():
                    if walk.expand(signer) == e.expr and other.value in walk.chosen and not any(
                            g.op == "!=" and "0" in map(str, g.sides) and {str(signer), str(other)} & set(
                                map(str, g.sides)) for g in facts):
                        yield _at("ecrecover-zero", walk, e,
                                  f"`{e.code}` on line {e.line} returns 0 for an invalid signature, and the caller "
                                  f"can pass 0 as `{_label(other)}`, so the check succeeds without any signature.")


# ---- storage

def _array_length(s: _Subject) -> Iterator[_Hit]:
    if s.contract.version >= (0, 6):
        return  # length is read-only since then
    for walk in s.walks:
        for e, target, value in walk.writes:
            if target.kind != "member" or target.value != "length" or walk.caller_checked(e.facts):
                continue
            facts, array = (*e.facts, *walk.required), str(target.args[0])
            direct = e.expr.value == "=" and value is not None and walk.is_chosen(value)
            shrinks = e.expr.value in ("--", "-=") or value is not None and walk.expand(value).value == "-"
            known = any(f.left == target or f.right == target for f in facts) or any(
                n.kind == "index" and str(n.args[0]) == array for x in walk.events if x.line <= e.line
                for n in x.expr.walk())
            if direct or shrinks and not known:
                yield _inside("array-length", e,
                              f"`{e.code}` on line {e.line} " + (
                                  "sets the length to a value the caller chooses." if direct else
                                  "wraps around to 2^256-1 when the array is empty.")
                              + f" After that every storage slot can be written through `{_label(target.args[0])}`.")


def _statements(statements: list[Statement]) -> Iterator[Statement]:
    for st in statements:
        yield st
        yield from _statements(st.body)
        yield from _statements(st.orelse)


def _uninitialized_storage(s: _Subject) -> Iterator[_Hit]:
    if not s.legacy:
        return
    structs = {name for c in s.lineage for name in c.info.structs}
    source = s.contract.source
    for f in s.contract.functions:
        found = list(_statements(s.contract.statements(f)))
        for i, st in enumerate(found):
            var = parse_variable(st.text) if st.kind == "simple" else None
            if var is None or not var.name or var.value or var.location in ("memory", "calldata"):
                continue
            if var.type.split(".")[-1] not in structs and not var.type.endswith("]"):
                continue
            if i + 1 < len(found) and re.match(rf"{re.escape(var.name)}\s*=(?!=)", found[i + 1].text):
                continue
            line = source.line_of(st.start)
            yield _Hit("uninitialized-storage", s.contract, f, line,
                       f"`{var.type} {var.name}` on line {line} is a storage pointer without a target, so it points at "
                       f"slot 0. Writing to it overwrites the contract's first state variables.")


def _shadowed_state(s: _Subject) -> Iterator[_Hit]:
    inherited = {v.name: (c, v) for c in reversed(s.lineage[1:]) for v in c.info.state_vars
                 if v.visibility != "private"}
    for v in s.contract.info.state_vars:
        if s.contract.version < (0, 6) and v.name in inherited:
            base, other = inherited[v.name]
            yield _Hit("shadowed-state", s.contract, None, v.line,
                       f"`{v.name}` on line {v.line} hides the variable of the same name in `{base.name}` (line "
                       f"{other.line}). Functions of `{base.name}` keep using their own copy.")


def _secrets(s: _Subject) -> Iterator[_Hit]:
    guessed = {str(x): walk.entry.name for walk in s.walks for f in walk.required if f.op == "=="
               for x, o in (f.sides, f.sides[::-1]) if x.kind == "name" and walk.is_chosen(o)}
    for v in s.contract.info.state_vars:
        if v.visibility == "public" or v.constant and v.type.startswith("uint") or v.type.startswith("address"):
            continue
        compared = v.visibility == "private" and v.name in guessed
        if _SECRET_NAME.search(v.name) and "hash" not in v.name.lower() or compared:
            use = f", and `{guessed[v.name]}` treats it as something callers don't know." if compared else "."
            yield _Hit("secret-on-chain", s.contract, None, v.line, f"`{v.name}` on line {v.line} isn't public, but "
                       f"anyone can read it from the chain's storage{use}")


def _locked_ether(s: _Subject) -> Iterator[_Hit]:
    if s.contract.info.kind != "contract" or s.contract.info.abstract or not s.project.complete(s.contract):
        return
    if any(s.contract.name in c.info.bases for c in s.project.contracts.values()):
        return  # a derived contract may add the way out
    payable = [f for c in s.lineage for f in c.functions if f.payable and f.body_span and f.kind != "modifier"
               and not re.match(r"\s*(revert|throw|require\s*\(\s*false)", s.contract.source.masked[
                   slice(*f.body_span)] if c.source is s.contract.source else "")]
    code = " ".join(c.source.masked[slice(*f.body_span)] for c in (*s.lineage, *s.project.libraries())
                    for f in c.functions if f.body_span)
    if payable and not _SENDS_ETHER.search(code) and "value:" not in re.sub(r"\s", "", code):
        own = [f for f in payable if f in s.contract.functions]
        line = own[0].start_line if own else s.contract.info.start_line
        yield _Hit("locked-ether", s.contract, None, line,
                   f"`{payable[0].name}` {f'(line {line}) ' if own else ''}is payable, but no function of "
                   f"`{s.contract.name}` sends Ether anywhere.")


# ---- code quality

def _text_checks(s: _Subject) -> Iterator[_Hit]:
    source = s.contract.source
    for f in s.contract.functions:
        for st in _statements(s.contract.statements(f)):
            line = source.line_of(st.start)
            code = " ".join(source.text[st.start:st.start + len(st.text)].split())
            if st.kind == "simple" and re.match(r"[\w.\[\]\s]*[\w\]]\s*=(\+\s*|-\s+)\w", st.text):
                yield _Hit("unary-typo", s.contract, f, line,
                           f"`{code}` on line {line} assigns a signed value instead of adding to or subtracting from "
                           f"the variable.")
            expr = parse_expression(st.text) if st.kind == "simple" and st.text != "_" else None
            if expr is not None and _does_nothing(expr):
                compares = expr.kind == "binary" and expr.value == "=="
                yield _Hit("no-effect", s.contract, f, line,
                           f"`{code}` on line {line} is evaluated and thrown away." + (
                               " It's a comparison; an assignment was probably meant." if compares else ""),
                           severity="medium" if compares else "")


def _does_nothing(x: Expr) -> bool:
    if x.kind in ("member", "index", "binary", "literal"):
        return not any(n.kind in ("call", "assign") or n.kind == "unary" and n.value in ("++", "--") for n in x.walk())
    if x.kind == "name":
        return x.value not in ("return", "throw", "break", "continue", "revert")
    # to.call.value(1 ether) without the second pair of parentheses only sets an option
    return (x.kind == "call" and x.args[0].kind == "member" and x.args[0].value in ("value", "gas")
            and x.args[0].args[0].kind == "member" and x.args[0].args[0].value == "call")


def _assert_on_input(s: _Subject) -> Iterator[_Hit]:
    for walk in s.walks:
        for e in walk.events:
            if e.function is not walk.entry or e.expr.kind != "call" or str(e.expr.args[0]) != "assert":
                continue
            condition = e.expr.args[1] if len(e.expr.args) > 1 else e.expr
            if condition.kind == "binary" and condition.value in COMPARISONS and any(
                    a.kind == "name" and a.value in walk.chosen and a.value not in walk.defs for a in condition.args):
                yield _at("assert-on-input", walk, e,
                          f"`{e.code}` on line {e.line} fails for ordinary bad input, which burns all gas (before "
                          f"0.8) and looks like an internal error.")


def _visibility(s: _Subject) -> Iterator[_Hit]:
    if s.legacy and s.contract.info.kind == "contract":
        named = [f for f in s.contract.functions if f.body_span and f.kind == "function"]
        silent = [f for f in named if f.visibility == "default"]
        # if nothing in the file states a visibility that's the style of the time, not an oversight
        if silent and (len(silent) < len(named) or any(f.name.startswith("_") for f in silent)):
            meant_internal = [f for f in silent if f.name.startswith("_")]
            first = (meant_internal or silent)[0]
            for f in silent:
                yield _Hit("default-visibility", s.contract, first, f.start_line,
                           f"`{first.name}` (line {first.start_line}) states no visibility and is therefore public" + (
                               ", although its name suggests an internal function." if meant_internal else "."),
                           severity="medium" if meant_internal else "")


def _deprecated(s: _Subject) -> Iterator[_Hit]:
    source, seen = s.contract.source, []
    lines = range(s.contract.info.start_line, s.contract.info.end_line + 1)
    masked = source.masked_lines
    for pattern, label in _DEPRECATED.items():
        found = [n for n in lines if re.search(pattern, masked[n - 1])]
        if found:
            seen.append((label, found))
    names = ", ".join(label for label, _ in seen)
    for _, found in seen:
        for n in found:
            yield _Hit("deprecated", s.contract, None, n, f"Uses {names}, first on line {min(f[0] for _, f in seen)}.")


def _unused(s: _Subject) -> Iterator[_Hit]:
    source, words = s.contract.source, s.project.words
    for v in s.contract.info.state_vars:
        if v.visibility in ("private", "internal", "default") and words[v.name] == 1 and "gap" not in v.name:
            yield _Hit("unused-variable", s.contract, None, v.line, f"`{v.name}` on line {v.line} is never used.")
    for f in s.contract.functions:
        body = s.code(f)
        for st in _statements(s.contract.statements(f)):
            var = parse_variable(st.text) if st.kind == "simple" and parse_expression(st.text) is None else None
            if var and var.name and len(re.findall(rf"(?<![\w$]){re.escape(var.name)}(?![\w$])", body)) == 1:
                line = source.line_of(st.start)
                yield _Hit("unused-variable", s.contract, None, line, f"`{var.name}` on line {line} is never used.")


def run_builtin(path: str | Path, source: SoliditySource | None = None, *,
                files: dict[str, SoliditySource] | None = None, default_version: str = "0.4.26",
                timeout: float = 30) -> StaticRun:
    """Same interface as run_slither. `default_version` is assumed for files without a pragma."""
    start = time.time()
    source = source or SoliditySource.from_file(path)
    try:
        findings = detect(files or {Path(path).name: source}, default_version, timeout)
    except TimeoutError:
        return StaticRun(tool="builtin", ok=False, duration_s=time.time() - start,
                         error=f"gave up after {timeout:g} s, this file is too complex for the built-in detectors")
    except RecursionError:
        return StaticRun(tool="builtin", ok=False, duration_s=time.time() - start,
                         error="the code is nested too deeply for the built-in detectors")
    except Exception as exc:  # odd input must not take the whole audit down
        return StaticRun(tool="builtin", ok=False, error=f"{type(exc).__name__}: {exc}", duration_s=time.time() - start)
    return StaticRun(tool="builtin", ok=True, findings=sort_static(findings), duration_s=time.time() - start)


def _bidi(source: SoliditySource) -> list[tuple[int, str]]:
    return [(source.line_of(m.start()), f"U+{ord(m.group()):04X}") for m in _BIDI.finditer(source.text)]


_CONTRACT_CHECKS: tuple[Callable[[_Subject], Iterator[_Hit]], ...] = (
    _misnamed_constructor,  # first, the others leave out what it reports
    _arithmetic, _ownership, _broken_modifier, _ledger_changes, _payouts, _dangerous_calls, _setters, _reentrancy,
    _unchecked_calls, _swallowed_calls, _hardcoded_gas, _payment_dos, _randomness, _exact_timestamp, _tx_origin,
    _strict_balance, _packed_hash, _signatures, _array_length, _uninitialized_storage, _shadowed_state, _secrets,
    _locked_ether, _text_checks, _assert_on_input, _visibility, _deprecated, _unused,
)
_SEVERITIES = ("critical", "high", "medium", "low", "informational")


def detect(files: dict[str, SoliditySource], default_version: str, timeout: float | None = None) -> list[Finding]:
    """Run every check. `files` has the audited file first, then its imports."""
    project = Project(files, default_version, deadline=time.monotonic() + timeout if timeout else None)
    hits: list[_Hit] = []
    for contract in project.contracts.values():
        if contract.info.kind == "interface":
            continue
        subject = _Subject(project, contract)
        for check in _CONTRACT_CHECKS:
            project.check_time()
            hits += check(subject)
    findings = _merge(hits)
    for i, (file, source) in enumerate(files.items()):
        found = _bidi(source)
        if found:
            check, (line, character) = CHECKS["bidi-character"], found[0]
            findings.append(_finding("bidi-character", check.severity, check.confidence, file if i else "",
                                     source.function_at_line(line), "", [n for n, _ in found],
                                     f"{character} on line {line} changes the order in which the line is shown."))
    return findings


def _merge(hits: list[_Hit]) -> list[Finding]:
    """One finding per check and function; the most severe occurrence explains it."""
    groups: dict[tuple, list[_Hit]] = {}
    for h in hits:
        f = h.function
        contract = "" if h.check in ("deprecated", "unused-variable") else h.contract.name  # one per file
        groups.setdefault((h.check, h.contract.file, contract, f.start_line if f else 0), []).append(h)
    out = []
    for (check_id, file, contract, _), group in groups.items():
        check = CHECKS[check_id]
        best = min(group, key=lambda h, d=check.severity: _SEVERITIES.index(h.severity or d))
        lines = sorted({h.line for h in group})
        others = [str(n) for n in lines if n != best.line]
        reason = best.reason + (f" Also on: {', '.join(others[:12])}." if others else "")
        via = sorted({h.via for h in group} - {""})
        reason += f" Reached through {', '.join(f'`{name}`' for name in via[:12])}." if via else ""
        out.append(_finding(check_id, best.severity or check.severity, best.confidence or check.confidence, file,
                            best.function, contract, lines, reason))
    return out


def _finding(check_id: str, severity: str, confidence: str, file: str, function: FunctionInfo | None, contract: str,
             lines: list[int], reason: str) -> Finding:
    check = CHECKS[check_id]
    where = f"In contract `{contract}`: " if contract and function is None else ""
    return Finding(function_name=function.name if function else "(contract)", file=file, vulnerability=check.title,
                   category=check.category, severity=severity, confidence=confidence, lines=lines,
                   code=function.source if function else "", reason=where + reason,
                   recommendation=check.recommendation, source="builtin", evidence=[f"builtin:{check_id}"])
