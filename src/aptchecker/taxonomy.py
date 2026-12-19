"""Vulnerability taxonomy.

The auditor agents label each finding with one of these category ids, and the
evaluation code uses the same ids (plus keyword rules for free-text titles) to
decide whether a finding matches a ground-truth label. Keeping both in one place
means the matching rules are explicit and reproducible.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Category:
    id: str
    title: str
    swc: tuple[str, ...]
    patterns: tuple[str, ...]


CATEGORIES: tuple[Category, ...] = (
    Category("integer_overflow", "Integer overflow / underflow", ("SWC-101",),
             (r"overflow", r"underflow", r"integer arithmetic", r"arithmetic (bug|error|issue)",
              r"wrap(s|ping)?[ -]?around", r"unchecked math", r"safemath")),
    Category("reentrancy", "Reentrancy", ("SWC-107",), (r"re-?entran", r"recursive call")),
    Category("access_control", "Missing or broken access control", ("SWC-105", "SWC-106"),
             (r"access[ -]control", r"unauthori[sz]ed", r"unprotected", r"missing (access|modifier|authori|owner)",
              r"onlyowner", r"ownership", r"owner(ship)? (change|takeover|hijack)", r"privilege",
              r"anyone can", r"arbitrary (user|caller|sender|address)", r"permission", r"authori[sz]ation",
              r"hijack", r"take ?over")),
    Category("constructor_naming", "Misnamed / typo constructor", ("SWC-118",),
             (r"constructor (name|typo)", r"typo", r"wrong(ly)? named constructor", r"incorrect constructor",
              r"misnamed constructor", r"constructor.*(mismatch|misspel)")),
    Category("unprotected_withdrawal", "Unprotected Ether / token withdrawal", ("SWC-105",),
             (r"withdraw", r"ether (leak|drain|theft)", r"drain", r"steal", r"refund")),
    Category("unprotected_selfdestruct", "Unprotected selfdestruct", ("SWC-106",), (r"self-?destruct", r"suicid")),
    Category("tx_origin", "Authorization through tx.origin", ("SWC-115",), (r"tx\.?[ _-]?origin",)),
    Category("bad_randomness", "Weak / predictable randomness", ("SWC-120",),
             (r"random", r"prng", r"predictable", r"blockhash", r"block\.?hash")),
    Category("timestamp_dependency", "Timestamp dependence", ("SWC-116",),
             (r"timestamp", r"block\.?timestamp", r"\bnow\b", r"time manipulation", r"time[ -]?dependen")),
    Category("unchecked_call", "Unchecked call / send return value", ("SWC-104",),
             (r"unchecked[ -](return|send|call|low[ -]level|transfer|external)", r"return value",
              r"unhandled[ -]exception", r"failed send", r"low[ -]level call", r"unchecked-send")),
    Category("delegatecall", "Delegatecall to untrusted callee", ("SWC-112",), (r"delegatecall",)),
    Category("dos", "Denial of service", ("SWC-113", "SWC-126", "SWC-128"),
             (r"denial[ -]of[ -]service", r"\bdos\b", r"gas limit", r"griefing", r"unbounded loop", r"out of gas")),
    Category("front_running", "Front-running / transaction-order dependence", ("SWC-114",),
             (r"front[ -]?run", r"race condition", r"transaction[ -]order", r"\btod\b")),
    Category("logic_error", "Business-logic / incorrect computation", (),
             (r"logic", r"incorrect (comparison|calculation|check|operator|computation)",
              r"wrong (comparison|operator|calculation|check)", r"allowance", r"incorrect balance")),
    Category("token_inflation", "Unbounded minting / supply inflation", (),
             (r"inflat", r"total ?supply", r"arbitrary mint", r"unlimited mint", r"devalu")),
    Category("price_manipulation", "Price / oracle manipulation", (), (r"price manipulation", r"oracle")),
    Category("visibility", "Default or wrong visibility", ("SWC-100", "SWC-108"),
             (r"visibility", r"default public")),
    Category("uninitialized_storage", "Uninitialized storage pointer", ("SWC-109",),
             (r"uninitiali[sz]ed (storage|local|pointer|struct)", r"storage pointer")),
    Category("shadowing", "State variable shadowing", ("SWC-119",), (r"shadow",)),
    Category("signature", "Signature malleability / replay", ("SWC-117", "SWC-121", "SWC-122"),
             (r"signature", r"ecrecover", r"malleab", r"replay")),
    Category("arbitrary_storage_write", "Write to arbitrary storage location", ("SWC-124",),
             (r"arbitrary storage", r"write to arbitrary", r"storage (collision|location)")),
    Category("assert_violation", "Assert violation", ("SWC-110",), (r"assert",)),
    Category("requirement_violation", "Requirement violation", ("SWC-123",), (r"requirement violation",)),
    Category("deprecated", "Deprecated Solidity features", ("SWC-111",),
             (r"deprecated", r"\bsha3\b", r"\bthrow\b", r"callcode")),
    Category("hash_collision", "Hash collision with variable-length arguments", ("SWC-133",),
             (r"hash collision", r"encodepacked")),
    Category("hardcoded_gas", "Message call with hard-coded gas", ("SWC-134",),
             (r"hard-?coded gas", r"2300 gas", r"fixed (amount of )?gas")),
    Category("unexpected_balance", "Strict / unexpected Ether balance", ("SWC-132",),
             (r"(strict|exact) (balance|equality)", r"unexpected ether", r"forcibly sen")),
    Category("private_data", "Unencrypted private data on-chain", ("SWC-136",),
             (r"private (data|variable|information)", r"unencrypted", r"on-?chain secret")),
    Category("rtlo", "Right-to-left override character", ("SWC-130",), (r"right[ -]to[ -]left", r"rtlo", r"u\+202e")),
    Category("unused_code", "Unused variables / code with no effect", ("SWC-131", "SWC-135"),
             (r"unused", r"no effect", r"dead code")),
    Category("locked_ether", "Locked Ether", (), (r"locked ether", r"ether (is )?locked", r"locks? ether")),
    Category("other", "Other", (), ()),
)

CATEGORY_IDS: frozenset[str] = frozenset(c.id for c in CATEGORIES)
_COMPILED = [(c.id, [re.compile(p, re.IGNORECASE) for p in c.patterns]) for c in CATEGORIES]


def classify_text(text: str) -> set[str]:
    """Return every category whose keyword patterns occur in ``text``."""
    text = text or ""
    return {cid for cid, patterns in _COMPILED if any(p.search(text) for p in patterns)}


# Ground-truth labels in the dataset -> the set of categories a finding may carry to count as a match.
LABEL_CATEGORIES: dict[str, frozenset[str]] = {
    "integer overflow": frozenset({"integer_overflow"}),
    "integer arithmetic bugs": frozenset({"integer_overflow"}),
    "overflow-underflow": frozenset({"integer_overflow"}),
    "re-entrancy": frozenset({"reentrancy"}),
    "reentrancy": frozenset({"reentrancy"}),
    "timestamp-dependency": frozenset({"timestamp_dependency"}),
    "tx.origin": frozenset({"tx_origin"}),
    "authorization through tx.origin": frozenset({"tx_origin"}),
    "unchecked-send": frozenset({"unchecked_call"}),
    "unhandled-exceptions": frozenset({"unchecked_call"}),
    "unchecked return value from external call": frozenset({"unchecked_call"}),
    "wrong logic": frozenset({"logic_error", "access_control", "unprotected_withdrawal"}),
    "incorrect comparison in transferfrom": frozenset({"logic_error", "access_control"}),
    "access control": frozenset({"access_control"}),
    "ownership change": frozenset({"access_control"}),
    "incorrect owner check": frozenset({"access_control", "logic_error"}),
    "account hijack & asset inflation": frozenset({"access_control", "token_inflation"}),
    "rbtc smart contract security flaw": frozenset({"access_control"}),
    "typo constructor": frozenset({"constructor_naming", "access_control"}),
    "incorrect constructor name": frozenset({"constructor_naming", "access_control"}),
    "unprotected ether withdrawal": frozenset({"unprotected_withdrawal", "access_control", "logic_error",
                                              "constructor_naming"}),
    "unprotected selfdestruct": frozenset({"unprotected_selfdestruct", "access_control"}),
    "bad randomness": frozenset({"bad_randomness"}),
    "predictable randomness": frozenset({"bad_randomness"}),
    "weak sources of randomness from chain attributes": frozenset({"bad_randomness"}),
    "token devalue": frozenset({"logic_error", "token_inflation", "integer_overflow"}),
    "access control price manipulation": frozenset({"access_control", "price_manipulation"}),
    "arbitrary token transfer": frozenset({"access_control", "logic_error"}),
    "function default visibility": frozenset({"visibility", "access_control"}),
    "state variable default visibility": frozenset({"visibility"}),
    "uninitialized storage pointer": frozenset({"uninitialized_storage"}),
    "assert violation": frozenset({"assert_violation"}),
    "use of deprecated solidity functions": frozenset({"deprecated"}),
    "delegatecall to untrusted callee": frozenset({"delegatecall"}),
    "dos with failed call": frozenset({"dos", "unchecked_call"}),
    "signature malleability": frozenset({"signature"}),
    "shadowing state variables": frozenset({"shadowing"}),
    "requirement violation": frozenset({"requirement_violation"}),
    "write to arbitrary storage location": frozenset({"arbitrary_storage_write"}),
    "insufficient gas griefing": frozenset({"dos"}),
    "right-to-left-override control character (u+202e)": frozenset({"rtlo"}),
    "presence of unused variables": frozenset({"unused_code"}),
    "code with no effects": frozenset({"unused_code"}),
    "unexpected ether balance": frozenset({"unexpected_balance"}),
    "hash collisions with multiple variable length arguments": frozenset({"hash_collision"}),
    "message call with hardcoded gas amount": frozenset({"hardcoded_gas"}),
    "unencrypted private data on-chain": frozenset({"private_data"}),
}


def label_categories(label: str) -> frozenset[str]:
    key = " ".join((label or "").strip().lower().split())
    if key in LABEL_CATEGORIES:
        return LABEL_CATEGORIES[key]
    if key.startswith("integer overflow"):
        return frozenset({"integer_overflow"})
    found = classify_text(key)
    return frozenset(found) if found else frozenset({"other"})


def category_prompt_table() -> str:
    """A compact table of the categories, for the agents' system prompts."""
    return "\n".join(f"- {c.id}: {c.title}" + (f" ({', '.join(c.swc)})" if c.swc else "") for c in CATEGORIES)
