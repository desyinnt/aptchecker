"""Look up what a finding talks about in the facts read from the code. No model involved.

The result is a note for the critic and for whoever reads the report. "supported" means that what the finding needs is
in the text, which doesn't make it a bug; without that it's only a remark that says where to look. A note never
changes a finding's score or its place in the list: whether a guard, a lock or a visible check really works can't be
read from the text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from ..models import ClaimCheck, Finding
from ..taxonomy import classify_text
from ..tools.facts import EFFECTS, QUESTION_LIMIT, REVERTS, CodeFacts, FunctionFacts, Site, gas_limited, qualifier
from ..tools.textscan import quoted

Answer = tuple[str, str]  # result, note

UNKNOWN: Answer = ("unknown", "")
_LOCK = re.compile(r"reentran|(?<![bc])lock|mutex", re.IGNORECASE)  # not blockNumber or clock
# msg.sender itself is compared, or something that is stored for it
COMPARED = re.compile(r"(msg\.sender|tx\.origin|_msgSender\(\))\)* *[!=]="
                      r"|[!=]= *(\w+\()*(msg\.sender|tx\.origin|_msgSender)")
_LOOKED_UP = re.compile(r"\[(msg\.sender|_msgSender\(\))\][^&|]*[=<>]")
_TESTS = re.compile(r"\b(require|assert|revert|throw)\b")
# worth a note if the finding names it (first pattern) and it's nowhere in the code (second)
_WORDS = {
    "tx_origin": ("tx.origin", r"tx\.?\s?origin", r"\borigin\b"),
    "delegatecall": ("delegatecall", r"delegatecall|callcode", r"delegatecall|callcode"),
    "unprotected_selfdestruct": ("selfdestruct", r"self-?destruct|suicid", r"selfdestruct|suicide"),
    "signature": ("ecrecover", r"ecrecover", r"ecrecover"),
    "rtlo": ("a bidirectional control character", r"right[ -]to[ -]left|\brtlo?\b|bidi|202e",
             "[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]|\\\\u(061|20[0126])"),
}


@dataclass
class _Claim:
    finding: Finding
    facts: CodeFacts
    functions: list[FunctionFacts]  # what function_name can refer to; empty if it names none
    text: str

    def sites(self, *kinds: str) -> list[Site]:
        """Those on a line the finding gives come first."""
        found = [s for f in self.functions for s in self.facts.sites(f, *kinds)]
        return sorted(found, key=lambda s: s.line not in self.finding.lines)

    def at(self, site: Site) -> str:
        obvious = {f.qualified_name for f in self.functions} == {site.where}
        return self.facts.place(site) + ("" if obvious else f" in {quoted(site.where)}")


def mentioned_names(text: str) -> set[str]:
    """Identifiers a text names as code: f(...), `f`, 'f', or anything in camelCase or with an underscore.

    Plain words don't count, or every "transfer of tokens" would mention transfer().
    """
    called = re.findall(r"\b([A-Za-z_$][\w$]*)\s*\(|[`'\"]([A-Za-z_$][\w$]*)(?:\(\))?[`'\"]", text)
    looks_like_code = re.findall(r"\b(_\w+|[a-z]+\w*[A-Z_]\w*)\b", text)
    return {a or b for a, b in called} | set(looks_like_code)


def _check_caller(c: _Claim) -> Answer:
    answers = [answer for f in c.functions if (answer := _caller_of(c, f)) != UNKNOWN]
    return max(answers, key=lambda answer: answer[0] == "supported", default=UNKNOWN)


def _caller_of(c: _Claim, f: FunctionFacts) -> Answer:
    facts, name = c.facts, quoted(f.name)
    guards = sorted(facts.guards(f), key=lambda s: (not COMPARED.search(s.what), bool(_LOOKED_UP.search(s.what))))
    if guards:
        guard = guards[0]
        # a revert undoes what came before it, but after selfdestruct nothing runs any more
        earlier = facts.before(f, guard, *(["selfdestruct"] if guard.note in REVERTS else EFFECTS))
        amount = _LOOKED_UP.search(guard.what) and not any(COMPARED.search(s.what) for s in facts.sites(f, "caller"))
        return "unknown", ((f"no comparison of msg.sender with an address was found in {name} or what it uses; "
                            if amount else "")
                           + f"{c.at(guard)} {guard.note} {guard.what}"
                           + (f", but {c.at(earlier)} has {earlier.what} before that" if earlier else ""))
    looks = sorted(facts.sites(f, "caller"), key=lambda s: not s.note)
    if looks and looks[0].note:
        verb = "has" if looks[0].note == "compares" else looks[0].note
        return "unknown", f"{c.at(looks[0])} {verb} {looks[0].what}, but that may not cover everything {name} does"
    if looks:
        return "unknown", f"{c.at(looks[0])} uses the caller's address: {looks[0].what}"
    effects = facts.sites(f, *EFFECTS)
    if f.entry and effects and not facts.does(f, "unknown", "assembly") and not _checks_signature(c, f):
        site = min(effects, key=lambda s: (s.kind != "selfdestruct", s.kind != "ether", s.kind != "write"))
        return "supported", (f"no condition on msg.sender was found in {name} or what it uses; "
                             f"{c.at(site)} {'writes' if site.kind == 'write' else 'has'} {site.what}")
    if f.info.kind in ("constructor", "legacy_constructor"):
        return "unknown", f"{name} is a constructor (line {f.info.start_line})"
    if f.info.visibility in ("internal", "private"):
        # those without any condition on the caller first
        users = sorted((x for x in facts.callers(f) if x.entry), key=lambda x: facts.does(x, "caller"))
        note = f"{name} is {f.info.visibility} (line {f.info.start_line})"
        if users:
            note += (f", used by {len(users)} public function{'s' if len(users) > 1 else ''}: "
                     + ", ".join(quoted(x.name) for x in users[:3])
                     + (f" and {len(users) - 3} more" if len(users) > 3 else ""))
        return "unknown", note
    return UNKNOWN


def _checks_signature(c: _Claim, fn: FunctionFacts) -> bool:
    return any(re.search(r"(?i)recover|signature|proof", _body(f)) for f in c.facts.followed(fn))


def _body(fn: FunctionFacts) -> str:
    return fn.contract.words.text[slice(*fn.info.body_span)] if fn.info.body_span else ""


def _check_reentrancy(c: _Claim) -> Answer:
    pairs = [p for f in c.functions for p in c.facts.after_call(f)]
    if not pairs:
        calls = c.sites("call")
        return ("unknown", f"{c.at(calls[0])} calls {calls[0].what}") if calls else UNKNOWN
    call, write = min(pairs, key=lambda p: (gas_limited(p[0]), bool(_LOCK.search(p[1].where))))
    note = f"{call.what} on {c.at(call)} comes before the write to {write.what} on {c.at(write)}"
    locks = [x.name for f in c.functions for x in c.facts.followed(f) if _LOCK.search(x.name) and x is not f]
    if locks:
        return "unknown", f"{note}; it uses {quoted(locks[0])}"
    if gas_limited(call):
        return "unknown", f"{note}; transfer and send only pass on 2300 gas"
    return "supported", note


def _check_overflow(c: _Claim) -> Answer:
    found = [s for s in c.sites("math") if s.note != "loop counter"]
    unchecked = c.sites("unchecked")
    if not found or not (c.facts.versions and c.facts.can_be_below(0, 8) or unchecked):
        return UNKNOWN
    tested = {x.qualified_name for f in c.functions for x in c.facts.followed(f)
              if x not in c.functions and _TESTS.search(_body(x))}
    site = min(found, key=lambda s: s.where in tested)
    note = f"{c.at(site)} has {site.what}"
    if site.where in tested:
        return "unknown", f"{note}; {quoted(site.where)} also has a require, assert or revert"
    if unchecked:
        return "unknown", f"{note}, and {c.at(unchecked[0])} has an unchecked block"
    return "supported", note + ", and the pragma allows solc before 0.8, where that can wrap"


def _check_unchecked_call(c: _Claim) -> Answer:
    for site in c.sites("uncalled"):
        return "unknown", f"{c.at(site)} has {site.what} without the last (), so nothing is called"
    for site in c.sites("ignored"):
        return "supported", f"{c.at(site)} calls {site.what} and does nothing with the result"
    return UNKNOWN


def _check_constructor_name(c: _Claim) -> Answer:
    names = {x.name.lower() for x in c.facts.contracts} | {"constructor"}
    for f in c.functions:
        if f.info.kind == "function" and f.entry and f.name.lower() in names:
            return "supported", f"{quoted(f.name)} is an ordinary function (line {f.info.start_line})"
    return UNKNOWN


def _check_visibility(c: _Claim) -> Answer:
    for f in sorted(c.functions, key=lambda f: f.info.visibility != "default"):
        if f.info.kind == "function" and f.info.visibility == "default":
            return "supported", f"{quoted(f.name)} has no visibility keyword (line {f.info.start_line})"
        if f.info.kind == "function":
            return "unknown", f"{quoted(f.name)} is declared {f.info.visibility} (line {f.info.start_line})"
    return UNKNOWN


def _check_use(*kinds: str) -> Callable[[_Claim], Answer]:
    def check(c: _Claim) -> Answer:
        for site in c.sites(*kinds):
            return "supported", f"{c.at(site)} has {site.what}"
        for f in c.facts.functions:
            for site in c.facts.sites(f, *kinds):
                return "unknown", f"{c.at(site)} has {site.what}"
        return UNKNOWN
    return check


def _check_selfdestruct(c: _Claim) -> Answer:
    if c.sites("selfdestruct", "delegatecall"):
        return _check_caller(c)
    return "unknown", _check_use("selfdestruct")(c)[1]


def _check_storage_pointer(c: _Claim) -> Answer:
    for site in c.sites("wild"):
        if "pointer" in site.note:
            return "supported", f"{c.at(site)} has {site.what}, {site.note}"
    return UNKNOWN


_CHECKS: dict[str, Callable[[_Claim], Answer]] = {
    "access_control": _check_caller,
    "unprotected_withdrawal": _check_caller,
    "unprotected_selfdestruct": _check_selfdestruct,
    "reentrancy": _check_reentrancy,
    "integer_overflow": _check_overflow,
    "unchecked_call": _check_unchecked_call,
    "tx_origin": _check_use("tx_origin"),
    "timestamp_dependency": _check_use("time", "block"),
    "delegatecall": _check_use("delegatecall"),
    "constructor_naming": _check_constructor_name,
    "visibility": _check_visibility,
    "uninitialized_storage": _check_storage_pointer,
}


def _missing(c: _Claim) -> str:
    """What the finding mentions although it isn't in the code. Only if all of the code is loaded."""
    category, facts = c.finding.category, c.facts
    if category == "uninitialized_storage" and not facts.can_be_below(0, 5) and re.search(
            r"storage (pointer|reference)", c.text, re.IGNORECASE):
        return "the pragma only allows solc 0.5 or later, which rejects uninitialised storage pointers"
    if not facts.complete:
        return ""
    if category == "integer_overflow" and not facts.can_be_below(0, 8) and not facts.contains(
            r"\b(unchecked|assembly)\b"):
        return ("the pragma only allows solc 0.8 or later, where an overflow reverts instead of wrapping, except in "
                "unchecked blocks, assembly, conversions and shifts; the loaded files have no unchecked or assembly")
    name, mentioned, code = _WORDS.get(category, ("", "", ""))
    if name and re.search(mentioned, c.text, re.IGNORECASE) and not facts.contains(code):
        return f"{name} doesn't appear in the loaded files"
    return ""


def _named_functions(finding: Finding, facts: CodeFacts) -> tuple[list[FunctionFacts], str]:
    """The functions function_name refers to, or a note on why that isn't clear."""
    found: dict[FunctionFacts, None] = {}
    missing = ""
    main = next(iter(facts.files))
    for part in re.split(r"\bn/a\b|,|/|&|\band\b", re.sub(r"\([^)]*\)", "", finding.function_name), flags=re.I):
        name = part.replace("function ", "").strip(" `'\"")
        if not re.fullmatch(r"[A-Za-z_$][\w$]*(\.[\w$]+)*", name):
            continue
        functions = facts.find(name, finding.file or main)
        if not functions and not facts.contains(rf"(?i)(?<![\w$]){re.escape(name.rsplit('.', 1)[-1])}(?![\w$])"):
            missing = missing or name
        functions = [f for f in functions if f.info.body_span]
        functions = [f for f in functions if f.file == (finding.file or main) and any(
            f.info.start_line <= n <= f.info.end_line for n in finding.lines)] or functions
        if len(functions) > 1:
            lines = ", ".join(str(f.info.start_line) for f in functions[:5]) + (", ..." if len(functions) > 5 else "")
            return [], f"there are {len(functions)} functions called {quoted(name)} (lines {lines})"
        found.update(dict.fromkeys(facts.seen_from(qualifier(name), f) for f in functions))
    if missing and not found and facts.complete:
        return [], f"the name {quoted(missing)} doesn't appear in the loaded files"
    return list(found), ""


def check_claim(finding: Finding, facts: CodeFacts) -> ClaimCheck:
    functions, unclear = _named_functions(finding, facts)
    if unclear:
        return ClaimCheck(note=unclear)
    text = "\n".join((finding.vulnerability, finding.reason, finding.exploit_scenario))
    claim = _Claim(finding, facts, functions, text)
    category = finding.category
    if category == "other" and len(titled := classify_text(finding.vulnerability)) == 1:
        category = next(iter(titled))
    result, note = _CHECKS[category](claim) if category in _CHECKS and functions else UNKNOWN
    return ClaimCheck(result=result, note=note or _missing(claim))


def check_claims(findings: list[Finding], facts: CodeFacts) -> None:
    """Fill in `claim` on every finding the facts say something about."""
    facts.clock.restart(QUESTION_LIMIT)
    for finding in findings:
        claim = check_claim(finding, facts)
        if claim.note:
            finding.claim = claim
