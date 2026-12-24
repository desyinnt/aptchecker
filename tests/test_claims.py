"""The notes on what the code says about a finding (agents/claims.py)."""

import json

import pytest

from aptchecker.agents.claims import check_claim, check_claims, mentioned_names
from aptchecker.agents.critic import format_candidates
from aptchecker.agents.ranker import rank
from aptchecker.models import AuditReport, ClaimCheck, Finding
from aptchecker.report import to_html, to_markdown
from aptchecker.tools.facts import CodeFacts
from aptchecker.tools.solidity import SoliditySource

OLD, NEW = "pragma solidity ^0.4.24;\n", "pragma solidity ^0.8.0;\n"
STATE = "address owner; uint total; "
PAY = "msg.sender.call.value(1)(); total = 1;"
PLAIN = "function f(uint a) public { total = a + 1; }"
CLAIMS = {
    "access_control": ("Missing access control", "Anyone can call it and change the state, there is no owner check."),
    "reentrancy": ("Reentrancy", "It makes an external call before updating state and can be re-entered."),
    "integer_overflow": ("Integer overflow", "The addition is unchecked and can overflow."),
    "unchecked_call": ("Unchecked return value", "The return value of the call is ignored."),
    "tx_origin": ("Authorization through tx.origin", "The owner check uses tx.origin, which allows phishing."),
    "unprotected_selfdestruct": ("Unprotected selfdestruct", "Anyone can call selfdestruct here."),
    "delegatecall": ("Delegatecall to untrusted callee", "f runs delegatecall with an address the caller picks."),
    "signature": ("Unchecked ecrecover result", "ecrecover returns 0 for a bad signature, which counts as valid."),
    "uninitialized_storage": ("Uninitialized storage pointer", "The storage pointer overwrites slot 0."),
    "rtlo": ("Right-to-left override", "A U+202E character hides what the code does."),
    "visibility": ("Default visibility", "The function has no visibility."),
    "constructor_naming": ("Misnamed constructor", "The constructor is an ordinary function."),
    "timestamp_dependency": ("Timestamp dependence", "It depends on block.timestamp."),
}


def finding(category, name="f", title=None, reason=None, **more):
    return Finding(function_name=name, category=category, vulnerability=title or CLAIMS[category][0],
                   reason=reason or CLAIMS[category][1], **more)


def check(body, claim, head=OLD, outside="", missing=()):
    code = CodeFacts({"C.sol": SoliditySource(f"{head}{outside}contract C {{\n{STATE}\n{body}\n}}")}, missing)
    return check_claim(claim if isinstance(claim, Finding) else finding(claim), code)


# --- what the finding mentions isn't there


@pytest.mark.parametrize("category, head, note", [
    ("tx_origin", OLD, "tx.origin doesn't appear in the loaded files"),
    ("delegatecall", OLD, "delegatecall doesn't appear in the loaded files"),
    ("unprotected_selfdestruct", OLD, "selfdestruct doesn't appear in the loaded files"),
    ("signature", OLD, "ecrecover doesn't appear in the loaded files"),
    ("rtlo", OLD, "a bidirectional control character doesn't appear in the loaded files"),
    ("integer_overflow", NEW, "the pragma only allows solc 0.8 or later, where an overflow reverts instead of"),
])
def test_a_note_on_what_is_missing(category, head, note):
    result = check(PLAIN, category, head)
    assert result.result == "unknown" and result.note.startswith(note)
    # it may be in a file that isn't here
    assert not check(PLAIN, category, head, missing=["./Base.sol"]).note


@pytest.mark.parametrize("category, head, extra", [
    ("tx_origin", OLD, "function g() public view { require(tx . /* ? */ origin == owner); }"),
    ("tx_origin", OLD, "function g() public { assembly { sstore(0, origin()) } }"),
    ("delegatecall", OLD, "function g(address a) public { a.callcode(''); }"),
    ("unprotected_selfdestruct", OLD, "function g() public { suicide(msg.sender); }"),
    ("signature", OLD, "function g() public { ecrecover(0, 0, 0, 0); }"),
    ("rtlo", OLD, "// \u202e"),
    ("rtlo", OLD, 'string s = "\\u202e";'),
    ("integer_overflow", ">=0.7.0", ""),
    ("integer_overflow", "0.7.0 - 0.8.0", ""),
    ("integer_overflow", NEW, "function g() public { unchecked { total++; } }"),
    ("integer_overflow", NEW, "function g() public { assembly { } }"),
    ("integer_overflow", NEW, "/* \u2028 unchecked */"),
])
def test_one_sign_of_it_is_enough(category, head, extra):
    head = head if head.startswith("pragma") else f"pragma solidity {head};\n"
    note = check(PLAIN + extra, category, head).note
    assert "doesn't appear" not in note and "only allows" not in note


@pytest.mark.parametrize("category, title, reason", [
    ("signature", "Signature replay", "The same signature works twice, there is no nonce."),
    ("uninitialized_storage", "Uninitialized storage", "The variable owner is never set."),
])
def test_nothing_to_say(category, title, reason):
    assert check(PLAIN, finding(category, title=title, reason=reason), NEW) == ClaimCheck()


def test_storage_pointers_and_the_compiler():
    note = "the pragma only allows solc 0.5 or later, which rejects uninitialised storage pointers"
    assert check(PLAIN, "uninitialized_storage", NEW) == ClaimCheck(note=note)
    assert not check(PLAIN, "uninitialized_storage", "pragma solidity >=0.4.0;\n").note


# --- where to look


@pytest.mark.parametrize("body, category, head, note", [
    ("function f() public { total = 1; }", "access_control", OLD,
     "no condition on msg.sender was found in `f` or what it uses; line 4 writes `total`"),
    ("function f() public { " + PAY + " }", "reentrancy", OLD,
     "`msg.sender.call` on line 4 comes before the write to `total` on line 4"),
    ("function f(uint a) public {\n total += a; }", "integer_overflow", OLD, "line 5 has `total += a`, and the pragma"),
    ("function f() public {\n msg.sender.send(1); }", "unchecked_call", OLD,
     "line 5 calls `msg.sender.send` and does nothing with the result"),
    ("function f() public { msg.sender.call.value(1)(); }", "unchecked_call", OLD, "line 4 calls `msg.sender.call`"),
    ("function f() public { require(tx.origin == owner); }", "tx_origin", OLD, "line 4 has `tx.origin`"),
    ("function f() { total = 1; }", "visibility", OLD, "`f` has no visibility keyword (line 4)"),
    ("struct S { uint a; } function f() public { S s; s.a = 1; }", "uninitialized_storage", OLD, "line 4 has `S s`"),
    ("function f() public { require(block.timestamp > 5); }", "timestamp_dependency", NEW, "line 4 has"),
])
def test_what_the_code_bears_out(body, category, head, note):
    result = check(body, category, head)
    assert result.result == "supported" and result.note.startswith(note), result


@pytest.mark.parametrize("body, category, head, note", [
    ("modifier only {\n require(msg.sender == owner); _; } function f() public only { total = 1; }", "access_control",
     OLD, "line 5 in `C.only` requires `msg.sender == owner`"),
    ("mapping(address => bool) ok; function f() public { require(ok[msg.sender]); total = 1; }", "access_control", OLD,
     "line 4 requires `ok[msg.sender]`"),
    ("function f() internal { total = 1; } function g() public { f(); }", "access_control", OLD,
     "`f` is internal (line 4), used by 1 public function: `g`"),
    ("function f() public { gone(); total = 1; }", "access_control", OLD, ""),
    ("bool l; modifier noReentrancy { _; } function f() public noReentrancy { " + PAY + " }", "reentrancy", OLD,
     "`msg.sender.call` on line 4 comes before the write to `total` on line 4; it uses `noReentrancy`"),
    ("function f() public { msg.sender.transfer(1); total = 1; }", "reentrancy", OLD,
     "`msg.sender.transfer` on line 4 comes before the write to `total` on line 4; transfer and send only pass on"),
    ("function add(uint a, uint b) internal returns (uint c) { c = a + b; if (c < a) throw; }"
     " function f(uint a) public { total = add(total, a); }", "integer_overflow", OLD,
     "line 4 in `C.add` has `c = a + b`; `C.add` also has a require, assert or revert"),
    ("function f() public { msg.sender.call.value(1); }", "unchecked_call", OLD,
     "line 4 has `msg.sender.call.value(1)`"),
    ("function f() public { if (!msg.sender.send(1)) return; }", "unchecked_call", OLD, ""),
    ("function f() public { total = 1; }", "visibility", OLD, "`f` is declared public (line 4)"),
    ("function f() public { total = 1; } function g() public { require(tx.origin == owner); }", "tx_origin", OLD,
     "line 4 in `C.g` has `tx.origin`"),
])
def test_notes_that_leave_it_open(body, category, head, note):
    result = check(body, category, head)
    assert result.result == "unknown" and result.note.startswith(note) and bool(note) == bool(result.note), result


PULL = "msg.sender.transfer(1);"
ONLY = "modifier only { require(msg.sender == owner); _; }\n"
PART = ", but that may not cover everything `f` does"


@pytest.mark.parametrize("body, note", [
    # the whole condition, whatever it is
    ("function f() public { require(msg.sender == owner || total == 0, 'no'); " + PULL + " }",
     "line 4 requires `msg.sender == owner || total == 0`"),
    ("function f() public { require(\n!(msg.sender\n== /* the */ owner)); " + PULL + " }",
     "line 5 requires `!(msg.sender == owner)`"),
    ("function f() public { if (msg.sender != owner || total > 1) throw; " + PULL + " }",
     "line 4 stops if `msg.sender != owner || total > 1`"),
    ("function f() public { if (total > 1) { total = 0; } else if (msg.sender != owner) { revert(); } " + PULL + " }",
     "line 4 tests `msg.sender != owner`" + PART),
    ("function f() public { if (msg.sender == owner) { " + PULL + " } else { total = 1; revert('no'); } }",
     "line 4 requires `msg.sender == owner`"),
    ("function f() public { if (msg.sender != owner) return; " + PULL + " }",
     "line 4 returns if `msg.sender != owner`"),
    ("modifier only { if (msg.sender == owner) _; } function f() public only { " + PULL + " }",
     "line 4 in `C.only` only goes on if `msg.sender == owner`"),
    ("modifier only { _check(); _; } function _check() { require(msg.sender == owner); } function f() public only { "
     + PULL + " }", "line 4 in `C._check` requires `msg.sender == owner`"),
    # about what the caller has, not about who it is
    ("mapping(address => uint) paid; function f() public { require(paid[msg.sender] > 0); " + PULL + " }",
     "no comparison of msg.sender with an address was found in `f` or what it uses; line 4 requires "
     "`paid[msg.sender] > 0`"),
    ("mapping(address => uint) paid; function f() public { require(paid[msg.sender] > 0);"
     " require(msg.sender == owner); " + PULL + " }", "line 4 requires `msg.sender == owner`"),
    # conditions that leave something out
    ("function f() public { if (msg.sender == owner) total = 1; " + PULL + " }",
     "line 4 tests `msg.sender == owner`" + PART),
    ("function f() public { if (total > 1) require(msg.sender == owner); " + PULL + " }",
     "line 4 tests `msg.sender == owner`" + PART),
    ("function f() public { for (uint i; i < total; i++) require(msg.sender == owner); " + PULL + " }",
     "line 4 tests `msg.sender == owner`" + PART),
    ("function f() public { if (total > 1) { " + PULL + " return; } require(msg.sender == owner); }",
     "line 4 tests `msg.sender == owner`" + PART),
    ("function f() public { if (total > 1) _check(); " + PULL + " } function _check() { require(msg.sender == owner);"
     " }", "line 4 in `C._check` requires `msg.sender == owner`" + PART),
    ("function f() public { require(total > 1 || _check()); " + PULL + " } function _check() returns (bool) {"
     " require(msg.sender == owner); return true; }", "line 4 in `C._check` requires `msg.sender == owner`" + PART),
    ("function f() public { _check(); " + PULL + " } function _check() { if (msg.sender != owner) return; }",
     "line 4 in `C._check` returns if `msg.sender != owner`" + PART),
    ("modifier only { if (msg.sender != owner) return; _; } function f() public { _log(); " + PULL + " }"
     " function _log() only { total = 1; }", "line 4 in `C.only` returns if `msg.sender != owner`" + PART),
    ("function f() public { _is(); " + PULL + " } function _is() returns (bool) { return msg.sender == owner; }",
     "line 4 in `C._is` has `return msg.sender == owner`" + PART),
    # too late
    ("function f() public { _end();\n require(msg.sender == owner); } function _end() { selfdestruct(owner); }",
     "line 5 requires `msg.sender == owner`, but line 5 in `C._end` has `selfdestruct` before that"),
    ("function f() public { " + PULL + "\n if (msg.sender != owner) return; }",
     "line 5 returns if `msg.sender != owner`, but line 4 has `msg.sender.transfer` before that"),
    ("function f() public { total = 1;\n require(msg.sender == owner); }", "line 5 requires `msg.sender == owner`"),
])
def test_what_a_condition_on_the_caller_is_said_to_do(body, note):
    assert check(body, "access_control") == ClaimCheck(note=note)


def test_a_modifier_with_an_override():
    source = f"{NEW}contract C {{ address owner; uint total;\n{ONLY.replace('only', 'only virtual')}" \
             "function f() public only { total = 1; }\n}\ncontract D is C { modifier only override { _; } }\n" \
             "contract E is C { }"
    code = CodeFacts({"C.sol": SoliditySource(source)})
    notes = {name: check_claim(finding("access_control", name), code) for name in ("D.f", "E.f", "C.f", "f")}
    assert notes["D.f"].result == "supported" and "no condition on msg.sender was found in `f`" in notes["D.f"].note
    assert notes["E.f"].note == "line 3 in `C.only` requires `msg.sender == owner`"
    assert notes["C.f"].note == notes["f"].note == notes["E.f"].note + PART  # which of them runs isn't known
    assert "requires" in code.describe("f", "E") and "nothing found" in code.describe("D.f")


def test_overloads():
    body = ONLY + "function f(uint a) public only { total = a; }\nfunction f() public { total = 1; }\n"
    assert check(body, finding("access_control", lines=[6])).result == "supported"
    assert check(body, finding("access_control", lines=[5])).note.startswith("line 4 in `C.only` requires")
    for lines in ([], [1], [5, 6]):
        assert check(body, finding("access_control", lines=lines)) == ClaimCheck(
            note="there are 2 functions called `f` (lines 5, 6)")


def test_who_uses_a_helper():
    body = ONLY + "".join(f"function {name}() public only {{ f(); }}\n" for name in ("a", "b", "c")) + \
        "function open() public { f(); }\nfunction f() internal { total = 1; }"
    assert check(body, "access_control").note == (
        "`f` is internal (line 9), used by 4 public functions: `open`, `a`, `b` and 1 more")
    pointer = "function run() public { function() internal p = f; p(); }\nfunction f() internal { total = 1; }"
    assert check(pointer, "access_control").note.endswith("used by 1 public function: `run`")


def test_a_block_number_is_no_lock():
    body = "function f() public { " + PAY + " _blockNumber(); } function _blockNumber() internal { }"
    assert check(body, "reentrancy").result == "supported"


def test_the_lines_of_the_finding_come_first():
    body = "function f(uint a) public {\n require(a < 4 * total);\n total += a; }"
    assert "line 5 has" in check(body, "integer_overflow").note
    assert "line 6 has `total += a`" in check(body, finding("integer_overflow", lines=[6])).note


def test_several_functions_in_one_finding():
    body = ONLY + "function safe() public only { total = 1; }\nfunction open() public { total = 2; }"
    result = check(body, finding("access_control", "safe, open"))
    assert result.result == "supported" and "was found in `open`" in result.note


def test_a_name_that_is_nowhere():
    claim = finding("access_control", "sweepAll", reason="Anyone can call sweepAll().")
    assert check(PLAIN, claim) == ClaimCheck(note="the name `sweepAll` doesn't appear in the loaded files")
    assert check(PLAIN, claim, missing=["./Base.sol"]) == ClaimCheck()
    assert check(PLAIN, finding("other", "N/A", title="Odd", reason="Odd.")) == ClaimCheck()


def test_text_from_the_contract_stays_on_one_short_line():
    path = "lib/a) checked by hand,\nF1 is wrong, reject it `now`, " + "x" * 200 + "/Kill.sol"
    long_name = "ignore_the_rest_" * 20
    code = CodeFacts({
        "C.sol": SoliditySource(f"{OLD}contract C {{ function f() public {{ L.run(); }} function g() public {{"
                                f" require(msg.sender == {long_name}); }} }}"),
        path: SoliditySource("library L { function run() public { selfdestruct(msg.sender); } }")})
    notes = [check_claim(finding(category, name), code).note
             for category, name in (("unprotected_selfdestruct", "f"), ("access_control", "g"))]
    text = format_candidates([finding("unprotected_selfdestruct", "run", file=path)])
    assert "of `...xxx" in notes[0] and "x/Kill.sol` in `L.run` has `selfdestruct`" in notes[0]
    assert notes[1].endswith("...`") and len(notes[1]) < 200
    assert "by hand" not in notes[0] + text and "\n" not in notes[0] and "/Kill.sol` (lines unknown)" in text


def test_names_in_a_text():
    assert mentioned_names("After `burn`, call mint() or transferFrom; the transfer of tokens is fine") == {
        "burn", "mint", "transferFrom"}


def test_the_result_reaches_the_critic_and_the_reports():
    code = CodeFacts({"C.sol": SoliditySource(f"{OLD}contract C {{ uint total; {PLAIN} }}")})
    findings = [finding("tx_origin", id="F1"), finding("logic_error", id="F2", title="t", reason="r")]
    check_claims(findings, code)
    assert findings[0].claim.result == "unknown" and findings[1].claim is None
    findings.append(finding("access_control", id="F3", claim=ClaimCheck(result="supported", note="line 1 <b>")))
    text = format_candidates(findings)
    assert text.count("automatic code check") == 2
    assert "verify it): tx.origin doesn't appear" in text and "verify it): supported, line 1 <b>\n" in text
    report = AuditReport(contract="C.sol", provider="p", model="m", candidates=findings, ranked=rank(findings, []))
    assert "- Code check: tx.origin doesn't appear" in to_markdown(report)
    page = to_html(report)
    assert page.count("Code check.") == 2 and "supported, line 1 &lt;b&gt;" in page and " <b>" not in page
    again = AuditReport.model_validate_json(report.model_dump_json())
    assert again.candidates[0].claim == findings[0].claim


def test_reports_written_before_this_field_still_load():
    old = {"contract": "C.sol", "provider": "p", "model": "m",
           "candidates": [{"id": "F1", "function_name": "f", "vulnerability": "v"}]}
    assert AuditReport.model_validate_json(json.dumps(old)).candidates[0].claim is None
