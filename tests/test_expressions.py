"""The statement and expression parsers behind the built-in detectors."""

import tracemalloc

import pytest

from aptchecker.tools.expressions import address_call, parse_expression
from aptchecker.tools.flow import Project, Walk
from aptchecker.tools.solidity import SoliditySource


@pytest.mark.parametrize(("text", "expected"), [
    ("a + b * c ** 2 - 1", "((a + (b * (c ** 2))) - 1)"),
    ("x = y += 1", "(x = (y += 1))"),
    ("!a && b || c == d", "((!a && b) || (c == d))"),
    ("ok ? a : b ? c : d", "(ok ? a : (b ? c : d))"),
    ("uint256(_cnt) * address(this).balance", "(_cnt * this.balance)"),
    ("_msgSender() == owner && now > end", "((msg.sender == owner) && (block.timestamp > end))"),
    ("m[a][b].c(1 ether, \"x\")", "m[a][b].c(1 ether, \"x\")"),
    ("(bool ok, ) = a.b", "(ok = a.b)"),
    ("a +", None),
    ("return x", None),
])
def test_parse_expression(text, expected):
    parsed = parse_expression(text)
    assert (str(parsed) if parsed else None) == expected


@pytest.mark.parametrize(("text", "kind", "value"), [
    ("to.transfer(x)", "transfer", "x"),
    ("to.call.value(x).gas(5000)()", "call", "x"),
    ("to.call{value: x, gas: 5000}(\"\")", "call", "x"),
    ("to.delegatecall(data)", "delegatecall", "None"),
])
def test_address_call(text, kind, value):
    call = address_call(parse_expression(text))
    assert (call.kind, str(call.target), str(call.value)) == (kind, "to", value)
    assert address_call(parse_expression("token.transfer(to, x)")) is None


def test_walk_follows_modifiers_and_internal_calls():
    source = SoliditySource("""pragma solidity ^0.4.24;
contract C {
    address owner; uint256 total;
    modifier only(address who) { require(msg.sender == who); _; }
    function add(uint256 v) public only(owner) { if (v < 10) { _add(v); } }
    function _add(uint256 amount) internal { total += amount; }
}""")
    project = Project({"C.sol": source}, "0.4.26")
    contract = project.contracts["C"]
    walk = Walk(project, contract, next(f for f in contract.functions if f.name == "add"))
    [(event, target, _)] = walk.writes
    assert (str(target), event.line, event.function.name) == ("total", 6, "_add")
    assert [(f.op, str(f.left).split("#")[0], str(f.right)) for f in event.facts] == [
        ("==", "msg.sender", "owner"), (">", "10", next(iter(walk.chosen)))]
    assert walk.caller_checked(event.facts) and not event.checked


def test_long_chains_are_given_up_early():
    # every node keeps its text, so reading all of it first would take memory with the square of the length
    tracemalloc.start()
    try:
        assert parse_expression("a + " * 5_000 + "a") is None
        assert parse_expression("a" + "[0]" * 5_000) is None
        assert tracemalloc.get_traced_memory()[1] < 5_000_000
    finally:
        tracemalloc.stop()
    assert parse_expression("a + " * 100 + "a") is not None
