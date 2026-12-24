import time

import pytest

from aptchecker.tools.solidity import (SoliditySource, mask_comments_and_strings, normalize_function_name,
                                      resolve_solc_version)


def test_functions_and_lines(wallet_path):
    src = SoliditySource.from_file(wallet_path)
    names = [f.name for f in src.functions]
    assert names == ["initWallet", "deposit", "withdraw", "migrateTo"]
    withdraw = src.find_functions("withdraw")[0]
    assert (withdraw.start_line, withdraw.end_line) == (20, 24)
    assert "msg.sender.transfer(amount);" in withdraw.source
    assert withdraw.visibility == "public"
    assert src.function_at_line(22).name == "withdraw"


def test_comments_strings_modifiers_and_legacy_constructor(token_path):
    src = SoliditySource.from_file(token_path)
    assert [c.name for c in src.contracts] == ["Owned", "Token"]
    assert src.contracts[1].bases == ["Owned"]
    by_name = {f.name: f for f in src.functions}
    assert "foo" not in by_name  # inside a comment
    assert by_name["Owned"].kind == "legacy_constructor"
    assert by_name["onlyOwner"].kind == "modifier"
    assert by_name["mint"].modifiers == ["onlyOwner"]
    assert by_name["mint"].visibility == "external"
    assert by_name["fallback"].kind == "fallback" and by_name["fallback"].payable
    assert by_name["batchTransfer"].end_line == 24


def test_mask_keeps_offsets():
    text = 'a // c {\nb "x{y" /* z\n } */ c'
    masked = mask_comments_and_strings(text)
    assert len(masked) == len(text)
    assert masked.count("\n") == text.count("\n")
    assert "{" not in masked and "}" not in masked


def test_pragma_resolution():
    assert resolve_solc_version("^0.4.24") == "0.4.26"
    assert resolve_solc_version("0.4.24") == "0.4.24"
    assert resolve_solc_version(">=0.4.22 <0.6.0") == "0.5.17"
    assert resolve_solc_version(">=0.5.0") == "0.5.17"
    assert resolve_solc_version("~0.6.2") == "0.6.12"
    assert resolve_solc_version(None) is None


def test_normalize_function_name():
    assert normalize_function_name("Token.transfer(address,uint256)") == "transfer"
    assert normalize_function_name("function batchTransfer") == "batchtransfer"


def test_state_variables_and_parameters():
    src = SoliditySource("""pragma solidity ^0.8.0;
abstract contract C {
    struct Item { uint256 a; }
    mapping(address => mapping(address => uint256)) internal allowed; // uint256 fake;
    uint256 public constant MAX = 5 * 10;
    Item[] items;
    event Sent(address to);
    function f(address payable to, uint256[] calldata, Item memory x) external returns (bool ok) {}
    function g() external virtual;
}""")
    [c] = src.contracts
    assert c.abstract and c.structs == ["Item"]
    assert [(v.name, v.type, v.visibility, v.constant, v.line) for v in c.state_vars] == [
        ("allowed", "mapping(address => mapping(address => uint256))", "internal", False, 4),
        ("MAX", "uint256", "public", True, 5), ("items", "Item[]", "default", False, 6)]
    f, g = src.functions
    assert [(p.type, p.name, p.location) for p in f.params] == [
        ("address payable", "to", ""), ("uint256[]", "", "calldata"), ("Item", "x", "memory")]
    assert [(r.type, r.name) for r in f.returns] == [("bool", "ok")]
    assert g.body_span is None and src.statements(g) == []


@pytest.mark.parametrize("text", [
    "import ", "import a from ", "pragma solidity x ", "contract a ", "contract a {", "function f(", "function f() ",
    "function (", "fallback(", "constructor(uint a) "])
def test_an_unfinished_line_over_and_over(text):
    times = 300_000 // len(text)
    started = time.monotonic()
    src = SoliditySource("contract C { uint a; " + text * times)
    assert (src.imports, src.pragma) == ([], None)
    assert time.monotonic() - started < 10  # about a second; it used to grow with the square of the length


def test_a_missing_brace_ends_the_header_at_the_next_function():
    src = SoliditySource("contract C { function f() public function g(function(uint) external h) public { } }")
    assert [(f.name, f.body_span is None, len(f.params)) for f in src.functions] == [("f", True, 0), ("g", False, 1)]


def test_statement_tree():
    src = SoliditySource("""contract C { function f(uint n) public {
    uint a = 1; // b = 2;
    if (n > 1) { a = 2; } else if (n == 0) return; else a = 3;
    for (uint i = 0; i < n; i++) a += i;
    do { a--; } while (a > 0);
    unchecked { a++; }
    assembly { a := 1 }
    try this.g{value: 1}() returns (uint) { a = 4; } catch { a = 5; }
} }""")

    def tree(statements):
        return [(s.kind, s.text, tree(s.body), tree(s.orelse)) if s.body or s.orelse else (s.kind, s.text.strip())
                for s in statements]

    statements = src.statements(src.functions[0])
    assert tree(statements) == [
        ("simple", "uint a = 1"),
        ("if", "n > 1", [("simple", "a = 2")],
         [("if", "n == 0", [("simple", "return")], [("simple", "a = 3")])]),
        ("simple", "uint i = 0"),
        ("loop", "i < n", [("simple", "a += i"), ("update", "i++")], []),
        ("loop", "a > 0", [("simple", "a--")], []),
        ("unchecked", "", [("simple", "a++")], []),
        ("assembly", "a := 1"),
        ("try", "this.g{value: 1}()", [("simple", "a = 4")], [("simple", "a = 5")]),
    ]
    assert [src.line_of(s.start) for s in statements] == [2, 3, 4, 4, 5, 6, 7, 8]
