"""What tools/facts.py reads out of the source. Everything here is plain text parsing, no compiler."""

import threading
import time

import pytest

from aptchecker.tools import facts as facts_module
from aptchecker.tools.facts import CodeFacts, Site, allowed_versions, facts_for
from aptchecker.tools.solidity import SoliditySource
from aptchecker.tools.textscan import GaveUp, quoted, quoted_path
from aptchecker.tools.workspace import ContractWorkspace

OWNED = "address owner; uint total; constructor() public { owner = msg.sender; }\n"
OLD, NEW = "pragma solidity ^0.4.24;\n", "pragma solidity ^0.8.0;\n"


def facts(*sources, missing=(), **more):
    return CodeFacts({f"{i}.sol": SoliditySource(text) for i, text in enumerate(sources)}, list(missing), **more)


class Function:
    """One function with the facts it comes from."""

    def __init__(self, code, name="f"):
        self.code, self.fn = code, code.find(name)[0]

    def named(self, *kinds):
        return {s.what.strip("`") for s in self.code.sites(self.fn, *kinds)}

    def order(self):
        return {(call.what.strip("`"), write.what.strip("`")) for call, write in self.code.after_call(self.fn)}


def function(body, head=OLD, state=OWNED, outside=""):
    return Function(facts(f"{head}{outside}contract C {{\n{state}{body}\n}}"))


def test_a_wallet_with_a_misnamed_constructor(wallet_path):
    code = facts_for(ContractWorkspace.load(wallet_path))
    init, withdraw, migrate = (Function(code, name) for name in ("initWallet", "withdraw", "migrateTo"))
    assert init.fn.entry and not init.named("caller") and init.named("write") == {"creator"}
    assert migrate.named("caller") == {"creator == msg.sender"} and migrate.named("ether") == {"to.transfer"}
    [(call, write)] = code.after_call(withdraw.fn)
    assert (call.line, write.line, write.what) == (22, 23, "`balances`")
    assert code.can_be_below(0, 8) and code.complete


@pytest.mark.parametrize("body, found", [
    ("function f() public { if (msg.sender != owner) throw; }", {"msg.sender != owner"}),
    ("function f() public { require(owner /* who */ == (msg.sender)); }", {"owner == (msg.sender)"}),
    ("modifier only { check(); _; } function check() internal { require(owner == msg.sender); }"
     " function f() public only { }", {"owner == msg.sender"}),
    ("function _msgSender() internal returns (address) { return msg.sender; }"
     " function f() public { require(owner == _msgSender()); }", {"owner == _msgSender()"}),
    ("function f() public { require(tx.origin == owner); }", {"tx.origin == owner"}),
    ("function f() public { address who = msg.sender; require(who == owner); }", {"address who = msg.sender"}),
    ("function f() public { check(msg.sender); } function check(address a) internal { }", {"check(msg.sender)"}),
    ("function f() public { assembly { if iszero(eq(caller(), 1)) { revert(0, 0) } } }", {"caller` in assembly"}),
    # here it only says where something goes, or what is stored
    ("event L(address a); function f() public { owner = msg.sender; msg.sender.transfer(1); emit L(msg.sender);"
     " selfdestruct(msg.sender); }", set()),
])
def test_where_a_function_looks_at_its_caller(body, found):
    assert function(body).named("caller") == found


@pytest.mark.parametrize("body, order", [
    ("msg.sender.call.value(1)(); total = 1;", {("msg.sender.call", "total")}),
    ("total = 1; msg.sender.call.value(1)();", set()),
    ("total = pay();", {("msg.sender.call", "total")}),
    ("msg.sender.transfer(1); msg.sender.call(''); total = 1;", {("msg.sender.call", "total")}),
    ("uint local = 1; msg.sender.call(''); local = 2;", set()),
    ("S storage s = items[0]; msg.sender.call(''); s.n = 2; delete items[1]; list.push(1);",
     {("msg.sender.call", name) for name in ("s.n", "items", "list")}),
    ("(bool ok, uint n) = pair(); msg.sender.call(''); (total, n) = pair();", {("msg.sender.call", "total")}),
])
def test_writes_that_come_after_a_call(body, order):
    state = OWNED + ("struct S { uint n; } S[] items; uint[] list; function pay() internal returns (uint) {"
                     " msg.sender.call(''); } function pair() internal returns (uint a, uint b) { a = 1; }")
    assert function(f"function f() public {{ {body} }}", state=state).order() == order


def test_modifiers_run_around_the_body():
    after = "modifier m { _; msg.sender.call(''); } function f() public m { total = 1; }"
    before = "modifier m { msg.sender.call(''); _; } function f() public m { total = 1; }"
    assert not function(after).order() and function(before).order() == {("msg.sender.call", "total")}


def test_effects_come_through_helpers_and_libraries():
    code = facts(OLD + """
library Bank { struct Book { mapping(address => uint) of; }
  function take(Book storage b, address a) internal { b.of[a] = 0; } }
contract Base { uint count; function pay(address a) internal { a.transfer(1 ether); count++; } }
contract C is Base {
  using Bank for Bank.Book; Bank.Book book;
  modifier tell { Other(msg.sender).hello(); _; }
  function f() public tell { book.take(msg.sender); pay(msg.sender); }
}
interface Other { function hello() external; }""")
    f = Function(code)
    assert f.named("write") == {"b.of[a]", "count"} and f.named("ether") == {"a.transfer"}
    assert f.named("call") == {"Other(msg.sender).hello", "a.transfer"} and not f.named("unknown")
    assert [c.name for c in code.callers(code.find("pay")[0])] == ["f"]


def test_a_derived_contract_can_step_in():
    code = facts(NEW + """
abstract contract Base { uint total; function hook() internal virtual {} modifier auth virtual { _; } }
contract A is Base { function f() external auth { hook(); }
  function hook() internal virtual override { super.hook(); } }
contract B is Base { function hook() internal virtual override { total = 1; } }
contract Both is B, A { function hook() internal override(A, B) { super.hook(); } modifier auth override {
  require(msg.sender == address(1)); _; } }""")
    f = Function(code)
    assert [c.name for c in code.contracts[-1].lineage] == ["Both", "A", "B", "Base"]
    assert f.named("write") == {"total"} and f.named("caller") == {"msg.sender == address(1)"}


@pytest.mark.parametrize("head, call", [
    (OLD, "msg.sender.call.value(1)();"), (OLD, "msg.sender.call.value(1).gas(9)();"),
    (NEW, 'msg.sender.call{value: 1}("");'), (OLD, "assembly { pop(call(gas, 1, 1, 0, 0, 0, 0)) }")])
def test_old_and_new_call_syntax(head, call):
    f = function(f"function f() public {{ {call} total = 1; }}", head)
    assert f.named("call") and f.named("ether") and f.order()


@pytest.mark.parametrize("body, call", [
    ("IW(a).unwrap(1);", "IW(a).unwrap"), ("w.push(1);", "w.push"), ("w.value(1);", "w.value"),
    ("w.add(a);", "w.add"), ("this.g();", "this.g"),
])
def test_calls_that_look_like_something_built_in(body, call):
    outside = ("interface IW { function unwrap(uint) external; function push(uint) external; function add(address)"
               " external; } library M { function add(uint a, uint b) internal returns (uint) { return a + b; } } ")
    f = function(f"function f(address a) public {{ {body} }} function g() public {{}}", outside=outside,
                 state=OWNED + "IW w; using M for uint; ")
    assert f.named("call") == {call} and not f.named("write", "math", "unknown")


@pytest.mark.parametrize("body", [
    "somewhere(1);", "Gone.run(1);", "total.plus(1);", "cb();", "super.f();"])
def test_what_cannot_be_followed_is_shown_as_such(body):
    code = facts(f"{OLD}contract C {{ using Gone for uint; {OWNED} function f() public {{ function() internal cb;"
                 f" {body} }} }}")
    name = body.split("(")[0]
    assert name in Function(code).named("unknown").pop()
    assert f"not followed: `{name}" in code.describe("f") and "couldn't be followed" in code.describe()


def test_arithmetic():
    f = function("function f(uint a) public { total = total // before the operator\n - a; total = -1; total = 2 ** 3;"
                 " for (uint i = 0; i < 3; i++) { } }")
    assert [(s.what, s.note) for s in f.code.sites(f.fn, "math")] == [
        ("`i++`", "loop counter"), ("`total = total - a`", "")]
    assert function("function f(uint a) public { unchecked { total += a; } }", NEW).named("unchecked")


@pytest.mark.parametrize("pragma, below", [("^0.8.0", False), (">=0.4.0", True), ("0.7.6", True),
                                           (">=0.8.1 <0.9", False), (None, True)])
def test_compiler_range(pragma, below):
    code = facts((f"pragma solidity {pragma};\n" if pragma else "") + "contract C {}")
    assert code.can_be_below(0, 8) is below
    assert bool(allowed_versions(code.files.values())) is (pragma is not None)


def test_what_is_not_loaded_is_a_gap():
    assert facts(OLD + "import './1.sol'; contract C is Base {}", OLD + "contract Base {}").complete
    assert not facts(OLD + "contract C is Gone {}").complete
    assert not facts(OLD + "contract C {}", missing=["x.sol"]).complete
    assert not facts(OLD + 'import"x.sol"; contract C {}').complete  # fine for solc, but our parser misses it


def test_constructors_and_overloads():
    code = facts(OLD + "contract Wallet { address o; function Wallet() public { o = msg.sender; }"
                       " function wallet() public { o = msg.sender; } function g() public {} function g(uint a) public"
                       " { o = 0; } }")
    old, typo = code.find("Wallet")
    assert not old.entry and typo.entry
    assert [code.does(f, "write") for f in code.find("g")] == [False, True]


@pytest.mark.parametrize("text", ["", "contract {", "contract A { function", "contract A { function f( } }",
                                  "contract A { function f() { if ( } }", "}}}{{{", "pragma solidity ^0.4",
                                  "contract A { assembly function f() {} }",
                                  "contract A is A { function f() { A.f(); } }",
                                  "contract A is B { function f() { = ; ++ } } contract B is A {}"])
def test_broken_source_does_not_raise(text):
    code = facts(text)
    code.describe()
    for f in code.functions:
        code.after_call(f)


def test_the_tool_explains_a_function(wallet_path):
    ws = ContractWorkspace.load(wallet_path)
    tool = next(t for t in ws.tools() if t.name == "function_facts")
    overview = tool({"name": "", "contract": ""})
    assert "Wallet.initWallet (lines 11-13): no condition on msg.sender found; writes `creator`" in overview
    details = tool({"name": "withdraw", "contract": ""})
    assert "come before a write: `msg.sender.transfer` (line 22) before `balances` (line 23)" in details
    with pytest.raises(ValueError, match="nothing"):
        tool({"name": "nothing", "contract": ""})


def test_long_listings_are_cut():
    body = " ".join(f"function f{i}() public {{ total = {i}; }}" for i in range(500))
    text = facts(f"{OLD}contract C {{ {OWNED} {body} }}").describe()
    assert text.count("\n") == facts_module.MAX_ROWS and text.endswith("and 400 more, ask for them by name")


def test_quoting():
    assert quoted("a`b\n  c\x00\u202e") == "`a'b c??`"
    assert quoted("x" * 100) == "`" + "x" * 57 + "...`" and quoted_path("x" * 100 + "/A.sol").endswith("xx/A.sol`")


# --- sources that are written to take forever


def wrap(body, state=""):
    return f"{OLD}contract C {{ address o; uint x; {state} function f() public {{ {body} }} }}"


SLOW = {
    "aliases": lambda n: wrap("S storage s0 = a; " + " ".join(
        f"S storage s{i} = x == 0 ? s{i - 1} : s{i - 1};" for i in range(1, n)) + f" s{n - 1}.o = msg.sender;",
        "struct S { address o; } S a;"),
    "diamonds": lambda n: OLD + "contract A0 {} contract B0 {} " + " ".join(
        f"contract A{i} is A{i - 1}, B{i - 1} {{}} contract B{i} is A{i - 1}, B{i - 1} {{}}" for i in range(1, n)),
    "calls": lambda n: OLD + "contract C { uint x; " + " ".join(
        f"function f{i}() public {{ " + " ".join(f"f{j}();" for j in range(n)) + " x = 1; }" for i in range(n)) + " }",
    "chain": lambda n: OLD + "contract C { uint x; " + " ".join(
        f"function f{i}() public {{ x = {i}; f{(i + 1) % n}(); }}" for i in range(n)) + " }",
    "bases": lambda n: OLD + "contract C0 { address o; } " + " ".join(
        f"contract C{i} is C{i - 1} {{ function f{i}() public {{ o = 0; }} }}" for i in range(1, n)),
    "parentheses": lambda n: wrap("require(" + "(" * n + "msg.sender == o" + ")" * n + "); o = 0;"),
    "members": lambda n: wrap("o" + ".f()" * n + ";"),
    "mappings": lambda n: wrap(";mapping(" * n),
    "unclosed": lambda n: wrap("o = f([" * n),
    "conditions": lambda n: wrap("if (msg.sender == o) " * n + "o = 0;"),
    "one long condition": lambda n: wrap("require(" + "msg.sender == o || " * n + "true); o = 0;"),
    "error messages": lambda n: wrap("require(true" + ", msg.sender" * n + "); o = 0;"),
    "calls and writes": lambda n: wrap("".join(f"x{i}.g(); o = {i}; " for i in range(n))),
}


@pytest.mark.parametrize("name, n", [("aliases", 40), ("aliases", 1000), ("diamonds", 40), ("calls", 20),
                                     ("chain", 1000), ("bases", 200), ("parentheses", 5000), ("members", 5000),
                                     ("mappings", 5000), ("unclosed", 5000), ("conditions", 2000),
                                     ("one long condition", 5000), ("error messages", 5000),
                                     ("calls and writes", 2000)])
def test_nested_and_repeated_code_takes_no_time(name, n):
    source = SoliditySource(SLOW[name](n))
    started = time.monotonic()
    code = CodeFacts({"C.sol": source}, seconds=30)
    code.describe()
    for f in code.functions[:3]:
        code.after_call(f)
        code.callers(f)
    assert time.monotonic() - started < 10  # it's well under a second; before, some of these ran for hours


def test_it_gives_up_when_time_is_over(tmp_path, monkeypatch):
    path = tmp_path / "C.sol"
    path.write_text(SLOW["diamonds"](1500))
    monkeypatch.setattr(facts_module, "TIME_LIMIT", 0.2)
    ws = ContractWorkspace.load(path)
    for _ in range(2):  # the second time without reading it all again
        started = time.monotonic()
        with pytest.raises(GaveUp, match="gave up after 0.2 s"):
            facts_for(ws)
    assert time.monotonic() - started < 0.1


def test_cancelling_stops_it():
    stop = threading.Event()
    threading.Timer(0.2, stop.set).start()
    started = time.monotonic()
    with pytest.raises(GaveUp, match="cancelled"):
        facts(SLOW["diamonds"](1500), stop=stop.is_set, seconds=60)
    assert time.monotonic() - started < 20


def test_inheritance_that_is_too_deep():
    with pytest.raises(GaveUp, match="too deep"):
        facts(OLD + " ".join(f"contract C{i} is C{i + 1} {{}}" for i in range(3000)), seconds=60)


def test_sites_say_where_they_are():
    f = function("function f() public { g(); }\n function g() internal {\n total = 1; }")
    assert f.code.sites(f.fn, "write") == [Site(6, "write", "`total`", "0.sol", "C.g")]
