"""False alarms and misses that were found in review. Each has the correct code next to the vulnerable version, so
that a detector can't be fixed by silencing it."""

import time

import pytest

from aptchecker.tools.detectors import _Subject, detect, run_builtin
from aptchecker.tools.flow import Project
from aptchecker.tools.solidity import SoliditySource

HEAD = "pragma solidity ^0.8.20;\n"
OWNER = "address public owner; constructor() { owner = msg.sender; }\n"


def findings(code, check):
    return [f for f in detect({"C.sol": SoliditySource(code)}, "0.4.26") if f.evidence == [f"builtin:{check}"]]


# name: (check, template, what makes it correct, what makes it vulnerable)
PAIRS = {
    "initializer modifier": ("unprotected-ownership", """
        abstract contract Initializable {
            struct Storage { uint64 version; bool running; }
            error InvalidInitialization();
            modifier initializer() {
                Storage storage $ = _storage();
                bool first = $.version == 0 && !$.running;
                %s
                $.version = 1; _;
            }
            function _storage() private pure returns (Storage storage $) { assembly { $.slot := 0x1234 } }
        }
        contract C is Initializable { address owner;
            function initialize(address o) external initializer { owner = o; } }
        """, "if (!first) { revert InvalidInitialization(); }", ""),
    "upgrade hook": ("delegatecall-to-input", """
        abstract contract UUPS {
            function upgradeToAndCall(address impl, bytes memory data) public payable virtual {
                _authorizeUpgrade(impl); (bool ok, ) = impl.delegatecall(data); require(ok); }
            function _authorizeUpgrade(address impl) internal virtual;
        }
        contract C is UUPS { address owner = msg.sender; modifier onlyOwner() { require(msg.sender == owner); _; }
            function _authorizeUpgrade(address) internal override %s {} }
        """, "onlyOwner", ""),
    "role flags": ("broken-owner-modifier", """
        contract C { uint256 constant ADMIN = 2; mapping(address => uint256) roles;
            modifier onlyAdmin() { require(roles[msg.sender] & ADMIN %s 0, "no"); _; } }
        """, "!=", "=="),
    "role level": ("unprotected-setter", """
        contract C { uint256 constant BOSS = 2; mapping(address => uint256) rank; uint256 fee;
            function setFee(uint256 f) external { require(rank[msg.sender] >= BOSS); fee = f; }
            function changeFee(uint256 f) external { require(%s); fee = f; } }
        """, "rank[msg.sender] == 3", "rank[msg.sender] == 0"),
    "check in assembly": ("unprotected-ownership", """
        contract C { address owner; modifier onlyOwner() {
            assembly { if iszero(eq(%s, sload(owner.slot))) { mstore(0, 0x82b42900) revert(0x1c, 4) } } _; }
            function setOwner(address o) external onlyOwner { owner = o; } }
        """, "caller()", "calldataload(4)"),
    "helper that reverts": ("unprotected-withdrawal", """
        contract C { error NotOwner(); event Tried(bytes4 s); """ + OWNER + """
            function withdraw() external {
                if (msg.sender != owner) _fail(NotOwner.selector);
                payable(msg.sender).transfer(address(this).balance); }
            function _fail(bytes4 s) internal { %s } }
        """, "assembly { mstore(0, s) revert(0, 4) }", "emit Tried(s);"),
    "helper from a missing import": ("unprotected-withdrawal", """
        import "@openzeppelin/contracts/access/Ownable.sol";
        contract C is Ownable {
            function sweep() external { %s(); payable(msg.sender).transfer(address(this).balance); } }
        """, "_checkOwner", "_checkNotPaused"),
    "modifier about another address": ("broken-owner-modifier", "contract C { " + OWNER + """
            modifier %s { require(who != %s); _; } }
        """, ("isNotOwner(address who)", "owner"), ("isOwner(address who)", "address(0)")),
    "modifier about a new address": ("broken-owner-modifier", "contract C { " + OWNER + """
            modifier %s(address who) { require(who != address(0)); _; } }
        """, "onlyValidOwner", "onlyOwner"),
    "owner's address as an argument": ("broken-owner-modifier", "contract C { uint256 fee; " + OWNER + """
            modifier onlyOwner(address a) { require(a == owner); _; }
            function setFee(address me, uint256 f) external onlyOwner(%s) { fee = f; } }
        """, "msg.sender", "me"),
    "owner's address as an argument, checked": ("unprotected-ownership", "contract C { " + OWNER + """
            modifier onlyOwner(address a) { require(a == owner); _; }
            function give(address me, address o) external onlyOwner(me) { require(me == %s); owner = o; } }
        """, "msg.sender", "address(0x1234)"),
    "role of an argument": ("broken-owner-modifier", """
        contract C { mapping(address => uint256) roles; mapping(address => uint256) tips; uint256 fee;
            modifier onlyAdmin(address who) { require(roles[who] & 1 != 0); _; }
            function f(address who, uint256 v) external onlyAdmin(who) { %s = v; } }
        """, "tips[msg.sender]", "fee"),
    "initialized is no permission": ("unprotected-ownership", "contract C { bool ready; " + OWNER + """
            modifier onlyInitialized() { require(%s); _; }
            function setOwner(address o) external onlyInitialized { owner = o; } }
        """, "ready && msg.sender == owner", "ready"),
    "initialized is no permission, missing import": ("unprotected-selfdestruct", """
        import "./missing/Base.sol";
        contract C is Base { function end() external %s { selfdestruct(payable(msg.sender)); } }
        """, "onlyInitializing", "whenInitialized"),
    "initializer that checks its flag": ("unprotected-ownership", """
        contract C { address owner; bool done; modifier initializer(address o) { require(%s); done = true; _; }
            function initialize(address o) external initializer(o) { owner = o; } }
        """, "!done && o != address(0)", "o != address(0)"),
    "credits that are used up": ("unprotected-mint", """
        contract C { mapping(address => uint256) credits;
            function set(address to, uint256 v) external { credits[%s; }
            function use() external { require(credits[msg.sender] > 0); credits[msg.sender] = 0; } }
        """, "msg.sender] = v", "to] += v"),
    "holders are not owners": ("unprotected-selfdestruct", """
        contract C { mapping(address => uint256) balances; mapping(address => bool) admins;
            constructor() { admins[msg.sender] = true; }
            function deposit() external payable { balances[msg.sender] += msg.value; }
            function kill() external { require(%s); selfdestruct(payable(msg.sender)); } }
        """, "admins[msg.sender]", "balances[msg.sender] > 0"),
    "a payment is not a permission": ("unprotected-ownership", """
        contract C { address owner; mapping(address => uint256) due; mapping(address => bool) admins;
            function f(address o) external {
                (bool sent, ) = msg.sender.call{value: due[msg.sender]}(""); require(%s); owner = o; } }
        """, "sent && admins[msg.sender]", "sent"),
    "everything for one holder": ("unprotected-withdrawal", """
        contract C { mapping(address => uint256) balances; uint256 supply;
            function deposit() external payable { balances[msg.sender] += msg.value; supply += msg.value; }
            function out(address payable to) external { require(balances[msg.sender] > 0); %s } }
        """, "uint256 v = this.balance * balances[msg.sender] / supply; balances[msg.sender] = 0; to.transfer(v);",
                                  "to.transfer(address(this).balance);"),
    "pragma newer than any known compiler": ("unchecked-arithmetic", """
        contract C { mapping(address => uint256) balances;
            function move(address to, uint256 v) external { %s } }
        """.replace("%s", "%s balances[msg.sender] -= v; balances[to] += v;"),
                                             "", "unchecked { balances[to] -= v; }"),
    "limit chosen by its owner": ("unprotected-mint", """
        contract C { mapping(address => uint256) limitOf;
            function set(uint256 l) external { limitOf[msg.sender] = l; }
            function clear() external { uint256 v = limitOf[msg.sender]; limitOf[msg.sender] = 0; %s } }
        """, "emit Cleared(v);", "payable(msg.sender).transfer(v);"),
    "position in an epoch": ("weak-randomness", """
        contract C { uint256 constant EPOCH = 7 days; uint256 immutable start = block.timestamp; address[] players;
            uint256 at; function f() external { at = (block.timestamp - start) %% %s; } }
        """.replace("%%", "%"), "EPOCH", "players.length"),
    "identifier from a hash": ("weak-randomness", """
        contract C { uint256 n; mapping(uint256 => address) orders; address[] players;
            function open() external {
                uint256 h = uint256(keccak256(abi.encodePacked(msg.sender, block.timestamp, n++)));
                orders[%s] = msg.sender; } }
        """, "h", "h % players.length"),
    "fixed-size arrays": ("packed-hash-collision", """
        contract C { mapping(bytes32 => bool) seen;
            function f(uint256%s calldata a, uint256%s calldata b) external {
                seen[keccak256(abi.encodePacked(a, b))] = true; } }
        """, ("[2]", "[2]"), ("[]", "[]")),
    "Ether sent by a missing library": ("locked-ether", """
        import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
        contract C { """ + OWNER + """ receive() external payable {}
            function out(address to, uint256 v) external { require(msg.sender == owner); SafeTransferLib.%s; } }
        """, "safeTransferETH(to, v)", "safeTransfer(token, to, v)"),
    "borrower that agreed": ("arbitrary-token-source", """
        contract C { IERC20 token; bytes32 constant OK = keccak256("onFlashLoan");
            function lend(address who, uint256 v) external { %s token.transferFrom(who, address(this), v); } }
        """, "require(IBorrower(who).onFlashLoan(msg.sender, v) == OK);", "token.approve(who, v);"),
}


def _fill(template, value):
    values = value if isinstance(value, tuple) else (value,)
    for v in values:
        template = template.replace("%s", v, 1)
    return HEAD + template


@pytest.mark.parametrize("name", PAIRS)
def test_correct_and_vulnerable_code(name):
    check, template, correct, vulnerable = PAIRS[name]
    assert "%s" in template
    assert [f.reason for f in findings(_fill(template, correct), check)] == []
    assert findings(_fill(template, vulnerable), check)


def _severities(code, check):
    return [f.severity for f in findings(HEAD + code, check)]


def test_a_balance_check_does_not_make_reentrancy_harmless():
    code = """
        contract EtherStore { %s mapping(address => uint256) balances;
            function deposit() public payable { balances[msg.sender] += msg.value; }
            function withdraw() public {
                uint256 bal = balances[msg.sender]; require(%s);
                (bool sent, ) = msg.sender.call{value: bal}(""); require(sent, "Failed to send Ether");
                balances[msg.sender] = 0; } }"""
    assert _severities(code % ("", "bal > 0"), "reentrancy") == ["high"]
    assert _severities(code % (OWNER, "msg.sender == owner"), "reentrancy") == ["low"]
    assert _severities(code.replace("withdraw() public", "withdraw() public nonReentrant") % ("", "bal > 0"),
                       "reentrancy") == []


def test_unchecked_blocks():
    code = """
        contract C { mapping(address => uint256) balances; uint256 supply; uint256 cap;
            function transfer(address to, uint256 v) public { _update(msg.sender, to, v); }
            function mint(address to, uint256 v) external { _update(address(0), to, v); }
            function _update(address from, address to, uint256 v) internal {
                if (from == address(0)) { supply += v; }
                else { uint256 old = balances[from]; %s unchecked { balances[from] = old - v; } }
                unchecked { balances[to] += v; }
            } }"""
    check = "unchecked-arithmetic"
    assert _severities(code % "if (old < v) { revert(); }", check) == []
    assert _severities(code % "", check) == ["high"]
    # not a limit for v
    for useless in ("require(v >= cap);", "require(v != 7);", "require(v * 2 < cap);", "require(cap > hash(v));"):
        assert _severities(code % useless, check) == ["high"], useless
    # checked, but not always: worth a look, but no reason to fail a build
    assert _severities(code % "if (cap > 0) { require(old >= v); }", check) == ["low"]


def test_batch_transfer_that_overflows_in_an_unchecked_block():
    code = """
        contract C { mapping(address => uint256) balances;
            function batch(address[] calldata to, uint256 v) external { unchecked {
                uint256 sum = to.length * v; require(%s balances[msg.sender] >= sum);
                balances[msg.sender] -= sum; for (uint256 i; i < to.length; ++i) balances[to[i]] += v; } } }"""
    assert _severities(code % "v > 0 &&", "unchecked-arithmetic") == ["high"]
    assert _severities(code % "v <= 1e30 &&", "unchecked-arithmetic") == []


HELPERS = {True: ("_checkOwner()", "_checkRole(ROLE)", "_onlyGovernance()", "_requireOwner()", "_authorize()",
                  "_requireCallerIsKeeper()", "acl.check(msg.sender, ROLE)"),
           False: ("_checkContract(to)", "_ensureCap(v)", "_validateAddress(to)", "_requireNonZero(to)",
                   "_requireNotBlacklisted(to)", "assertInvariant()", "_onlyInitialized()")}


@pytest.mark.parametrize("about_caller, call", [(k, call) for k, calls in HELPERS.items() for call in calls])
def test_helpers_of_a_missing_import(about_caller, call):
    code = HEAD + """import "./missing/Base.sol";
        contract C is Base { address owner; mapping(address => uint256) balances;
            function f(address payable to, uint256 v) external { %s; owner = to; }
            function g(address payable to, uint256 v) external { %s; balances[to] += v; }
            function h(address payable to, uint256 v) external { %s; to.transfer(address(this).balance); } }"""
    found = {f.evidence[0][8:] for f in detect({"C.sol": SoliditySource(code.replace("%s", call))}, "0.4.26")}
    all_three = {"unprotected-ownership", "unprotected-mint", "unprotected-withdrawal"}
    assert found & all_three == (set() if about_caller else all_three)


def test_old_versions_we_do_not_know_still_wrap():
    code = "contract C { mapping(address => uint256) b; function f(uint256 v) external { b[msg.sender] -= v; } }"
    assert not findings("pragma solidity ^0.8.99;" + code, "unchecked-arithmetic")
    assert not findings("pragma solidity >=0.8.99 <0.9.0;" + code, "unchecked-arithmetic")
    assert findings("pragma solidity 0.7.99;" + code, "unchecked-arithmetic")


def test_locations_belong_to_one_file():
    base = "pragma solidity ^0.8.0;\n" + "//\n" * 40 + """abstract contract Pay {
    address owner;
    function _pay(address payable to, uint256 v) internal { (bool ok, ) = to.call{value: v}(""); require(ok); }
    function _die() internal { selfdestruct(payable(msg.sender)); }
    function deposit() external payable {}
}"""
    main = HEAD + """import "./lib/Pay.sol";
contract Main is Pay {
    function drain(address payable to) external { _pay(to, address(this).balance); }
    function sweep(address payable to) external { _pay(to, address(this).balance); }
    function kill() external { require(msg.sender == owner); _die(); }
    function take() external { owner = msg.sender; }
}"""
    files = {"Main.sol": SoliditySource(main), "lib/Pay.sol": SoliditySource(base)}
    found = {f.evidence[0][8:]: f for f in detect(files, "0.4.26")}
    assert set(found) == {"unprotected-withdrawal", "unprotected-ownership"}  # kill() is fine
    theirs, ours = found["unprotected-withdrawal"], found["unprotected-ownership"]
    assert (theirs.file, theirs.function_name, ours.file, ours.function_name) == ("lib/Pay.sol", "_pay", "", "take")
    assert "to.call{value: v}" in files["lib/Pay.sol"].lines[theirs.lines[0] - 1]
    assert "owner = msg.sender" in files["Main.sol"].lines[ours.lines[0] - 1]
    assert "Reached through `Main.drain`, `Main.sweep`." in theirs.reason


BUG = "function bug(address o) external { owner = o; }"
SLOW = {
    "facts": "address owner; uint x; function f(bool a0) external { " + "".join(
        f"bool a{i + 1} = a{i} && a{i}; " for i in range(60)) + "require(a60); x = 1; } " + BUG,
    "paths": "address owner; mapping(uint => mapping(uint => uint)) m; function f(uint a) external { "
             + "a = m[a][a]; " * 60 + "m[a][a] = 1; } " + BUG,
    "long sum": "address owner; uint x; function f(uint a) external { x = " + "a + " * 20_000 + "a; } " + BUG,
    "ignored results": "address owner; function g(address a) internal { "
                       + "(bool ok, ) = a.call(\"\");\n" * 900 + " } " + BUG + " ".join(
        f"function f{i}(address a) external {{ g(a); }}" for i in range(20)),
    "bases": BUG + " address owner; }" + "".join(
        f"\ncontract C{i} is C{i - 1 if i else ''} {{ uint y{i}; function g{i}(uint a) external {{ y{i} = a; }} }}"
        for i in range(150)) + " contract Last { ",
}


@pytest.mark.parametrize("name", SLOW)
def test_small_files_can_not_take_forever(name):
    start = time.process_time()  # other programs on the machine shouldn't matter
    run = run_builtin("C.sol", SoliditySource(HEAD + f"contract C {{ {SLOW[name]} }}"), timeout=100)
    assert run.ok and time.process_time() - start < 10
    assert ["bug"] == [f.function_name for f in run.findings if f.evidence == ["builtin:unprotected-ownership"]]


def test_the_deadline_is_a_failed_run(wallet_path):
    run = run_builtin(wallet_path, timeout=1e-9)
    assert not run.ok and "gave up after" in run.error and "too complex" in run.error


def test_every_walk_checks_the_time():
    source = SoliditySource(HEAD + "contract C { uint x; function f() external { x = 1; } }")
    project = Project({"C.sol": source}, "0.8.20")
    subject = _Subject(project, project.contracts["C"])
    assert len(list(subject.walks)) == 1
    project.deadline = 0
    with pytest.raises(TimeoutError):
        list(subject.walks)
