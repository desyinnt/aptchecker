"""Built-in detectors. Every check has code that must trigger it and near misses that must not."""

import pytest

from aptchecker.tools.detectors import CHECKS, detect, run_builtin
from aptchecker.tools.solidity import SoliditySource

OLD, V5, V8 = "pragma solidity ^0.4.24;\n", "pragma solidity ^0.5.0;\n", "pragma solidity ^0.8.0;\n"
OWNED = """
contract Owned {
    address public owner;
    constructor() public { owner = msg.sender; }
    modifier onlyOwner { require(msg.sender == owner); _; }
}
"""
TOKEN = "mapping(address => uint256) balances; mapping(address => mapping(address => uint256)) allowed; uint256 supply;"
SAFEMATH = """
library SafeMath {
    function add(uint256 a, uint256 b) internal pure returns (uint256 c) { c = a + b; require(c >= a); }
    function sub(uint256 a, uint256 b) internal pure returns (uint256) { require(b <= a); return a - b; }
    function mul(uint256 a, uint256 b) internal pure returns (uint256) {
        if (a == 0) { return 0; }
        uint256 c = a * b;
        assert(c / a == b);
        return c;
    }
}
"""


def contract(body, version=OLD, name="C", before=""):
    return f"{version}{before}contract {name} {{\n{body}\n}}\n"


def checks(code):
    """{check: functions it was reported in}"""
    out = {}
    for f in detect({"C.sol": SoliditySource(code)}, "0.4.26"):
        out.setdefault(f.evidence[0].removeprefix("builtin:"), set()).add(f.function_name)
    return out


# (check, function it has to be reported in, code)
BAD = [
    # arithmetic
    ("unchecked-arithmetic", "pay", contract(TOKEN + """
        function pay(address[] to, uint256 each) public {
            uint256 total = to.length * each;
            require(balances[msg.sender] >= total);
            balances[msg.sender] -= total;
            for (uint256 i = 0; i < to.length; i++) { balances[to[i]] += each; }
        }""")),
    ("unchecked-arithmetic", "relay", contract(TOKEN + """
        function relay(address from, uint256 amount, uint256 fee) public {
            require(balances[from] >= amount + fee && allowed[from][msg.sender] >= amount);
            balances[from] = 0;
        }""")),
    ("unchecked-arithmetic", "extend", contract("""
        mapping(address => uint256) unlock;
        function extend(uint256 time) public { unlock[msg.sender] += time; }""")),
    ("unchecked-arithmetic", "spend", contract(TOKEN + """
        function spend(uint256 v) public { require(balances[msg.sender] - v >= 0); balances[msg.sender] -= v; }""")),
    ("unchecked-arithmetic", "_move", contract(TOKEN + """
        function send(address to, uint256 v) public { _move(msg.sender, to, v); }
        function _move(address a, address b, uint256 v) internal { balances[a] -= v; balances[b] += v; }""")),
    ("unchecked-arithmetic", "burn", contract(TOKEN + """
        function burn(uint256 v) public { unchecked { balances[msg.sender] -= v; } supply -= v; }""", V8)),
    ("unchecked-arithmetic", "mul", contract(TOKEN + """
        using Math for uint256;
        function buy(uint256 n) public { supply = supply + 1; balances[msg.sender] = n.mul(5); }""",
                                             before="library Math { function mul(uint256 a, uint256 b) internal "
                                                    "returns (uint256) { return a * b; } }\n")),
    # access control
    ("misnamed-constructor", "Vualt", contract("""
        address owner;
        function Vualt() public { owner = msg.sender; }""", name="Vault")),
    ("misnamed-constructor", "vault", contract("""
        address owner;
        function vault() public { owner = msg.sender; }""", name="Vault")),
    ("misnamed-constructor", "OldName", contract("""
        address owner; string name;
        function OldName() { owner = msg.sender; name = "x"; }""", name="Vault")),
    ("misnamed-constructor", "constructor", contract("""
        address owner;
        function constructor() public { owner = msg.sender; }""", name="Vault")),
    ("unprotected-ownership", "setOwner", contract("""
        address owner;
        function setOwner(address next) public { owner = next; }""")),
    ("unprotected-ownership", "init", contract("""
        address boss;
        modifier onlyBossOrOwner { require(msg.sender == boss); _; }
        function init(address a) external { _set(a); }
        function _set(address a) internal { boss = a; }""", V8)),
    ("broken-owner-modifier", "onlyOwner", contract("""
        address owner;
        modifier onlyOwner { require(msg.sender != owner); _; }""")),
    ("broken-owner-modifier", "onlyOwner", contract("""
        address owner; event Denied();
        modifier onlyOwner { if (msg.sender != owner) { emit Denied(); } _; }""")),
    ("unprotected-mint", "mint", contract(TOKEN + """
        function mint(address to, uint256 v) public { supply += v; balances[to] += v; }""", V8)),
    ("unprotected-mint", "mint", contract("""
        function mint(address to, uint256 v) external { _mint(to, v); }""", V8, "C is Base",
                                          "contract Base { mapping(address => uint256) _balances; uint256 _supply; "
                                          "function _mint(address to, uint256 v) internal { _balances[to] += v; "
                                          "_supply += v; } }\n")),
    ("unauthorized-debit", "transferFrom", contract(TOKEN + """
        function transferFrom(address from, address to, uint256 v) public returns (bool) {
            require(balances[from] >= v && allowed[from][msg.sender] <= v);
            balances[from] -= v; balances[to] += v; allowed[from][msg.sender] -= v; return true;
        }""")),
    ("unauthorized-debit", "burnFrom", contract(TOKEN + """
        function burnFrom(address from, uint256 v) public { balances[from] -= v; supply -= v; }""", V8)),
    ("allowance-not-reduced", "transferFrom", contract(TOKEN + """
        function transferFrom(address from, address to, uint256 v) public {
            require(allowed[from][msg.sender] >= v);
            balances[from] -= v; balances[to] += v;
        }""", V8)),
    ("arbitrary-token-source", "deposit", contract("""
        IERC20 token; uint256 total;
        function deposit(address from, uint256 v) public { token.transferFrom(from, address(this), v); }""", V8)),
    ("unprotected-setter", "configure", contract("""
        uint256 fee;
        function setFee(uint256 v) public onlyOwner { fee = v; }
        function configure(uint256 v) public { fee = v; }""", V8, "C is Owned", OWNED)),
    ("unprotected-withdrawal", "withdraw", contract("""
        function withdraw(uint256 v) public { msg.sender.transfer(v); }""")),
    ("unprotected-withdrawal", "sweep", contract("""
        function sweep(address payable to) external { (bool ok, ) = to.call{value: address(this).balance}("");
            require(ok); }""", V8)),
    ("unprotected-withdrawal", "rescue", contract("""
        IERC20 token;
        function rescue(address to) external { token.transfer(to, token.balanceOf(address(this))); }""", V8)),
    ("balance-not-reduced", "refund", contract(TOKEN + """
        function refund() public { msg.sender.transfer(balances[msg.sender]); }""")),
    ("unprotected-selfdestruct", "kill", contract("function kill() public { selfdestruct(msg.sender); }")),
    ("delegatecall-to-input", "run", contract("""
        function run(address a, bytes d) public { require(a.delegatecall(d)); }""")),
    # calls
    ("reentrancy", "withdraw", contract(TOKEN + """
        function withdraw(uint256 v) public {
            require(balances[msg.sender] >= v);
            require(msg.sender.call.value(v)());
            balances[msg.sender] -= v;
        }""")),
    ("reentrancy", "withdrawAll", contract(TOKEN + """
        function withdrawAll() external {
            uint256 v = balances[msg.sender];
            (bool ok, ) = msg.sender.call{value: v}("");
            require(ok);
            balances[msg.sender] = 0;
        }""", V8)),
    ("unchecked-call", "pay", contract("address to; function pay() public { to.send(1 ether); }")),
    ("unchecked-call", "pay", contract("""
        address to; function pay() public { (bool ok, ) = to.call{value: 1}(""); }""", V8)),
    ("swallowed-inner-call", "relay", contract("""
        mapping(bytes32 => bool) done;
        function relay(address to, bytes calldata data) external returns (bool ok) {
            bytes32 id = keccak256(data); require(!done[id]); done[id] = true; (ok, ) = to.call(data); }""", V8)),
    ("hardcoded-gas", "ping", contract("address to; function ping() public { require(to.call.gas(5000)()); }")),
    ("hardcoded-gas", "ping", contract("I to; function ping() public { to.poke{gas: 5000}(); }", V8)),
    ("payment-dos", "bid", contract("""
        address leader; uint256 best;
        function bid() public payable {
            require(msg.value > best);
            leader.transfer(best);
            leader = msg.sender; best = msg.value;
        }""")),
    ("payment-dos", "payAll", contract("""
        address[] holders;
        function payAll() public { for (uint256 i = 0; i < holders.length; i++) { holders[i].transfer(1); } }""")),
    # block values
    ("weak-randomness", "draw", contract("""
        address[] players; address winner;
        function draw() public {
            uint256 seed = uint256(keccak256(abi.encodePacked(block.timestamp, block.difficulty)));
            winner = players[seed % players.length];
        }""")),
    ("weak-randomness", "flip", contract("""
        function flip(bool side) public returns (bool) {
            uint256 value = uint256(blockhash(block.number - 1)); return (value / 2 == 1) == side; }""")),
    ("exact-timestamp", "play", contract("""
        function play() public payable { if (now % 15 == 0) { msg.sender.transfer(this.balance); } }""")),
    ("exact-timestamp", "open", contract("""
        uint256 start; function open() public returns (bool) { uint256 t = block.timestamp; return t == start; }""")),
    ("tx-origin", "pay", contract("address owner; function pay() public { require(tx.origin == owner); }")),
    ("tx-origin", "onlyOwner", contract("address owner; modifier onlyOwner { if (tx.origin != owner) revert(); _; }")),
    ("strict-balance", "check", contract("function check() public { require(address(this).balance == 5 ether); }")),
    # hashes and signatures
    ("packed-hash-collision", "id", contract("""
        function id(string a, string b) public returns (bytes32) { return keccak256(abi.encodePacked(a, b)); }""")),
    ("packed-hash-collision", "id", contract("""
        function id(address[] a, address[] b) public returns (bytes32) { return sha3(a, b); }""")),
    ("signature-malleability", "claim", contract("""
        address signer; mapping(bytes32 => bool) used;
        function claim(bytes32 h, uint8 v, bytes32 r, bytes32 s) public {
            bytes32 id = keccak256(abi.encodePacked(h, v, r, s));
            require(!used[id] && ecrecover(h, v, r, s) == signer); used[id] = true; }""")),
    ("signature-replay", "claim", contract("""
        address signer; mapping(address => uint256) paid;
        function claim(uint256 n, uint8 v, bytes32 r, bytes32 s) public {
            require(ecrecover(keccak256(abi.encode(msg.sender, n)), v, r, s) == signer); paid[msg.sender] += n; }""")),
    ("ecrecover-zero", "approveFor", contract(TOKEN + """
        mapping(address => uint256) nonces;
        function approveFor(address from, uint256 n, uint8 v, bytes32 r, bytes32 s) public {
            bytes32 h = keccak256(abi.encode(from, n, nonces[from]));
            if (from != ecrecover(h, v, r, s)) revert();
            nonces[from]++; allowed[from][msg.sender] = n; }""")),
    # storage
    ("array-length", "pop", contract("""
        uint256[] items;
        function pop() public { items.length--; }
        function set(uint256 i, uint256 v) public { items[i] = v; }""")),
    ("array-length", "resize", contract("uint256[] items; function resize(uint256 n) public { items.length = n; }")),
    ("uninitialized-storage", "add", contract("""
        struct Item { uint256 a; address b; } address owner; Item[] items;
        function add(uint256 a) public { Item item; item.a = a; items.push(item); }""")),
    ("shadowed-state", "(contract)", contract("address owner;", name="C is Base",
                                              before="contract Base { address owner; }\n")),
    ("secret-on-chain", "(contract)", contract("bytes32 private password;")),
    ("secret-on-chain", "(contract)", contract("""
        uint256 private answer;
        function guess(uint256 n) public { require(n == answer); }""")),
    ("locked-ether", "(contract)", contract("uint256 n; function join() public payable { n += 1; }")),
    # code quality
    ("bidi-character", "f", contract("function f() public { /*\u202e } */ g(1, 2); }")),
    ("unary-typo", "add", contract("uint256 n; function add() public { n =+ 1; }")),
    ("no-effect", "reset", contract("uint256 n; function reset() public { n == 0; }")),
    ("no-effect", "pay", contract("function pay(address to) public { to.call.value(1 ether); }")),
    ("assert-on-input", "set", contract("uint256 n; function set(uint256 v) public { assert(v > 0); n = v; }")),
    ("default-visibility", "_payout", contract("""
        function _payout() { msg.sender.transfer(this.balance); }
        function win() public { _payout(); }""")),
    ("deprecated", "(contract)", contract("function f() public { if (msg.gas < 5) throw; }")),
    ("unused-variable", "(contract)", contract("uint256 private n; function f() public { uint256 m = 5; }")),
]

# (check, code)
GOOD = [
    ("unchecked-arithmetic", contract(TOKEN + """
        function transfer(address to, uint256 v) public {
            require(balances[msg.sender] >= v && v > 0);
            balances[msg.sender] -= v; balances[to] += v;
        }""")),
    ("unchecked-arithmetic", contract(TOKEN + """
        function transfer(address to, uint256 v) public {
            if (balances[msg.sender] < v || balances[to] + v < balances[to]) throw;
            balances[msg.sender] -= v; balances[to] += v;
        }""")),
    ("unchecked-arithmetic", contract(TOKEN + """
        function transfer(address to, uint256 v) public returns (bool) { return _move(msg.sender, to, v); }
        function _move(address a, address b, uint256 v) internal returns (bool) {
            if (balanceOf(a) < v) { return false; }
            balances[a] -= v; balances[b] += v; return true;
        }
        function balanceOf(address a) public view returns (uint256) { return balances[a]; }""")),
    ("unchecked-arithmetic", contract(TOKEN + """
        using SafeMath for uint256;
        function pay(address[] to, uint256 each) public {
            uint256 total = each.mul(to.length);
            balances[msg.sender] = balances[msg.sender].sub(total);
            for (uint256 i = 0; i < to.length; i++) { balances[to[i]] = balances[to[i]].add(each); }
        }""", before=SAFEMATH)),
    ("unchecked-arithmetic", contract(TOKEN + """
        using SafeMath for uint256;
        function burn(uint256 v) public { balances[msg.sender] = balances[msg.sender].sub(v); supply -= v; }""",
                                      before='import "./SafeMath.sol";\n'
                                      ).replace("supply -= v", "supply = supply.sub(v)")),
    ("unchecked-arithmetic", contract(TOKEN + """
        function safeMul(uint256 a, uint256 b) internal returns (uint256) {
            uint256 c = a * b; assert(a == 0 || c / a == b); return c; }
        function buy(uint256 n) public { balances[msg.sender] = safeMul(n, 100); }""")),
    ("unchecked-arithmetic", contract(TOKEN + """
        uint256 next;
        function buy() public payable { balances[msg.sender] += msg.value * 100; next += 1; }
        function split(uint256 v) public { require(balances[msg.sender] >= v); uint256 fee = v / 100;
            balances[msg.sender] -= v; balances[address(this)] += v - fee; }""")),
    ("unchecked-arithmetic", contract(TOKEN + """
        function add(uint256 v) public { supply += v; supply = supply * v; }""", V8)),
    ("unchecked-arithmetic", contract(TOKEN + """
        function transfer(address to, uint256 v) public {
            balances[msg.sender] -= v; unchecked { balances[to] += v; }
            for (uint256 i = 0; i < 3;) { unchecked { ++i; } }
        }""", V8)),
    ("unchecked-arithmetic", contract(TOKEN + """
        function mint(uint256 v) public { supply += v; unchecked { balances[msg.sender] += v; } }
        function burn(uint256 v) public { balances[msg.sender] -= v; unchecked { supply -= v; } }""", V8)),
    ("unchecked-arithmetic", contract(TOKEN + """
        function transfer(address to, uint256 v) public {
            require((balances[msg.sender] = safeSub(balances[msg.sender], v)) >= 0); balances[to] = v; }
        function safeSub(uint256 x, uint256 y) internal pure returns (uint256 z) { require((z = x - y) <= x); }""")),
    ("unchecked-arithmetic", contract(TOKEN + """
        uint256 left;
        function take(uint256 v) public { left = supply > v ? supply - v : 0; }""")),
    ("misnamed-constructor", contract("address owner; function Vault() public { owner = msg.sender; }", name="Vault")),
    ("misnamed-constructor", contract("""
        address owner; uint256 n;
        constructor() public { owner = msg.sender; }
        function vault() public { n = 1; }""", name="Vault")),
    ("misnamed-constructor", contract("""
        uint256 total; mapping(address => uint256) balances;
        function withdraw(uint256 v) public { require(balances[msg.sender] >= v); balances[msg.sender] -= v; }""",
                                      name="Withdrawal")),
    ("unprotected-ownership", contract("""
        address owner; address pending;
        function offer(address a) public { require(msg.sender == owner); pending = a; }
        function accept() public { require(msg.sender == pending); owner = pending; }""")),
    ("unprotected-ownership", contract("""
        function setOwner(address a) public onlyOwner { owner = a; }""", V5, "C is Owned", OWNED)),
    ("unprotected-ownership", contract("""
        address owner;
        function setOwner(address a) public onlyOwner { owner = a; }""", V5, "C is Ownable",
                                       'import "./Ownable.sol";\n')),
    ("unprotected-ownership", contract("""
        address owner; bool initialized;
        function init(address a) public { require(!initialized); initialized = true; owner = a; }""")),
    ("unprotected-ownership", contract("""
        address owner;
        function setOwner(address a) public { _check(); owner = a; }
        function _check() internal view { require(_msgSender() == owner, "no"); }""", V8)),
    ("unprotected-ownership", contract("""
        address owner; function initialize(address a) external initializer { owner = a; }""", V8, "C is Initializable",
                                       'import "./Initializable.sol";\n')),
    ("broken-owner-modifier", contract("""
        address owner; mapping(address => bool) admins;
        modifier onlyOwner { if (msg.sender == owner) _; }
        modifier onlyAdmin() { require(msg.sender == owner || admins[msg.sender]); _; }
        modifier onlyOperator() { require(isOperator(msg.sender)); _; }
        modifier onlyWhenOpen { require(now > 5); _; }
        modifier ownerExists(address a) { require(admins[a]); _; }""")),
    ("unprotected-mint", contract(TOKEN + """
        function mint(address to, uint256 v) public onlyOwner { supply += v; balances[to] += v; }""", V5,
                                  "C is Owned", OWNED)),
    ("unprotected-mint", contract(TOKEN + """
        IERC20 token; mapping(address => uint256) unlock;
        function wrap() public payable { balances[msg.sender] += msg.value; }
        function stake(uint256 v) public { token.transferFrom(msg.sender, address(this), v);
            balances[msg.sender] += v; }
        function approve(address a, uint256 v) public { allowed[msg.sender][a] = v; }
        function lock(uint256 t) public { unlock[msg.sender] = t; }""", V8)),
    ("unauthorized-debit", contract(TOKEN + """
        function transferFrom(address from, address to, uint256 v) public {
            require(v <= allowed[from][msg.sender]); allowed[from][msg.sender] -= v;
            balances[from] -= v; balances[to] += v; }
        function burn(uint256 v) public { balances[msg.sender] -= v; }
        function permitBurn(address from, uint256 v, bytes32 h, uint8 a, bytes32 b, bytes32 c) public {
            require(ecrecover(h, a, b, c) == from); balances[from] -= v; }""", V8)),
    ("unauthorized-debit", contract(TOKEN + """
        function transferFrom(address from, address to, uint256 v) public {
            allowed[from][msg.sender] -= v; balances[from] -= v; balances[to] += v; }""", V8)),
    ("allowance-not-reduced", contract(TOKEN + """
        function transferFrom(address from, address to, uint256 v) public {
            uint256 left = allowed[from][msg.sender]; require(left >= v);
            allowed[from][msg.sender] = left - v; balances[from] -= v; balances[to] += v; }""", V8)),
    ("arbitrary-token-source", contract("""
        IERC20 token; function deposit(uint256 v) public { token.transferFrom(msg.sender, address(this), v); }""", V8)),
    ("arbitrary-token-source", contract("""
        function transferFrom(address from, address to, uint256 v) public whenNotPaused returns (bool) {
            return super.transferFrom(from, to, v); }""", OLD, "C is Token", 'import "./Token.sol";\n')),
    ("unprotected-setter", contract("""
        uint256 fee; uint256 last;
        function setFee(uint256 v) public onlyOwner { fee = v; }
        function note(uint256 v) public { last = v; }
        function lower(uint256 v) public { fee = fee - v; }""", V8, "C is Owned", OWNED)),
    ("unprotected-withdrawal", contract(TOKEN + """
        address owner;
        function withdraw(uint256 v) public { require(balances[msg.sender] >= v); balances[msg.sender] -= v;
            msg.sender.transfer(v); }
        function collect() public { owner.transfer(this.balance); }
        function sweep() public { require(msg.sender == owner); msg.sender.transfer(this.balance); }
        function buy(uint256 price) public payable { msg.sender.transfer(msg.value - price); }""")),
    ("balance-not-reduced", contract(TOKEN + """
        mapping(address => bool) paid;
        function refund() public { uint256 v = balances[msg.sender]; balances[msg.sender] = 0;
            msg.sender.transfer(v); }
        function claim() public { require(!paid[msg.sender]); paid[msg.sender] = true;
            msg.sender.transfer(balances[msg.sender]); }""")),
    ("unprotected-selfdestruct", contract("""
        address owner; function kill() public { require(msg.sender == owner); selfdestruct(owner); }""")),
    ("delegatecall-to-input", contract("address lib; function run(bytes d) public { require(lib.delegatecall(d)); }")),
    ("reentrancy", contract(TOKEN + """
        function withdraw(uint256 v) public { require(balances[msg.sender] >= v); balances[msg.sender] -= v;
            require(msg.sender.call.value(v)()); }""")),
    ("reentrancy", contract(TOKEN + """
        bool busy;
        function withdraw(uint256 v) public { require(!busy); busy = true; require(balances[msg.sender] >= v);
            require(msg.sender.call.value(v)()); balances[msg.sender] -= v; busy = false; }""")),
    ("reentrancy", contract("""
        mapping(uint256 => bool) done;
        function run(address to, uint256 id) public { require(!done[id]); done[id] = true;
            if (!to.call.value(1)()) { done[id] = false; } }""")),
    ("unchecked-call", contract("""
        address to; function pay() public { require(to.send(1)); if (!to.send(1)) revert(); to.transfer(1);
            bool ok = to.send(1); require(ok); }""")),
    ("swallowed-inner-call", contract("""
        mapping(bytes32 => bool) done;
        function relay(address to, bytes calldata data) external {
            bytes32 id = keccak256(data); require(!done[id]); done[id] = true;
            (bool ok, ) = to.call(data); require(ok); }""", V8)),
    ("hardcoded-gas", contract("address to; function ping(uint256 g) public { require(to.call.gas(g)()); }")),
    ("payment-dos", contract("""
        address leader; uint256 best; mapping(address => uint256) refunds;
        function bid() public payable { require(msg.value > best); refunds[leader] += best;
            leader = msg.sender; best = msg.value; }""")),
    ("weak-randomness", contract("""
        event Id(bytes32 id);
        uint32 last;
        function day() public view returns (uint256) { return now % 1 days; }
        function sync() public { last = uint32(block.timestamp % 2**32); }
        function order(uint256 n) public { emit Id(keccak256(abi.encodePacked(msg.sender, now, n))); }""")),
    ("exact-timestamp", contract("""
        uint256 end; function close() public { require(now >= end); require(block.timestamp < end + 5 days); }""")),
    ("tx-origin", contract("function f() public { require(tx.origin == msg.sender); }")),
    ("strict-balance", contract("function f() public { require(address(this).balance >= 5 ether); }")),
    ("packed-hash-collision", contract("""
        function a(string s, uint256 n) public returns (bytes32) { return keccak256(abi.encodePacked(s, n)); }
        function b(string s, string t) public returns (bytes32) { return keccak256(abi.encode(s, t)); }""")),
    *[(check, contract(TOKEN + """
        mapping(address => uint256) nonces;
        function permit(address from, uint256 n, uint8 v, bytes32 r, bytes32 s) public {
            address a = ecrecover(keccak256(abi.encode(from, n, nonces[from]++)), v, r, s);
            require(a != address(0) && a == from); allowed[from][msg.sender] = n; }"""))
      for check in ("signature-malleability", "signature-replay", "ecrecover-zero")],
    ("signature-malleability", contract(TOKEN + """
        mapping(address => uint256) nonces;
        function permit(address from, uint256 n, uint8 v, bytes32 r, bytes32 s) public {
            address signer = ecrecover(keccak256(abi.encode(from, n, nonces[from]++)), v, r, s);
            require(signer == from); allowed[signer][msg.sender] = n; }""")),
    ("array-length", contract("""
        uint256[] items;
        function pop() public { require(items.length > 0); items.length--; }
        function remove(uint256 i) public { items[i] = items[items.length - 1]; items.length--; }""")),
    ("uninitialized-storage", contract("""
        struct Item { uint256 a; } Item[] items;
        function f(uint256 i) public { Item storage a = items[i]; Item memory b; Item c;
            c = items[0]; a.a = b.a; }""")),
    ("shadowed-state", contract("address admin;", OLD, "C is Base", "contract Base { address owner; }\n")),
    ("secret-on-chain", contract("bytes32 private passwordHash; uint256 private total;")),
    ("locked-ether", contract("""
        address owner; function join() public payable {} function out() public { owner.transfer(this.balance); }""")),
    ("locked-ether", contract("function join() public payable {}", name="C is Base", before='import "./Base.sol";\n')),
    ("unary-typo", contract("int256 n; function f() public { n = -1; n =-1; n += 1; n = n - 1; }")),
    ("no-effect", contract("""
        uint256 n; mapping(address => uint256) m; modifier once { _; }
        function f(address to) public once { n = 0; n++; delete m[to]; g(); to.call.value(1)(); }
        function g() public { if (n == 0) { return; } }""")),
    ("assert-on-input", contract("""
        uint256 n; mapping(address => uint256) m;
        function f(address a, uint256 v) public { require(v > 0); n += v; assert(n >= m[a]); }""")),
    ("default-visibility", contract("function f() public {} function() payable {} constructor() {}")),
    ("deprecated", contract("""
        // uses sha3() and suicide()
        function f() public { selfdestruct(msg.sender); keccak256("throw;"); }""")),
    ("unused-variable", contract("uint256 private n; uint256 public m; function f() public { uint256 k = n; m = k; }")),
]


@pytest.mark.parametrize(("check", "function", "code"), BAD, ids=[f"{c}-{f}" for c, f, _ in BAD])
def test_triggers(check, function, code):
    assert function in checks(code).get(check, set()), checks(code)


@pytest.mark.parametrize(("check", "code"), GOOD, ids=[c for c, _ in GOOD])
def test_near_misses_stay_quiet(check, code):
    assert check not in checks(code), checks(code)[check]


def test_every_check_has_both_kinds_of_example():
    no_near_miss = {"bidi-character"}  # any occurrence counts
    assert {c for c, _, _ in BAD} == set(CHECKS)
    assert {c for c, _ in GOOD} == set(CHECKS) - no_near_miss


def test_run_builtin(wallet_path, token_path):
    run = run_builtin(wallet_path)
    assert run.ok and run.tool == "builtin"
    assert [(f.evidence, f.function_name) for f in run.findings][0] == (["builtin:unprotected-ownership"], "initWallet")
    f = run.findings[0]
    assert (f.source, f.is_static, f.category, f.severity, f.confidence) == (
        "builtin", True, "access_control", "high", "medium")
    assert f"line {f.lines[0]}" in f.reason and "function initWallet" in f.code

    overflow = [f for f in run_builtin(token_path).findings if f.category == "integer_overflow"]
    assert [(f.function_name, f.severity) for f in overflow] == [("batchTransfer", "high"), ("mint", "low")]


def test_the_most_certain_findings_come_first():
    code = contract("""
        address owner; uint256 pot; uint256 private unused;
        function setOwner(address a) public { owner = a; }
        function add(uint256 v) public { pot += v; }""")
    run = run_builtin("C.sol", SoliditySource(code))
    assert [(f.severity, f.confidence) for f in run.findings] == [
        ("high", "high"), ("high", "medium"), ("informational", "high")]


def test_findings_in_imported_files_name_the_file():
    files = {"C.sol": SoliditySource(contract("", name="C is Base", before='import "./Base.sol";\n')),
             "Base.sol": SoliditySource(contract("address owner; function set(address a) public { owner = a; }",
                                                 name="Base"))}
    run = run_builtin("C.sol", files["C.sol"], files=files)
    assert [(f.function_name, f.file) for f in run.findings] == [("set", "Base.sol")]


def test_an_exception_is_a_failed_run(wallet_path, monkeypatch):
    def broken(*_):
        raise RecursionError("too deep")
    monkeypatch.setattr("aptchecker.tools.detectors.detect", broken)
    run = run_builtin(wallet_path)
    assert not run.ok and run.findings == [] and "nested too deeply" in run.error


@pytest.mark.parametrize("code", [
    "", "contract", "contract C {", "contract C { function f(", "contract C { function f() public { x = (((; } }",
    contract("uint x; function f(uint v) public { x = " + "(" * 3000 + "v" + "+1)" * 3000 + "; }"),
    contract("uint x; function f(uint v) public { x = v" + " + v" * 2000 + "; }"),
    contract("uint x; function f0(uint v) public { x += v; }" + "".join(
        f"function f{i}(uint v) public {{ f{i - 1}(v); f{i - 1}(v + 1); f{i - 1}(v); }}\n" for i in range(1, 25))),
], ids=["empty", "word", "open-contract", "open-function", "brackets", "nested", "long-sum", "call-tree"])
def test_odd_input_does_not_crash_or_hang(code):
    assert run_builtin("C.sol", SoliditySource(code)).ok
