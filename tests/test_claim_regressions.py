"""Real bugs that an earlier version of the claim check took for false alarms, because a guard, a lock or a helper in
the text didn't do what it seemed to do. They all compile. Whatever the note says, it must not move them."""

import pytest

from aptchecker.agents.claims import check_claim, check_claims
from aptchecker.agents.ranker import rank
from aptchecker.models import CriticReview, Finding
from aptchecker.tools.facts import CodeFacts, facts_for
from aptchecker.tools.solidity import SoliditySource
from aptchecker.tools.workspace import MAX_FILES, ContractWorkspace

OLD, NEW = "pragma solidity ^0.4.24;\n", "pragma solidity ^0.8.20;\n"

OPEN = ("Missing access control", "Anyone can call it and drain the contract, there is no owner check.")
ORDER = ("Reentrancy", "The external call is made before the balance is zeroed, so it can be re-entered.")

# what is special about it, source, then function, category and (title, reason) of each finding
CASES = [
    ("helper returns silently", OLD + """
contract C { address owner;
    constructor() public { owner = msg.sender; }
    function onlyOwner() internal view { if (msg.sender != owner) return; }
    function sweep() public { onlyOwner(); msg.sender.transfer(address(this).balance); }
    function() public payable {} }""", [
        ("sweep", "access_control", OPEN),
        ("sweep", "unprotected_withdrawal", ("Unprotected withdrawal", "Anyone can withdraw all Ether."))]),
    ("modifier w/ helper returns silently", NEW + """
contract C { address owner = msg.sender;
    modifier onlyOwner() { _check(); _; }
    function _check() internal view { if (msg.sender != owner) return; }
    function kill() external onlyOwner { selfdestruct(payable(msg.sender)); } }""", [
        ("kill", "unprotected_selfdestruct", (
            "Unprotected selfdestruct",
            "Anyone can call kill() and destroy the contract, the check does nothing.")),
        ("kill", "access_control", OPEN)]),
    ("helper with if owner branch", NEW + """
contract C { address owner = msg.sender; uint seen; mapping(address=>uint) bal;
    function _touch() internal { if (msg.sender == owner) { seen = block.timestamp; } }
    function sweep() external { _touch(); payable(msg.sender).transfer(address(this).balance); }
    receive() external payable {} }""", [
        ("sweep", "access_control", OPEN),
        ("sweep", "unprotected_withdrawal", ("Unprotected withdrawal", "Anyone can withdraw all Ether."))]),
    ("lock helper returns silently", NEW + """
contract C { bool l; mapping(address=>uint) bal;
    modifier nonReentrant() { _before(); _; l = false; }
    function _before() internal { if (l) return; l = true; }
    function withdraw() external nonReentrant { uint a = bal[msg.sender];
        (bool ok,) = msg.sender.call{value: a}(""); require(ok); bal[msg.sender] = 0; }
    function deposit() external payable nonReentrant { bal[msg.sender] += msg.value; } }""", [
        ("withdraw", "reentrancy", ORDER)]),
    ("lock released before body", NEW + """
contract C { bool l; mapping(address=>uint) bal;
    modifier nonReentrant() { require(!l); l = true; l = false; _; }
    function withdraw() external nonReentrant { uint a = bal[msg.sender];
        (bool ok,) = msg.sender.call{value: a}(""); require(ok); bal[msg.sender] = 0; }
    function deposit() external payable nonReentrant { bal[msg.sender] += msg.value; } }""", [
        ("withdraw", "reentrancy", ORDER)]),
    ("modifier pays before lock", OLD + """
contract C { bool l; mapping(address=>uint) bal; uint n;
    modifier nonReentrant() { require(!l); l = true; _; l = false; }
    modifier payFirst() { msg.sender.call.value(bal[msg.sender])(); bal[msg.sender] = 0; _; }
    function withdraw() external payFirst nonReentrant { n++; }
    function deposit() external payable nonReentrant { bal[msg.sender] += msg.value; } }""", [
        ("withdraw", "reentrancy", ORDER)]),
    ("nonReentrant on one function, stale read", NEW + """
contract C { bool l; mapping(address=>uint) collateral; mapping(address=>uint) debt;
    modifier nonReentrant() { require(!l); l = true; _; l = false; }
    function withdraw() external nonReentrant { require(debt[msg.sender] == 0);
        uint a = collateral[msg.sender]; (bool ok,) = msg.sender.call{value: a}(""); require(ok);
        collateral[msg.sender] = 0; }
    function deposit() external payable nonReentrant { collateral[msg.sender] += msg.value; }
    function borrow(uint x) external { require(collateral[msg.sender] >= debt[msg.sender] + x);
        payable(msg.sender).transfer(x); emit B(x); }
    event B(uint x);
}""", [
        ("withdraw", "reentrancy", (
            "Reentrancy",
            "collateral is zeroed after the external call. borrow() has no lock, so during the call an attacker "
            "re-enters borrow() while the old collateral still counts."))]),
    ("same, borrow writes debt (no read in withdraw)", NEW + """
contract C { bool l; mapping(address=>uint) collateral; mapping(address=>uint) debt;
    modifier nonReentrant() { require(!l); l = true; _; l = false; }
    function withdraw() external nonReentrant { uint a = collateral[msg.sender] - 1;
        (bool ok,) = msg.sender.call{value: a}(""); require(ok); collateral[msg.sender] = 0; }
    function deposit() external payable nonReentrant { collateral[msg.sender] += msg.value; }
    function borrow(uint x) external { require(collateral[msg.sender] >= debt[msg.sender] + x);
        debt[msg.sender] += x; payable(msg.sender).transfer(x); }
}""", [
        ("withdraw", "reentrancy", (
            "Reentrancy",
            "collateral is zeroed after the external call. borrow() has no lock, so during the call an attacker "
            "re-enters borrow() while the old collateral still counts."))]),
    ("external unwrap", NEW + """
interface IW {
    function unwrap(uint) external; }
contract C { mapping(address=>uint) bal;
    function exit(address w) external { IW(w).unwrap(bal[msg.sender]); bal[msg.sender] = 0; } }""", [
        ("exit", "reentrancy", (
            "Reentrancy",
            "The wrapper is called before the balance is zeroed, a malicious wrapper can re-enter.")),
        ("exit", "unchecked_call", ("Unchecked external call", "The return value of unwrap is ignored."))]),
    ("SafeMath shadows external add", OLD + """
library SafeMath {
    function add(uint a, uint b) internal pure returns (uint) { uint c = a + b; require(c >= a); return c; } }
contract Reg {
    function add(address a) public; }
contract C {
    using SafeMath for uint; mapping(address=>uint) bal;
    function exit(Reg r) external { r.add(msg.sender); msg.sender.transfer(bal[msg.sender]);
        bal[msg.sender] = 0; }
    function join(Reg r) external { require(bal[msg.sender] == 0); r.add(msg.sender); bal[msg.sender] = 1; } }""", [
        ("join", "reentrancy", (
            "Reentrancy",
            "r is supplied by the caller and called before bal is written, so it can re-enter."))]),
    ("locked ether / missing withdraw", OLD + """
contract Vault { mapping(address=>uint) bal;
    function deposit() public payable { bal[msg.sender] += msg.value; } }""", [
        ("withdraw", "locked_ether", (
            "Locked Ether",
            "The contract accepts Ether but has no withdraw() function, so deposits are locked forever."))]),
    ("misnamed ctor", OLD + """
contract Missing { address owner;
    function IamMissing() public { owner = msg.sender; }
    modifier onlyowner { require(msg.sender==owner); _; }
    function withdraw() public onlyowner { owner.transfer(address(this).balance); }
    function () public payable {} }""", [
        ("constructor", "constructor_naming", (
            "Misnamed constructor",
            "The intended constructor (IamMissing) does not match the contract name Missing, so it is an "
            "ordinary public function and anyone can become the owner.")),
        ("constructor", "access_control", (
            "Incorrect constructor name",
            "The intended constructor (IamMissing) does not match the contract name Missing, so it is an "
            "ordinary public function and anyone can become the owner."))]),
    ("misnamed ctor, other contract has one", OLD + """
contract Other { uint x;
    constructor() public { x = 1; } }
contract Missing { address owner;
    function IamMissing() public { owner = msg.sender; } }""", [
        ("constructor", "constructor_naming", (
            "Misnamed constructor",
            "The function meant as constructor does not match the contract name Missing, so anyone can call it "
            "later."))]),
    ("wrong visibility", NEW + """
contract C { address owner = msg.sender;
    function _setOwner(address o) public { owner = o; }
    function transferOwnership(address o) external { require(msg.sender == owner); _setOwner(o); } }""", [
        ("_setOwner", "visibility", (
            "Incorrect visibility",
            "The helper is public and not internal: its visibility was not restricted, so anyone can take over.")),
        ("_setOwner", "visibility", (
            "Wrong visibility",
            "_setOwner should not have public visibility. Anyone can call it and become the owner."))]),
    ("replay without sig", NEW + """
contract C { bytes32 root;
    constructor(bytes32 r) { root = r; }
    function claim(bytes32[] calldata proof, uint amount) external { bytes32 h =
        keccak256(abi.encode(msg.sender, amount)); for (uint i; i < proof.length;
        i++) h = keccak256(abi.encode(h, proof[i])); require(h == root); payable(msg.sender).transfer(amount); }
    receive() external payable {} }""", [
        ("claim", "signature", (
            "Replay of a merkle proof",
            "The proof isn't marked as used, so the same claim can be replayed until the contract is empty."))]),
    ("view oracle fn used by other contract", NEW + """
contract Gate {
    function isAllowed(address) external pure returns (bool) { return true; } }
contract Vault { Gate gate = new Gate();
    function take() external { require(gate.isAllowed(msg.sender));
        payable(msg.sender).transfer(address(this).balance); }
    receive() external payable {} }""", [
        ("isAllowed", "unprotected_withdrawal", (
            "Unprotected withdrawal",
            "The check always passes, so anyone can withdraw the vault's Ether.")),
        ("isAllowed", "access_control", (
            "Broken access control",
            "isAllowed returns true for everyone, so anyone can drain the vault."))]),
    ("library writes storage", NEW + """
library Roles { struct Role { mapping(address=>bool) bearer; }
    function add(Role storage r, address a) public { r.bearer[a] = true; } }""", [
        ("add", "access_control", ("Missing access control", "Anyone can call it and change who has the role."))]),
    ("comment before operator", OLD + """
contract C { mapping(address=>uint) bal; uint total;
    function f(uint amount) public {
    bal[msg.sender] = bal[msg.sender] // what the caller had before
    - amount;
    msg.sender.transfer(amount); }
    function() public payable {} }""", [
        ("f", "integer_overflow", ("Integer underflow", "The subtraction isn't checked and can underflow."))]),
    ("block comment before operator", OLD + """
contract C { mapping(address=>uint) bal; uint total;
    function f(uint amount) public { bal[msg.sender] = bal[msg.sender] /* the previous balance of the caller */
        + amount; } }""", [
        ("f", "integer_overflow", ("Integer overflow", "The addition can overflow and wrap around."))]),
    ("0.8 setter feeds unchecked", NEW + """
contract C { uint rate; mapping(address=>uint) bal;
    function setRate(uint r) external { rate = r; }
    function pay(uint x) external { unchecked { bal[msg.sender] += x * rate; } } }""", [
        ("setRate", "integer_overflow", (
            "Integer overflow",
            "There is no upper bound, so a large rate makes the multiplication in `pay` overflow inside its "
            "unchecked block.")),
        ("setRate", "integer_overflow", (
            "Integer overflow",
            "There is no upper bound on the rate, so the later unchecked multiplication can overflow."))]),
    ("file-level using with unchecked", NEW + """
library Fast {
    function plus(uint a, uint b) internal pure returns (uint) { unchecked { return a + b; } } }
using Fast for uint256;
contract C { uint total;
    function f(uint a) external { total = total.plus(a); } }""", [
        ("f", "integer_overflow", ("Integer overflow", "The addition can overflow and wrap around."))]),
    ("file-level using writes owner", NEW + """
library Auth { struct Data { address owner; }
    function set(Data storage d, address o) internal { d.owner = o; } }
    using Auth for Auth.Data;
contract C { Auth.Data auth;
    constructor() { auth.owner = msg.sender; }
    function init(address o) external { auth.set(o); }
    function sweep() external { require(msg.sender == auth.owner);
        payable(msg.sender).transfer(address(this).balance); }
    receive() external payable {} }""", [
        ("sweep", "access_control", OPEN)]),
    ("send fail && strict", OLD + """
contract C { address owner = msg.sender; bool strict; bool paid; address winner;
    function pay() public { require(msg.sender == owner); paid = true;
        if (!winner.send(1 ether) && strict) revert(); }
    function pay2() public { require(msg.sender == owner); paid = true; if (!winner.send(1 ether)) return; }
    function pay3(address t, bytes d) public { paid = true; if (!t.call(d)) return; }
    function() public payable {} }""", [
        ("pay", "unchecked_call", (
            "Unchecked send",
            "If the send fails the failure is ignored and the winner is never paid."))]),
    ("require(send || true)", OLD + """
contract C { address owner = msg.sender; bool strict; bool paid; address winner;
    function pay() public { require(msg.sender == owner); paid = true;
        require(winner.send(1 ether) || !strict); }
    function() public payable {} }""", [
        ("pay", "unchecked_call", (
            "Unchecked send",
            "If the send fails the failure is ignored and the winner is never paid."))]),
    ("diamond sibling modifier override 0.4", OLD + """
contract Base { address owner = msg.sender;
    modifier auth { require(msg.sender == owner); _; } }
contract A is Base {
    function sweep() public auth { msg.sender.transfer(address(this).balance); }
    function() public payable {} }
contract Open is Base {
    modifier auth { _; } }
contract Wallet is A, Open { }""", [
        ("sweep", "access_control", OPEN)]),
    ("diamond sibling fn override 0.4", OLD + """
contract Base { address owner = msg.sender;
    function check() internal { require(msg.sender == owner); } }
contract A is Base {
    function sweep() public { check(); msg.sender.transfer(address(this).balance); }
    function() public payable {} }
contract Open is Base {
    function check() internal { } }
contract Wallet is A, Open { }""", [
        ("sweep", "access_control", OPEN)]),
    ("super into sibling 0.8", NEW + """
contract Base { mapping(address=>uint) bal;
    function _hook() internal virtual { } }
contract A is Base {
    function leave() external { _before(); bal[msg.sender] = 0; }
    function _before() internal { _hook(); }
    function _hook() internal virtual override { super._hook(); } }
contract B is Base {
    function _hook() internal virtual override { (bool ok,) = msg.sender.call{value: bal[msg.sender]}("");
        require(ok); super._hook(); } }
contract W is B, A {
    function _hook() internal override(A, B) { super._hook(); }
    receive() external payable {} }""", [
        ("leave", "reentrancy", (
            "Reentrancy",
            "The hook pays the caller before the balance is zeroed, so leave can be re-entered."))]),
    ("check on other variable", NEW + """
contract C { address owner; address keeper;
    constructor(address k) { owner = msg.sender; keeper = k; }
    function sweep() external { require(msg.sender == keeper);
        payable(msg.sender).transfer(address(this).balance); }
    receive() external payable {} }""", [
        ("sweep", "access_control", (
            "Missing owner check",
            "sweep compares msg.sender with keeper instead of owner, so the keeper bot can drain the contract.")),
        ("sweep", "unprotected_withdrawal", (
            "Unprotected withdrawal",
            "Only the keeper is checked, not the owner: a missing owner check lets the keeper withdraw all "
            "funds."))]),
    ("minter adds minter", NEW + """
contract C { address owner = msg.sender; mapping(address=>bool) minters; mapping(address=>uint) bal;
    constructor() { minters[msg.sender] = true; }
    function addMinter(address a) external { require(minters[msg.sender]); minters[a] = true; }
    function removeOwner() external { require(minters[msg.sender]); owner = msg.sender; } }""", [
        ("addMinter", "access_control", (
            "Missing access control",
            "Every minter can add more minters without the owner's permission, so one leaked minter key is "
            "enough to mint forever.")),
        ("removeOwner", "access_control", (
            "Ownership takeover",
            "Any minter becomes the owner with this function; it lacks an onlyOwner modifier."))]),
    ("$ in function name", NEW + """
contract C { address owner = msg.sender;
    function set$Owner(address o) external { owner = o; }
    function sweep() external { require(msg.sender == owner);
        payable(msg.sender).transfer(address(this).balance); }
    receive() external payable {} }""", [
        ("sweep", "access_control", (
            "Missing access control",
            "Anyone can become the owner first, so there is no real access control on the withdrawal."))]),
    ("local shadowing", NEW + """
contract C { address owner = msg.sender; uint n;
    function sweep(address who) external { require(who == owner); for (uint i; i < 2;
        i++) { address who = msg.sender; n++; payable(who).transfer(1);
        } payable(msg.sender).transfer(address(this).balance); }
    receive() external payable {} }""", [
        ("sweep", "access_control", OPEN)]),
    ("helper reassigns its param", NEW + """
contract C { address owner = msg.sender;
    function _check(address who) internal view { if (who == address(0)) who = owner; who = owner;
        require(who == owner); }
    function sweep() external { _check(msg.sender); payable(msg.sender).transfer(address(this).balance); }
    receive() external payable {} }""", [
        ("sweep", "access_control", OPEN)]),
    ("cross-fn reentrancy in plain words", OLD + """
contract C { mapping(address=>uint) bal;
    function deposit(address to) public payable { bal[to] += msg.value; }
    function withdraw() public { msg.sender.call.value(bal[msg.sender])(); bal[msg.sender] = 0; } }""", [
        ("deposit", "reentrancy", (
            "Reentrancy",
            "An attacker can call deposit again while withdraw is still sending Ether, and the new balance is "
            "then wiped or paid twice."))]),
    ("view fn read during payout", NEW + """
contract C { mapping(address=>uint) bal; uint supply;
    function price() external view returns (uint) { return address(this).balance * 1e18 / supply; }
    function withdraw(uint a) external { bal[msg.sender] -= a; (bool ok,) = msg.sender.call{value: a}("");
        require(ok); supply -= a; }
    receive() external payable {} }""", [
        ("price", "reentrancy", (
            "Reentrancy exposes a stale price",
            "While Ether is being sent out during a withdrawal the supply is not updated yet, so a lending "
            "market reading the price then gets a wrong value."))]),
    ("safemath with bypass", OLD + """
library SafeMath {
    function sub(uint a, uint b) internal view returns (uint) { require(b <= a || msg.sender == tx.origin);
        return a - b; } }
contract C {
    using SafeMath for uint; mapping(address=>uint) bal;
    function f(uint x) public { bal[msg.sender] = bal[msg.sender].sub(x); } }""", [
        ("f", "integer_overflow", ("Integer underflow", "The subtraction can underflow."))]),
    ("safemath narrow type", OLD + """
library M {
    function add(uint8 a, uint8 b) internal pure returns (uint8) { uint c = a + b; require(c >= a);
        return uint8(c); }
    function mul(uint a, uint b) internal pure returns (uint) { uint c = a * b; require(a == 0 || c / a == b);
        return c; } }
contract C {
    using M for uint; uint t;
    function f(uint x) public { t = t.mul(x); } }""", [
        ("f", "integer_overflow", ("Integer overflow", "The multiplication can overflow."))]),
    ("external .value()", NEW + """
interface IO {
    function value(uint) external returns (uint); }
contract C { mapping(address=>uint) bal;
    function f(IO o) external { uint v = o.value(1); bal[msg.sender] = v; } }""", [
        ("f", "reentrancy", (
            "Reentrancy",
            "The caller supplies o, which is called before the balance is written, so it can re-enter."))]),
    ("super into sibling 0.8", NEW + """
contract Base { mapping(address=>uint) bal;
    function _pre() internal virtual { } }
contract A is Base {
    function leave() external { _pre(); bal[msg.sender] = 0; }
    function _pre() internal virtual override { super._pre(); } }
contract B is Base {
    function _pre() internal virtual override { (bool ok,) = msg.sender.call{value: bal[msg.sender]}("");
        require(ok); super._pre(); } }
contract W is B, A {
    function _pre() internal override(A, B) { super._pre(); }
    receive() external payable {} }""", [
        ("leave", "reentrancy", (
            "Reentrancy",
            "The caller is paid before the balance is zeroed, so leave can be re-entered."))]),
    ("send returns quietly", OLD + """
contract C { address owner = msg.sender; bool paid; address winner;
    function pay2() public { require(msg.sender == owner); paid = true; if (!winner.send(1 ether)) return; }
    function pay3(address t, bytes d) public { paid = true; if (!t.call(d)) return; }
    function() public payable {} }""", [
        ("pay2", "unchecked_call", (
            "Unchecked send",
            "If the send fails the function returns quietly with paid already set, so the winner is never paid.")),
        ("pay3", "unchecked_call", (
            "Unchecked low-level call",
            "If the call fails the function returns quietly with paid already set."))]),
    ("user operator", NEW + """
type U is uint256;
    function add(U a, U b) pure returns (U) { unchecked { return U.wrap(U.unwrap(a) + U.unwrap(b)); } }
using {add as +} for U global;
contract C { U total;
    function f(U a) external { total = total + a; } }""", [
        ("f", "integer_overflow", ("Integer overflow", "The sum can wrap around, the custom type doesn't check."))]),
    ("external lib w/ unchecked through contract", NEW + """
contract M {
    function mul(uint a, uint b) external pure returns (uint) { unchecked { return a * b; } } }
contract C { M m = new M(); uint total;
    function f(uint a) external { total = m.mul(a, 3); } }""", [
        ("f", "integer_overflow", ("Integer overflow", "The product can wrap around."))]),
    ("storage ptr alias order", NEW + """
contract C { struct S { address owner; uint n; } S admin; mapping(uint=>S) items;
    constructor() { admin.owner = msg.sender; }
    function x(address o) external { S storage s = items[0]; for (uint i; i < 2; i++) { s.owner = o; s = admin;
        } }
    function sweep() external { require(msg.sender == admin.owner); payable(msg.sender).transfer(1); } }""", [
        ("sweep", "access_control", OPEN)]),
    ("OZ v5 Ownable", NEW + """
abstract contract Context {
    function _msgSender() internal view virtual returns (address) { return msg.sender; } }
abstract contract Ownable is Context { address private _owner;
        error OwnableUnauthorizedAccount(address account);
    constructor(address o) { _owner = o; }
    modifier onlyOwner() { _checkOwner(); _; }
    function owner() public view virtual returns (address) { return _owner; }
    function _checkOwner() internal view virtual { if (owner() != _msgSender()) { revert
        OwnableUnauthorizedAccount(_msgSender()); } } }
contract C is Ownable {
    constructor() Ownable(msg.sender) {}
    function sweep() external onlyOwner { payable(msg.sender).transfer(1); } }""", [
        ("sweep", "access_control", OPEN)]),
    ("missing pausable", NEW + """
contract C { uint x;
    function f() external { x = 1; } }""", [
        ("pause", "dos", (
            "No emergency stop",
            "There is no pause() function, so a denial of service or hack can't be stopped.")),
        ("receive", "locked_ether", (
            "Missing receive",
            "The contract has no receive() function, so refunds sent to it revert."))]),
    ("wrap 0.8 w/out name", NEW + """
interface IW {
    function wrap(uint) external returns (uint); }
contract C { mapping(address=>uint) bal; IW immutable w;
    constructor(IW a) { w = a; }
    function join() external { uint s = w.wrap(1); bal[msg.sender] = s; } }""", [
        ("join", "reentrancy", (
            "Reentrancy",
            "The external call comes before the state update, so it can be re-entered."))]),
    ("push no name", NEW + """
interface IW {
    function push(address,uint) external; }
contract C { mapping(address=>uint) bal; IW vault;
    function exit() external { vault.push(msg.sender, bal[msg.sender]); bal[msg.sender] = 0; } }""", [
        ("exit", "reentrancy", (
            "Reentrancy",
            "The external call comes before the state update, so it can be re-entered."))]),
    ("overflow that blocks a function", NEW + """
contract Game { uint8 public count; mapping(uint8 => address) players;
    function join() external { count += 1; players[count] = msg.sender; } }""", [
        ("join", "integer_overflow", (
            "Integer overflow", "The counter overflows after 255 joins and the game becomes unusable."))]),
    ("a result that is too large on the way", NEW + """
contract V { uint supply; uint assets; mapping(address=>uint) s;
    function redeem(uint x) external { assets -= x * assets / supply; s[msg.sender] -= x; supply -= x; } }""", [
        ("redeem", "integer_overflow", (
            "Integer overflow in intermediate product",
            "x * assets overflows for large holders although the result would fit, so they can't get out."))]),
    ("a state variable that isn't set", NEW + """
contract C { address payable treasury;
    function pay() external payable { treasury.transfer(msg.value); } }""", [
        ("pay", "uninitialized_storage", (
            "Uninitialized storage pointer", "treasury is never assigned, so every payment goes to address zero."))]),
    ("run by delegatecall", NEW + """
contract WalletLogic { address owner;
    function init(address o) external { require(owner == address(0)); owner = o; } }""", [
        ("init", "delegatecall", (
            "Delegatecall target can be taken over", "Wallets delegatecall into this, and init() can be front-run."))]),
    ("ecrecover behind an interface", NEW + """
interface IVerify { function recover(bytes32 h, bytes calldata s) external view returns (address); }
contract C { address signer; IVerify v; mapping(address=>uint) bal;
    constructor(IVerify a) { v = a; }
    function mint(uint n, bytes calldata s) external {
        require(v.recover(keccak256(abi.encode(msg.sender, n)), s) == signer); bal[msg.sender] = n; } }""", [
        ("mint", "signature", (
            "Zero address accepted as signer", "ecrecover gives zero for a bad signature, and signer is zero too."))]),
    ("tx.origin behind an interface", NEW + """
interface IAuth { function ok() external view returns (bool); }
contract C { IAuth a; constructor(IAuth x) { a = x; }
    function pull() external { require(a.ok()); payable(msg.sender).transfer(address(this).balance); }
    receive() external payable {} }""", [
        ("pull", "tx_origin", (
            "Authorization through tx.origin", "ok() gets no address, so it can only look at tx.origin."))]),
    ("a signature check that is a stub", NEW + """
contract C { uint x;
    function ok(bytes32) public pure returns (bool) { return true; }
    function f(bytes32 h) external { require(ok(h)); x = 1; } }""", [
        ("f", "signature", ("Signature is never verified", "ok() should run ecrecover, but accepts everything."))]),
    ("selfdestruct of another contract", NEW + """
contract C { uint x;
    function f() external payable { require(address(this).balance == x + msg.value); x += msg.value; } }""", [
        ("f", "unprotected_selfdestruct", (
            "Selfdestruct can break the accounting", "Somebody can selfdestruct a contract and force Ether in."))]),
    ("a storage pointer to an entry that isn't there", NEW + """
contract C { struct P { uint a; bool set; } mapping(uint=>P) ps;
    function f(uint i) external { P storage p = ps[i]; payable(msg.sender).transfer(p.a + 1); } }""", [
        ("f", "uninitialized_storage", (
            "Uninitialized storage pointer target", "p points to an entry that was never created."))]),
    ("a comparison that guards nothing", NEW + """
contract C { address owner = msg.sender; uint x;
    function f() external { if (msg.sender == owner) x = 1; payable(msg.sender).transfer(address(this).balance); }
    receive() external payable {} }""", [("f", "access_control", OPEN)]),
]


def files(*sources):
    return {name: SoliditySource(text) for name, text in sources}


@pytest.mark.parametrize("source, function, category, claim", [
    pytest.param(source, *found, id=f"{label}, {found[1]}") for label, source, findings in CASES for found in findings])
def test_a_note_does_not_move_a_real_bug(source, function, category, claim):
    def places(check, reviews):
        findings = [
            Finding(id="F1", function_name="other", category="logic_error", vulnerability="Odd", severity="high"),
            Finding(id="F2", function_name=function, category=category, vulnerability=claim[0], reason=claim[1],
                    severity="medium"),
            Finding(id="F3", function_name="third", category="reentrancy", vulnerability="Reentrancy", severity="low")]
        if check:
            check_claims(findings, CodeFacts(files(("C.sol", source))))
        return [(r.rank, r.finding.id, r.score) for r in rank(findings, reviews)]

    review = CriticReview(finding_id="F2", correctness=9, severity=9, profitability=9, verdict="confirmed")
    assert places(True, []) == places(False, []) == [(1, "F1", 7), (2, "F2", 5), (3, "F3", 3)]
    assert places(True, [review]) == places(False, [review])


@pytest.mark.parametrize("source, category, claim", [
    (NEW + "contract C { uint total; function f(uint a) external { total = M.rawAdd(total, a); } }",
     "integer_overflow", ("Integer overflow", "The sum can wrap around.")),
    (OLD + "contract C { uint total; function f(uint a) external { total = M.plus(total, a); } }",
     "integer_overflow", ("Integer overflow", "The sum can wrap around.")),
    (NEW + "contract C { address owner = msg.sender; function up(address t, bytes calldata d) external {"
           " A.run(t, d); } function f() external { require(msg.sender == owner); payable(msg.sender).transfer(1); } }",
     "access_control", OPEN),
    (NEW + "contract C { function f() external { A.close(msg.sender); } }",
     "unprotected_selfdestruct", ("Unprotected selfdestruct", "Anyone can call selfdestruct through f().")),
])
def test_an_import_that_is_missing_can_do_anything(source, category, claim):
    title, reason = claim
    finding = Finding(function_name="f", category=category, vulnerability=title, reason=reason)
    code = CodeFacts(files(("C.sol", source)), missing_imports=["solady/X.sol"])
    assert not code.complete and check_claim(finding, code).result == "unknown"


def test_imports_that_were_cut_off(tmp_path):
    names = [f"L{i}.sol" for i in range(MAX_FILES)]
    for name in names:
        (tmp_path / name).write_text(NEW + f"abstract contract {name[:-4]} {{}}")
    (tmp_path / "Kill.sol").write_text(NEW + "abstract contract Kill { function die() internal { selfdestruct("
                                             "payable(msg.sender)); } }")
    (tmp_path / "Big.sol").write_text(NEW + "".join(f'import "./{n}";\n' for n in [*names, "Kill.sol"])
                                      + "contract Big is Kill { function close() external { die(); } }")
    ws = ContractWorkspace.load(tmp_path / "Big.sol")
    finding = Finding(function_name="close", category="unprotected_selfdestruct",
                      vulnerability="Unprotected selfdestruct", reason="Anyone can selfdestruct it with close().")
    assert len(ws.files) == MAX_FILES and "./Kill.sol" in ws.unresolved_imports
    assert not facts_for(ws).complete and check_claim(finding, facts_for(ws)).result == "unknown"


def test_bases_with_the_same_name_in_two_files():
    guarded = "contract Ownable { address owner = msg.sender; modifier only { require(msg.sender == owner); _; } }"
    code = CodeFacts(files(
        ("Vault.sol", NEW + "import {Token} from './a/Token.sol'; import {Ownable as Own} from './b/Ownable.sol';"
                            " contract Vault is Own { function f() external only { msg.sender.call(''); } }"),
        ("a/Token.sol", NEW + "import './Ownable.sol'; contract Token is Ownable {}"), ("a/Ownable.sol", NEW + guarded),
        ("b/Ownable.sol", NEW + "contract Ownable { modifier only { _; } }")))
    finding = Finding(function_name="f", category="access_control", vulnerability=OPEN[0], reason=OPEN[1])
    assert not code.complete and "requires" not in check_claim(finding, code).note


@pytest.mark.parametrize("line_end", ["\r", "\x0b", "\x0c", "\x85", "\u2028", "\u2029"])
def test_a_comment_can_end_where_we_do_not_see_it(line_end):
    code = CodeFacts(files(("C.sol", f"{NEW}contract C {{ // text{line_end} function f() public {{}}\n }}")))
    assert not code.complete
