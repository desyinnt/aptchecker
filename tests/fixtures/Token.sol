pragma solidity >=0.4.22 <0.6.0;

contract Owned {
    address public owner;
    modifier onlyOwner { require(msg.sender == owner); _; }
    function Owned() public { owner = msg.sender; }   // legacy-style constructor
}

contract Token is Owned {
    mapping(address => uint256) public balanceOf;
    string public note = "braces { inside } a string";

    /* a block comment with a fake function foo() { } */
    function batchTransfer(address[] _receivers, uint256 _value) public returns (bool) {
        uint cnt = _receivers.length;
        uint256 amount = uint256(cnt) * _value; // overflow
        require(cnt > 0 && cnt <= 20);
        require(_value > 0 && balanceOf[msg.sender] >= amount);
        balanceOf[msg.sender] = balanceOf[msg.sender] - amount;
        for (uint i = 0; i < cnt; i++) {
            balanceOf[_receivers[i]] = balanceOf[_receivers[i]] + _value;
        }
        return true;
    }

    function mint(address to, uint256 value) external onlyOwner {
        balanceOf[to] += value;
    }

    function () external payable {}
}
