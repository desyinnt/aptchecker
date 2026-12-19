pragma solidity ^0.8.0;

contract Ownable {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    // no onlyOwner: anyone can take the contract over
    function transferOwnership(address newOwner) public {
        owner = newOwner;
    }
}
