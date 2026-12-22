"use strict";

// Small contracts with known bugs, so there is something to try without digging out your own.
const EXAMPLES = [
  {
    label: "EtherBank (0.8, two files)",
    main: "EtherBank.sol",
    files: [
      {
        name: "EtherBank.sol",
        content: `pragma solidity ^0.8.0;

import "./Owned.sol";

contract EtherBank is Owned {
    mapping(address => uint256) public balances;
    uint256 public lastPayout;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "balance too low");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        balances[msg.sender] = 0;
    }

    function payWinner(address payable[] calldata players) external {
        uint256 index = uint256(keccak256(abi.encodePacked(block.timestamp, block.number))) % players.length;
        lastPayout = address(this).balance / 10;
        players[index].transfer(lastPayout);
    }

    function close(address payable to) external {
        require(tx.origin == owner, "not owner");
        to.transfer(address(this).balance);
    }
}
`,
      },
      {
        name: "Owned.sol",
        content: `pragma solidity ^0.8.0;

contract Owned {
    address public owner = msg.sender;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function setOwner(address newOwner) public {
        owner = newOwner;
    }
}
`,
      },
    ],
  },
  {
    label: "OldToken (0.4)",
    main: "OldToken.sol",
    files: [
      {
        name: "OldToken.sol",
        content: `pragma solidity ^0.4.24;

contract OldToken {
    string public name = "Old Token";
    address public owner;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    function OldTokn() public {
        owner = msg.sender;
        totalSupply = 1000000;
        balanceOf[msg.sender] = totalSupply;
    }

    function batchTransfer(address[] to, uint256 value) public returns (bool) {
        uint256 amount = to.length * value;
        require(balanceOf[msg.sender] >= amount);
        balanceOf[msg.sender] -= amount;
        for (uint256 i = 0; i < to.length; i++) {
            balanceOf[to[i]] += value;
        }
        return true;
    }

    function payOut(address to, uint256 value) public {
        require(msg.sender == owner);
        to.send(value);
    }
}
`,
      },
    ],
  },
];
