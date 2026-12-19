pragma solidity ^0.8.0;

import "./lib/Ownable.sol";
import {Math} from "./lib/Math.sol";
// import "./Missing.sol";

contract Main is Ownable {
    uint256 public total;

    function add(uint256 x) external onlyOwner {
        total = Math.add(total, x);
    }
}
