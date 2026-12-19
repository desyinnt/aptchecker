pragma solidity ^0.8.0;

import "@openzeppelin/contracts/access/Ownable.sol";
import "./lib/Math.sol";

contract WithMissing {
    function double(uint256 x) external pure returns (uint256) {
        return Math.add(x, x);
    }
}
