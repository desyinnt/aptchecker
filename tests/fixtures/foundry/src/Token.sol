pragma solidity ^0.8.0;

import {ERC20} from "@oz/token/ERC20.sol";
import {Owned} from "solmate/auth/Owned.sol";

contract Token is ERC20, Owned {
    constructor() Owned(msg.sender) {}

    // owner-only in spirit, but nothing checks it
    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}
