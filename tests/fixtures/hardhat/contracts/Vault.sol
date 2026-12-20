pragma solidity ^0.8.0;

import "@openzeppelin/contracts/access/Ownable.sol";

contract Vault is Ownable {
    function sweep(address payable to) external {
        to.transfer(address(this).balance);
    }

    receive() external payable {}
}
