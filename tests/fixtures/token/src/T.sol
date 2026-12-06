// SPDX-License-Identifier: MIT
// A minimal ERC-20 for the anvil sweep test (6 decimals, creator holds 1e30).
// Rebuild: cd tests/fixtures/token && forge build, then copy bytecode.object to ../token.hex.
pragma solidity ^0.8.20;

contract T {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint8 public constant decimals = 6;

    constructor() {
        balanceOf[msg.sender] = 1e30;
    }

    function approve(address s, uint256 a) external returns (bool) {
        allowance[msg.sender][s] = a;
        return true;
    }

    function transfer(address to, uint256 a) external returns (bool) {
        balanceOf[msg.sender] -= a;
        balanceOf[to] += a;
        return true;
    }
}
