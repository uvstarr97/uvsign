// SPDX-License-Identifier: MIT
// A stand-in Chainlink feed for anvil: placed with anvil_setCode, answer in
// slot 0, description in slot 1 and updatedAt in slot 2 set with anvil_setStorageAt.
pragma solidity ^0.8.20;

contract F {
    int256 public answer;
    string public description;
    uint256 public updatedAt;

    function decimals() external pure returns (uint8) {
        return 8;
    }

    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80) {
        return (1, answer, updatedAt, updatedAt, 1);
    }
}
