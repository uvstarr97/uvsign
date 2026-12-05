//! Public ABIs: UvRouter, ERC-20, Chainlink, and MetaMask's Delegation Framework.

use alloy_sol_types::sol;

sol! {
    #[derive(Debug, PartialEq, Eq)]
    struct Hop { uint8 kind; uint8 venue; uint24 fee; address tokenOut; }
    #[derive(Debug, PartialEq, Eq)]
    struct SwapParams { address tokenOut; uint256 minOut; address recipient; bool unwrapNative; uint256 feeBps; Hop[] hops; }
    #[derive(Debug, PartialEq, Eq)]
    function swapWithAllowance(address tokenIn, uint256 amountIn, SwapParams p, uint256 deadline) returns (uint256);
    #[derive(Debug, PartialEq, Eq)]
    function swapNative(SwapParams p, uint256 deadline) payable returns (uint256);

    #[derive(Debug, PartialEq, Eq)]
    function approve(address spender, uint256 amount) returns (bool);
    #[derive(Debug, PartialEq, Eq)]
    function transfer(address to, uint256 amount) returns (bool);
    function balanceOf(address owner) view returns (uint256);
    function allowance(address owner, address spender) view returns (uint256);
    function decimals() view returns (uint8);

    function latestRoundData() view returns (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound);
    function description() view returns (string);
}

/// Delegation Framework types (`args` and `signature` are not part of the EIP-712 hash).
pub mod dm {
    alloy_sol_types::sol! {
        #[derive(Debug, PartialEq, Eq)]
        struct Caveat { address enforcer; bytes terms; bytes args; }
        #[derive(Debug, PartialEq, Eq)]
        struct Delegation { address delegate; address delegator; bytes32 authority; Caveat[] caveats; uint256 salt; bytes signature; }
        struct CaveatGroup { Caveat[] caveats; }
        #[derive(Debug, PartialEq, Eq)]
        function redeemDelegations(bytes[] _permissionContexts, bytes32[] _modes, bytes[] _executionCallDatas);
        #[derive(Debug, PartialEq, Eq)]
        function disableDelegation(Delegation _delegation);
        function disabledDelegations(bytes32 _delegationHash) view returns (bool);
    }
}

/// UvRouter's caveat enforcers: terms are `abi.encode(Terms)`.
pub mod uv {
    alloy_sol_types::sol! {
        #[derive(Debug, PartialEq, Eq)]
        struct TokenFeed { address token; address feed; uint32 maxAge; }
        #[derive(Debug, PartialEq, Eq)]
        struct FloorTerms { address router; uint16 toleranceBps; TokenFeed[] tokens; address[] recipients; }
        #[derive(Debug, PartialEq, Eq)]
        struct TokenCap { address token; uint256 cap; }
        #[derive(Debug, PartialEq, Eq)]
        struct CapTerms { address router; TokenCap[] caps; }
        function spent(address delegationManager, bytes32 delegationHash, address token) view returns (uint256);
    }
}

/// What the delegator signs (`DELEGATION_TYPEHASH`).
pub mod typed {
    alloy_sol_types::sol! {
        #[derive(Debug)]
        struct Caveat { address enforcer; bytes terms; }
        #[derive(Debug)]
        struct Delegation { address delegate; address delegator; bytes32 authority; Caveat[] caveats; uint256 salt; }
    }
}
