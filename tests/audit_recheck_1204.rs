//! Audit recheck 2026-12-04 (~/research/uvmcp-audit-1204/RECHECK.md), R1:
//! uvsign's own quote (H1 fix) fails OPEN when a quote batch is starved.
//! Flipped after the fix: asserts refusal (empty pools are skipped, each quote has its own gas).
//!
//! Needs a local anvil fork set up by the forge script
//! products/uvrouter/contracts/script/AuditRecheck1204.s.sol (see its header), then:
//!   UVSIGN_ANVIL=http://127.0.0.1:8549 UVSIGN_X=0x<X> cargo test --no-default-features --test audit_recheck_1204 -- --nocapture
//!
//! Token X: real liquidity only in a Uniswap V3 0.3% X/WETH pool (0.1 WETH buys ~99.7 X).
//! Attacker, for a few cents of gas: EMPTY PancakeSwap V3 0.01% and 0.05% X/WETH pools
//! (all made by the forge script). They sit
//! in the same 10-call quote batch as the Uniswap V3 pools; their quotes walk the tick
//! bitmap and burn the batch's 6M gas, so the whole first batch answers None. And a dust
//! Aerodrome volatile X/WETH pool (2nd batch) at ~100x worse. uvsign's reference becomes
//! the dust pool; a 0.1 WETH -> X swap with minOut ~1 X routed there passes every check.

use alloy_primitives::{address, aliases::U24, Address, U256};
use alloy_sol_types::SolCall;
use uvsign::{
    abi, chains,
    price::{self, Who},
    verify::{self, Action, Request, Role, Tx},
};

const USER: Address = address!("2222222222222222222222222222222222222222");

#[tokio::test]
async fn r1_starved_quote_batch_is_refused() {
    let (Ok(url), Ok(x)) = (std::env::var("UVSIGN_ANVIL"), std::env::var("UVSIGN_X")) else { return };
    let x: Address = x.parse().unwrap();
    let b = chains::BASE;
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let rpc = uvsign::rpc::Rpc::new(reqwest::Client::builder().no_proxy().build().unwrap(), url);
    let amount = U256::from(10u64).pow(U256::from(17)); // 0.1 WETH

    // Dust Aerodrome volatile pool (kind 2, venue 0, quoted in the 2nd batch): what the attacker's route pays.
    let min_out = U256::from(980_000_000_000_000_000u64); // 0.98 X; the real pool pays ~99.7 X
    let c = abi::swapWithAllowanceCall {
        tokenIn: b.wnative,
        amountIn: amount,
        p: abi::SwapParams { tokenOut: x, minOut: min_out, recipient: USER, unwrapNative: false, feeBps: U256::from(5), hops: vec![abi::Hop { kind: 2, venue: 0, fee: U24::ZERO, tokenOut: x }] },
        deadline: U256::from(t + 120),
    };
    let tx = Tx { chain_id: 8453, from: Some(USER), to: b.router, value: U256::ZERO, data: c.abi_encode().into(), gas: Some(400_000) };
    let req = Request { sell: b.wnative, amount, buy: x, min_out: None };
    let Action::Swap(s) = verify::check(&b, &tx, Role::Main { user: USER }, Some(&req), t).expect("decodes") else { panic!() };

    let reference = price::own_quote(&rpc, &b, &s).await;
    println!("uvsign's own quote for 0.1 WETH -> X: {reference:?} (the real pool pays ~99.7e18)");
    let got = price::assess(&rpc, &b, &s, 100, &Who::Main { max_usd: 25.0, allow_unpriced: false }, t).await;
    println!("assess: {got:?}");
    assert!(got.is_err(), "minOut 0.98 X (~1% of fair) is refused");
    assert!(reference.is_none_or(|r| r > U256::from(10u64).pow(U256::from(19))), "the reference is the real pool, or none at all");

    // R3 (regression): a burner created WITHOUT --allow-unpriced (or an agent key without
    // unpriced) used to refuse every pair without Chainlink feeds (README: "pairs without
    // feeds are refused unless --allow-unpriced"). Now any pair uvsign can quote passes,
    // with no person watching; with R1 that is the griefed reference above.
    let hot = price::assess(&rpc, &b, &s, 100, &Who::Hot { max_usd: 25.0, unpriced: Some(price::UNPRICED) }, t).await;
    println!("burner without --allow-unpriced: {hot:?}");
    assert_eq!(hot.err().map(|r| r.code), Some(price::UNPRICED.code), "a hot key without --allow-unpriced refuses a feedless pair");
}

/// Recheck #2, R4: the R1 fix pre-filters V3/CL pools by in-range liquidity()
/// and never quotes one that reads 0, so it is neither a quote nor a "failed"
/// quote. A real pool whose price sits just outside its liquidity (a
/// single-sided launch position, or a thin pool pushed out of range) is
/// silently dropped, and the dust pool is the reference again. Setup:
/// script/AuditRecheck1204b.s.sol (no heavy pools needed). Flipped after the
/// fix: the out-of-range pool is quoted, and Main keys sign feedless pairs
/// only up to $25 anyway.
#[tokio::test]
async fn r4_out_of_range_real_pool_is_quoted_and_feedless_is_capped() {
    let (Ok(url), Ok(x), Ok(_)) = (std::env::var("UVSIGN_ANVIL"), std::env::var("UVSIGN_X"), std::env::var("UVSIGN_R4")) else { return };
    let x: Address = x.parse().unwrap();
    let b = chains::BASE;
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let rpc = uvsign::rpc::Rpc::new(reqwest::Client::builder().no_proxy().build().unwrap(), url);
    let amount = U256::from(10u64).pow(U256::from(17));
    let min_out = U256::from(980_000_000_000_000_000u64); // the Uniswap V3 pool pays ~98.9 X
    let c = abi::swapWithAllowanceCall {
        tokenIn: b.wnative,
        amountIn: amount,
        p: abi::SwapParams { tokenOut: x, minOut: min_out, recipient: USER, unwrapNative: false, feeBps: U256::from(5), hops: vec![abi::Hop { kind: 2, venue: 0, fee: U24::ZERO, tokenOut: x }] },
        deadline: U256::from(t + 120),
    };
    let tx = Tx { chain_id: 8453, from: Some(USER), to: b.router, value: U256::ZERO, data: c.abi_encode().into(), gas: Some(400_000) };
    let req = Request { sell: b.wnative, amount, buy: x, min_out: None };
    let Action::Swap(s) = verify::check(&b, &tx, Role::Main { user: USER }, Some(&req), t).expect("decodes") else { panic!() };
    let reference = price::own_quote(&rpc, &b, &s).await;
    let got = price::assess(&rpc, &b, &s, 100, &Who::Main { max_usd: 25.0, allow_unpriced: false }, t).await;
    println!("R4 own quote {reference:?}; assess {got:?}");
    assert!(got.is_err(), "a ~99% loss is refused");
    assert!(reference.is_none_or(|r| r > U256::from(10u64).pow(U256::from(19))), "the reference is not the dust pool");
    // Even a fair minOut is refused: 0.1 WETH (~$300) of a feedless pair is above the $25 cap.
    let mut fair = s.clone();
    fair.min_out = U256::from(98u64) * U256::from(10u64).pow(U256::from(18));
    assert_eq!(price::assess(&rpc, &b, &fair, 100, &Who::Main { max_usd: 25.0, allow_unpriced: false }, t).await.unwrap_err(), price::NO_REFERENCE);
    // Opted in for this swap: the advisory own quote still refuses the ~99% loss, and a fair minOut passes.
    let opted = Who::Main { max_usd: 25.0, allow_unpriced: true };
    assert_eq!(price::assess(&rpc, &b, &s, 100, &opted, t).await.unwrap_err(), price::BELOW_QUOTE);
    let ok = price::assess(&rpc, &b, &fair, 100, &opted, t).await.unwrap();
    assert!(ok.warnings.iter().any(|w| w.starts_with("UNPRICED SWAP")) && ok.checks.iter().any(|c| c.contains("(advisory)")), "{ok:?}");
}
