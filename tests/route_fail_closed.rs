//! Own-quote fail-closed checks on a prepared Base fork: `UVSIGN_ANVIL=<rpc> UVSIGN_X=<token> [UVSIGN_OUT_OF_RANGE_FORK=1] cargo test --no-default-features --test route_fail_closed`.

use alloy_primitives::{address, aliases::U24, Address, U256};
use alloy_sol_types::SolCall;
use uvsign::{
    abi, chains,
    price::{self, Who},
    verify::{self, Action, Request, Role, Tx},
};

const USER: Address = address!("2222222222222222222222222222222222222222");

#[tokio::test]
async fn starved_quote_batch_is_refused() {
    let (Ok(url), Ok(x)) = (std::env::var("UVSIGN_ANVIL"), std::env::var("UVSIGN_X")) else { return };
    let x: Address = x.parse().unwrap();
    let b = chains::BASE;
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let rpc = uvsign::rpc::Rpc::new(reqwest::Client::builder().no_proxy().build().unwrap(), url);
    let amount = U256::from(10u64).pow(U256::from(17)); // 0.1 WETH

    let min_out = U256::from(980_000_000_000_000_000u64); // 0.98 X; the real pool pays ~99.7 X
    let c = abi::swapWithAllowanceCall {
        tokenIn: b.wnative,
        amountIn: amount,
        p: abi::SwapParams {
            tokenOut: x,
            minOut: min_out,
            recipient: USER,
            unwrapNative: false,
            feeBps: U256::from(5),
            hops: vec![abi::Hop { kind: 2, venue: 0, fee: U24::ZERO, tokenOut: x }],
        },
        deadline: U256::from(t + 120),
    };
    let tx = Tx { chain_id: 8453, from: Some(USER), to: b.router, value: U256::ZERO, data: c.abi_encode().into(), gas: Some(400_000) };
    let req = Request { sell: b.wnative, amount, buy: x, min_out: None };
    let Action::Swap(s) = verify::check(&b, &tx, Role::Main { user: USER }, Some(&req), t).expect("decodes") else { panic!() };

    let reference = price::own_quote(&rpc, &b, &s).await;
    println!("uvsign's own quote for 0.1 WETH -> X: {reference:?} (the real pool pays ~99.7e18)");
    let got = price::assess(&rpc, None, &b, &s, 100, &Who::Main { max_usd: 25.0, allow_unpriced: false }, t).await;
    println!("assess: {got:?}");
    assert!(got.is_err(), "minOut 0.98 X (~1% of fair) is refused");
    assert!(reference.is_none_or(|r| r > U256::from(10u64).pow(U256::from(19))), "the reference is the real pool, or none at all");

    let hot = price::assess(&rpc, None, &b, &s, 100, &Who::Hot { max_usd: 25.0, unpriced: Some(price::UNPRICED) }, t).await;
    println!("burner without --allow-unpriced: {hot:?}");
    assert_eq!(hot.err().map(|r| r.code), Some(price::UNPRICED.code), "a hot key without --allow-unpriced refuses a feedless pair");
}

#[tokio::test]
async fn out_of_range_real_pool_is_quoted_and_feedless_is_capped() {
    let (Ok(url), Ok(x), Ok(_)) = (std::env::var("UVSIGN_ANVIL"), std::env::var("UVSIGN_X"), std::env::var("UVSIGN_OUT_OF_RANGE_FORK")) else { return };
    let x: Address = x.parse().unwrap();
    let b = chains::BASE;
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let rpc = uvsign::rpc::Rpc::new(reqwest::Client::builder().no_proxy().build().unwrap(), url);
    let amount = U256::from(10u64).pow(U256::from(17));
    let min_out = U256::from(980_000_000_000_000_000u64); // the Uniswap V3 pool pays ~98.9 X
    let c = abi::swapWithAllowanceCall {
        tokenIn: b.wnative,
        amountIn: amount,
        p: abi::SwapParams {
            tokenOut: x,
            minOut: min_out,
            recipient: USER,
            unwrapNative: false,
            feeBps: U256::from(5),
            hops: vec![abi::Hop { kind: 2, venue: 0, fee: U24::ZERO, tokenOut: x }],
        },
        deadline: U256::from(t + 120),
    };
    let tx = Tx { chain_id: 8453, from: Some(USER), to: b.router, value: U256::ZERO, data: c.abi_encode().into(), gas: Some(400_000) };
    let req = Request { sell: b.wnative, amount, buy: x, min_out: None };
    let Action::Swap(s) = verify::check(&b, &tx, Role::Main { user: USER }, Some(&req), t).expect("decodes") else { panic!() };
    let reference = price::own_quote(&rpc, &b, &s).await;
    let got = price::assess(&rpc, None, &b, &s, 100, &Who::Main { max_usd: 25.0, allow_unpriced: false }, t).await;
    println!("own quote {reference:?}; assess {got:?}");
    assert!(got.is_err(), "a ~99% loss is refused");
    assert!(reference.is_none_or(|r| r > U256::from(10u64).pow(U256::from(19))), "the reference is not the dust pool");
    let mut fair = s.clone();
    fair.min_out = U256::from(98u64) * U256::from(10u64).pow(U256::from(18));
    assert_eq!(price::assess(&rpc, None, &b, &fair, 100, &Who::Main { max_usd: 25.0, allow_unpriced: false }, t).await.unwrap_err(), price::NO_REFERENCE);
    let opted = Who::Main { max_usd: 25.0, allow_unpriced: true };
    assert_eq!(price::assess(&rpc, None, &b, &s, 100, &opted, t).await.unwrap_err(), price::BELOW_QUOTE);
    let ok = price::assess(&rpc, None, &b, &fair, 100, &opted, t).await.unwrap();
    assert!(ok.warnings.iter().any(|w| w.starts_with("UNPRICED SWAP")) && ok.checks.iter().any(|c| c.contains("(advisory)")), "{ok:?}");
}
