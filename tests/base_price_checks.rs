//! Malicious swap answers on Base; live parts need `UVSIGN_BASE_LIVE=<base rpc url> cargo test --test base_price_checks`.

use alloy_primitives::{address, aliases::U24, Address, U256};
use alloy_sol_types::SolCall;
use uvsign::{
    abi, chains,
    price::{self, Priced, Who},
    verify::{self, Action, Request, Role, Tx},
};

const USER: Address = address!("2222222222222222222222222222222222222222");
const ATK: Address = address!("a77ac4e7a77ac4e7a77ac4e7a77ac4e7a77ac4e7");
const NOFEED: Address = address!("940181a94A35A4569E4529A3CDfB74e38FD98631");

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}
fn usdc() -> Address {
    chains::BASE.token_by_symbol("USDC").unwrap().address
}
fn weth() -> Address {
    chains::BASE.wnative
}
fn hop(kind: u8, venue: u8, fee: u32, out: Address) -> abi::Hop {
    abi::Hop { kind, venue, fee: U24::from(fee), tokenOut: out }
}
fn usdc_1000() -> U256 {
    U256::from(1_000_000_000u64)
}

fn evil_swap(buy: Address, min_out: U256, hops: Vec<abi::Hop>, t: u64) -> Tx {
    let c = abi::swapWithAllowanceCall {
        tokenIn: usdc(),
        amountIn: usdc_1000(),
        p: abi::SwapParams { tokenOut: buy, minOut: min_out, recipient: USER, unwrapNative: false, feeBps: U256::from(30), hops },
        deadline: U256::from(t + 120),
    };
    Tx { chain_id: 8453, from: Some(USER), to: chains::BASE.router, value: U256::ZERO, data: c.abi_encode().into(), gas: Some(900_000) }
}

fn swap_of(tx: &Tx, buy: Address, t: u64) -> verify::Swap {
    let req = Request { sell: usdc(), amount: usdc_1000(), buy, min_out: None };
    match verify::check(&chains::BASE, tx, Role::Main { user: USER }, Some(&req), t).unwrap() {
        Action::Swap(s) => s,
        _ => panic!(),
    }
}

#[tokio::test]
async fn unpriced_swap_with_min_out_one_is_refused() {
    let t = now();
    let tx = evil_swap(NOFEED, U256::from(1), vec![hop(0, 0, 0, ATK), hop(0, 0, 0, NOFEED)], t);
    let req = Request { sell: usdc(), amount: usdc_1000(), buy: NOFEED, min_out: None };
    assert_eq!(verify::check(&chains::BASE, &tx, Role::Main { user: USER }, Some(&req), t).unwrap_err(), verify::HOP_TOKEN);
    let s = swap_of(&evil_swap(NOFEED, U256::from(1), vec![hop(0, 0, 0, NOFEED)], t), NOFEED, t);
    let rpc = uvsign::rpc::Rpc::new(reqwest::Client::new(), "http://127.0.0.1:9".into());
    assert_eq!(price::check(&rpc, None, &chains::BASE, &s, 100, t).await.unwrap(), Priced::NoFeed);
    let e = price::assess(&rpc, None, &chains::BASE, &s, 100, &Who::Main { max_usd: 25.0, allow_unpriced: false }, t).await.unwrap_err();
    assert_eq!(e, price::NO_REFERENCE);
}

#[tokio::test]
async fn live_unpriced_swap_above_cap_is_refused() {
    let Ok(url) = std::env::var("UVSIGN_BASE_LIVE") else { return };
    let t = now();
    let rpc = uvsign::rpc::Rpc::new(reqwest::Client::builder().no_proxy().build().unwrap(), url);
    let s = swap_of(&evil_swap(NOFEED, U256::from(1), vec![hop(2, 0, 0, NOFEED)], t), NOFEED, t);
    assert_eq!(price::own_quote(&rpc, &chains::BASE, &s).await, None, "V4 holds AERO: no reference");
    assert_eq!(
        price::assess(&rpc, None, &chains::BASE, &s, 100, &Who::Main { max_usd: 25.0, allow_unpriced: false }, t).await.unwrap_err(),
        price::NO_REFERENCE
    );
    let a = price::assess(&rpc, None, &chains::BASE, &s, 100, &Who::Main { max_usd: 25.0, allow_unpriced: true }, t).await.unwrap();
    assert!(a.warnings.iter().any(|w| w.starts_with("UNPRICED SWAP")), "{a:?}");
}

#[test]
fn route_through_attacker_token_is_refused() {
    let t = now();
    let tx = evil_swap(weth(), U256::from(1), vec![hop(0, 0, 0, ATK), hop(0, 1, 0, weth())], t);
    let req = Request { sell: usdc(), amount: usdc_1000(), buy: weth(), min_out: None };
    assert_eq!(verify::check(&chains::BASE, &tx, Role::Main { user: USER }, Some(&req), t).unwrap_err(), verify::HOP_TOKEN);
    let ok = evil_swap(weth(), U256::from(1), vec![hop(1, 1, 500, chains::BASE.token_by_symbol("cbBTC").unwrap().address), hop(1, 1, 500, weth())], t);
    assert!(verify::check(&chains::BASE, &ok, Role::Main { user: USER }, Some(&req), t).is_ok());
}

#[tokio::test]
async fn live_minout_three_percent_below_chainlink_is_refused() {
    let Ok(url) = std::env::var("UVSIGN_BASE_LIVE") else { return };
    let t = now();
    let rpc = uvsign::rpc::Rpc::new(reqwest::Client::builder().no_proxy().build().unwrap(), url);
    let b = chains::BASE;
    let pu = price::read(&rpc, &b.feed_of(usdc()).unwrap(), t).await.expect("USDC feed");
    let pw = price::read(&rpc, &b.feed_of(weth()).unwrap(), t).await.expect("ETH feed");
    let least = price::floor(usdc_1000(), 6, pu, 18, pw, 300).unwrap();
    let s = swap_of(&evil_swap(weth(), least, vec![hop(1, 1, 500, weth())], t), weth(), t);
    let tol = uvsign::config::Config::default().price_tolerance_bps;
    assert_eq!(tol, 100);
    assert_eq!(price::check(&rpc, None, &b, &s, tol, t).await.unwrap_err(), price::BELOW_FLOOR);
    assert!(price::assess(&rpc, None, &b, &s, tol, &Who::Main { max_usd: 25.0, allow_unpriced: false }, t).await.is_err());
}

#[test]
fn unlimited_approval_is_refused() {
    let t = now();
    for amount in [U256::MAX, U256::from(1u8) << 255, verify::MAX_APPROVAL] {
        let data = abi::approveCall { spender: chains::BASE.router, amount }.abi_encode();
        let tx = Tx { chain_id: 8453, from: Some(USER), to: usdc(), value: U256::ZERO, data: data.into(), gas: Some(70_000) };
        let req = Request { sell: usdc(), amount, buy: weth(), min_out: None };
        assert_eq!(verify::check(&chains::BASE, &tx, Role::Main { user: USER }, Some(&req), t).unwrap_err(), verify::APPROVE_UNBOUNDED);
    }
}
