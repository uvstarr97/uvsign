//! Boundary cases for the ERC-8021 referral tag split in verify.rs.

use alloy_primitives::{address, Address, U256};
use alloy_sol_types::SolCall;
use uvsign::{
    abi,
    chains::{self, Chain, NATIVE},
    verify::{self, Action, Request, Role, Tx},
};

const ROUTER: Address = address!("1111111111111111111111111111111111111111");
const USER: Address = address!("2222222222222222222222222222222222222222");
const EVIL: Address = address!("6666666666666666666666666666666666666666");
const NOW: u64 = 1_800_000_000;

fn chain() -> Chain {
    let mut c = chains::BASE;
    c.router = ROUTER;
    c.router_code = None;
    c.enforcers = None;
    c
}

fn usdc() -> Address {
    chains::BASE.token_by_symbol("USDC").unwrap().address
}

fn swap(recipient: Address) -> Vec<u8> {
    let p = abi::SwapParams {
        tokenOut: chain().wnative,
        minOut: U256::from(990_000u64),
        recipient,
        unwrapNative: true,
        feeBps: U256::from(10),
        hops: vec![abi::Hop { kind: 1, venue: 0, fee: alloy_primitives::aliases::U24::from(500), tokenOut: chain().wnative }],
    };
    abi::swapWithAllowanceCall { tokenIn: usdc(), amountIn: U256::from(1_000_000u64), p, deadline: U256::from(NOW + 120) }.abi_encode()
}

fn check(data: Vec<u8>) -> Result<Action, verify::Refusal> {
    let t = Tx { chain_id: 8453, from: Some(USER), to: ROUTER, value: U256::ZERO, data: data.into(), gas: Some(300_000) };
    let r = Request { sell: usdc(), amount: U256::from(1_000_000u64), buy: NATIVE, min_out: None };
    verify::check(&chain(), &t, Role::Main { user: USER }, Some(&r), NOW)
}

fn tag(codes: &[u8]) -> Vec<u8> {
    [codes, &[codes.len() as u8, 0], &[0x80, 0x21].repeat(8)[..]].concat()
}

#[test]
fn no_tag_rescues_a_bad_body() {
    let evil = swap(EVIL);
    assert_eq!(check(evil.clone()).unwrap_err(), verify::RECIPIENT);
    for n in 1..=96usize {
        let codes: Vec<u8> = (0..n).map(|i| b"abc.9_"[i % 6]).collect();
        assert!(check([evil.clone(), tag(&codes)].concat()).is_err(), "len {n}");
    }
}

#[test]
fn length_reaching_into_the_body_is_refused() {
    let good = swap(USER);
    for extra in 1..=40u8 {
        let mut t = [good.clone(), tag(b"uv.abc")].concat();
        let n = t.len();
        t[n - 18] = 6 + extra;
        assert!(check(t).is_err(), "extra {extra}");
    }
}

#[test]
fn stacked_truncated_and_non_ascii() {
    let good = swap(USER);
    assert_eq!(check([good.clone(), tag(b"uv.abc"), tag(b"uv.def")].concat()).unwrap_err(), verify::NOT_CANONICAL);
    assert!(check([good[..good.len() - 1].to_vec(), tag(b"uv.abc")].concat()).is_err());
    assert_eq!(check([good.clone(), tag("uv.ab\u{e9}".as_bytes())].concat()).unwrap_err(), verify::REFERRAL);
    assert_eq!(check([good.clone(), tag(&[b'a', 0x80, b'b'])].concat()).unwrap_err(), verify::REFERRAL);
    assert_eq!(check([good.clone(), tag(b"uv.abc\n")].concat()).unwrap_err(), verify::REFERRAL);
    assert!(check([0x80u8, 0x21].repeat(8)).is_err());
}

#[test]
fn foreign_text_is_shown_as_referral() {
    let a = check([swap(USER), tag(b"uv.abc,claim.refund.at.uvstack.co")].concat()).unwrap();
    let rows = verify::describe(&chain(), &a, USER, &|t| chain().decimals(t));
    let r = rows.iter().find(|(k, _)| k == "Referral").unwrap();
    assert!(r.1.starts_with("uv.abc,claim.refund.at.uvstack.co "));
}
