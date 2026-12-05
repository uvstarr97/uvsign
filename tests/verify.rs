//! Decode and policy checks, including malicious variants.

use alloy_primitives::{address, Address, Bytes, B256, U256};
use alloy_sol_types::{SolCall, SolValue};
use uvsign::{
    abi::{self, dm},
    chains::{self, df, Chain, NATIVE},
    limits,
    verify::{self, Action, Request, Role, Tx},
};

const ROUTER: Address = address!("1111111111111111111111111111111111111111");
const USER: Address = address!("2222222222222222222222222222222222222222");
const EVIL: Address = address!("6666666666666666666666666666666666666666");
const AGENT: Address = address!("3333333333333333333333333333333333333333");
const NOW: u64 = 1_800_000_000;

/// Base with a test router and without the enforcers: the shape for chains that lack them.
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

fn params(recipient: Address, token_out: Address, unwrap: bool) -> abi::SwapParams {
    abi::SwapParams {
        tokenOut: token_out,
        minOut: U256::from(990_000u64),
        recipient,
        unwrapNative: unwrap,
        feeBps: U256::from(10),
        hops: vec![abi::Hop { kind: 1, venue: 0, fee: alloy_primitives::aliases::U24::from(500), tokenOut: token_out }],
    }
}

fn allowance_swap(recipient: Address) -> abi::swapWithAllowanceCall {
    abi::swapWithAllowanceCall { tokenIn: usdc(), amountIn: U256::from(1_000_000u64), p: params(recipient, chain().wnative, true), deadline: U256::from(NOW + 120) }
}

fn tx(to: Address, value: U256, data: Vec<u8>) -> Tx {
    Tx { chain_id: 8453, from: Some(USER), to, value, data: data.into(), gas: Some(300_000) }
}

fn req() -> Request {
    Request { sell: usdc(), amount: U256::from(1_000_000u64), buy: NATIVE, min_out: None }
}

fn main_check(t: &Tx) -> Result<Action, verify::Refusal> {
    verify::check(&chain(), t, Role::Main { user: USER }, Some(&req()), NOW)
}

#[test]
fn good_swap_passes() {
    let t = tx(ROUTER, U256::ZERO, allowance_swap(USER).abi_encode());
    let a = main_check(&t).unwrap();
    assert!(matches!(a, Action::Swap(ref s) if s.recipient == USER && s.unwrap));
    let rows = verify::describe(&chain(), &a, USER, &|t| chain().decimals(t));
    assert!(rows.iter().any(|(k, v)| k == "Recipient" && v.ends_with("(you)")));
    assert!(rows.iter().any(|(k, v)| k == "Router" && v.contains("pinned")));
}

#[test]
fn wrong_recipient() {
    let t = tx(ROUTER, U256::ZERO, allowance_swap(EVIL).abi_encode());
    assert_eq!(main_check(&t).unwrap_err(), verify::RECIPIENT);
}

#[test]
fn wrong_router() {
    let t = tx(EVIL, U256::ZERO, allowance_swap(USER).abi_encode());
    assert_eq!(main_check(&t).unwrap_err(), verify::UNKNOWN_CALL);
}

#[test]
fn router_not_set_refuses() {
    let t = tx(ROUTER, U256::ZERO, allowance_swap(USER).abi_encode());
    let mut unset = chains::BASE;
    unset.router = Address::ZERO;
    assert_eq!(verify::check(&unset, &t, Role::Main { user: USER }, Some(&req()), NOW).unwrap_err(), verify::NO_ROUTER);
}

#[test]
fn approvals() {
    let ok = tx(usdc(), U256::ZERO, abi::approveCall { spender: ROUTER, amount: U256::from(1_000_000u64) }.abi_encode());
    assert!(matches!(main_check(&ok).unwrap(), Action::Approve { .. }));
    // An extra approval to anyone else, e.g. Permit2 or an attacker.
    let evil = tx(usdc(), U256::ZERO, abi::approveCall { spender: EVIL, amount: U256::from(1_000_000u64) }.abi_encode());
    assert_eq!(main_check(&evil).unwrap_err(), verify::SPENDER);
    let unlimited = tx(usdc(), U256::ZERO, abi::approveCall { spender: ROUTER, amount: U256::MAX }.abi_encode());
    assert_eq!(main_check(&unlimited).unwrap_err(), verify::APPROVE_UNBOUNDED);
    let other_token = tx(EVIL, U256::ZERO, abi::approveCall { spender: ROUTER, amount: U256::from(1u64) }.abi_encode());
    assert_eq!(main_check(&other_token).unwrap_err(), verify::APPROVE_AMOUNT);
    // A revoke is fine for any spender.
    let revoke = tx(usdc(), U256::ZERO, abi::approveCall { spender: EVIL, amount: U256::ZERO }.abi_encode());
    assert!(main_check(&revoke).is_ok());
}

#[test]
fn non_canonical_encoding() {
    let mut data = allowance_swap(USER).abi_encode();
    data.extend_from_slice(&[0u8; 32]);
    assert_eq!(main_check(&tx(ROUTER, U256::ZERO, data)).unwrap_err(), verify::NOT_CANONICAL);
    // The SwapParams offset moved (0x80 -> 0xa0, struct shifted by one word).
    let good = allowance_swap(USER).abi_encode();
    let mut odd = good[..4 + 64].to_vec();
    odd.extend_from_slice(&U256::from(0xa0).to_be_bytes::<32>());
    odd.extend_from_slice(&good[4 + 96..4 + 128]);
    odd.extend_from_slice(&[0u8; 32]);
    odd.extend_from_slice(&good[4 + 128..]);
    assert!(abi::swapWithAllowanceCall::abi_decode(&odd).is_ok(), "the odd encoding decodes");
    assert_eq!(main_check(&tx(ROUTER, U256::ZERO, odd)).unwrap_err(), verify::NOT_CANONICAL);
}

#[test]
fn chain_id_mismatch() {
    let mut t = tx(ROUTER, U256::ZERO, allowance_swap(USER).abi_encode());
    t.chain_id = 56;
    assert_eq!(main_check(&t).unwrap_err(), verify::WRONG_CHAIN);
    let j = serde_json::json!({"chainId": 56, "to": ROUTER, "data": "0x"});
    assert_eq!(verify::parse_tx(&j, Some(8453)).unwrap_err(), verify::WRONG_CHAIN);
}

#[test]
fn oversized_value() {
    // Native sent along with a token swap.
    let t = tx(ROUTER, U256::from(1u64), allowance_swap(USER).abi_encode());
    assert_eq!(main_check(&t).unwrap_err(), verify::WRONG_VALUE);
    // swapNative with more value than asked.
    let n = abi::swapNativeCall { p: params(USER, usdc(), false), deadline: U256::from(NOW + 120) };
    let r = Request { sell: NATIVE, amount: U256::from(10u64).pow(U256::from(16)), buy: usdc(), min_out: None };
    let t = tx(ROUTER, r.amount * U256::from(100), n.abi_encode());
    assert_eq!(verify::check(&chain(), &t, Role::Main { user: USER }, Some(&r), NOW).unwrap_err(), verify::SELL_AMOUNT);
    let t = tx(ROUTER, r.amount, n.abi_encode());
    assert!(verify::check(&chain(), &t, Role::Main { user: USER }, Some(&r), NOW).is_ok());
}

#[test]
fn request_mismatches() {
    let mut c = allowance_swap(USER);
    c.amountIn = U256::from(2_000_000u64);
    assert_eq!(main_check(&tx(ROUTER, U256::ZERO, c.abi_encode())).unwrap_err(), verify::SELL_AMOUNT);
    let mut c = allowance_swap(USER);
    c.tokenIn = EVIL;
    assert_eq!(main_check(&tx(ROUTER, U256::ZERO, c.abi_encode())).unwrap_err(), verify::SELL_TOKEN);
    let mut c = allowance_swap(USER);
    c.p.unwrapNative = false;
    assert_eq!(main_check(&tx(ROUTER, U256::ZERO, c.abi_encode())).unwrap_err(), verify::BUY_TOKEN);
    let mut r = req();
    r.min_out = Some(U256::from(995_000u64));
    let t = tx(ROUTER, U256::ZERO, allowance_swap(USER).abi_encode());
    assert_eq!(verify::check(&chain(), &t, Role::Main { user: USER }, Some(&r), NOW).unwrap_err(), verify::MIN_OUT_LOW);
    assert_eq!(verify::check(&chain(), &t, Role::Main { user: USER }, None, NOW).unwrap_err(), verify::NEEDS_REQUEST);
}

#[test]
fn swap_field_limits() {
    let mut c = allowance_swap(USER);
    c.p.minOut = U256::ZERO;
    assert_eq!(main_check(&tx(ROUTER, U256::ZERO, c.abi_encode())).unwrap_err(), verify::NO_MIN_OUT);
    let mut c = allowance_swap(USER);
    c.p.feeBps = U256::from(51);
    assert_eq!(main_check(&tx(ROUTER, U256::ZERO, c.abi_encode())).unwrap_err(), verify::FEE);
    let mut c = allowance_swap(USER);
    c.deadline = U256::from(NOW + 3600);
    assert_eq!(main_check(&tx(ROUTER, U256::ZERO, c.abi_encode())).unwrap_err(), verify::DEADLINE);
    let mut c = allowance_swap(USER);
    c.p.hops[0].tokenOut = EVIL;
    assert_eq!(main_check(&tx(ROUTER, U256::ZERO, c.abi_encode())).unwrap_err(), verify::ROUTE);
    let mut t = tx(ROUTER, U256::ZERO, allowance_swap(USER).abi_encode());
    t.gas = Some(30_000_000);
    assert_eq!(main_check(&t).unwrap_err(), verify::GAS_LIMIT);
    let mut t = tx(ROUTER, U256::ZERO, allowance_swap(USER).abi_encode());
    t.from = Some(EVIL);
    assert_eq!(main_check(&t).unwrap_err(), verify::WRONG_SENDER);
}

#[test]
fn main_key_never_signs_plain_transfers() {
    let t = tx(usdc(), U256::ZERO, abi::transferCall { to: EVIL, amount: U256::from(1u64) }.abi_encode());
    assert_eq!(main_check(&t).unwrap_err(), verify::TRANSFER);
    let t = tx(EVIL, U256::from(1u64), vec![]);
    assert_eq!(main_check(&t).unwrap_err(), verify::TRANSFER);
    let t = tx(EVIL, U256::ZERO, vec![0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(main_check(&t).unwrap_err(), verify::UNKNOWN_CALL);
}


const BURNER: Address = address!("4444444444444444444444444444444444444444");

fn burner_check(t: &Tx, r: Option<&Request>) -> Result<Action, verify::Refusal> {
    let mut t = t.clone();
    t.from = Some(BURNER);
    verify::check(&chain(), &t, Role::Burner { burner: BURNER, funder: USER }, r, NOW)
}

#[test]
fn burner_rules() {
    // Transfers: back to the funder only.
    let to_funder = tx(usdc(), U256::ZERO, abi::transferCall { to: USER, amount: U256::from(5u64) }.abi_encode());
    assert!(burner_check(&to_funder, None).is_ok());
    let native_home = tx(USER, U256::from(5u64), vec![]);
    assert!(burner_check(&native_home, None).is_ok());
    let third = tx(usdc(), U256::ZERO, abi::transferCall { to: EVIL, amount: U256::from(5u64) }.abi_encode());
    assert_eq!(burner_check(&third, None).unwrap_err(), verify::TRANSFER);
    let native_third = tx(EVIL, U256::from(5u64), vec![]);
    assert_eq!(burner_check(&native_third, None).unwrap_err(), verify::TRANSFER);
    // Approvals: the router only.
    let ok = tx(usdc(), U256::ZERO, abi::approveCall { spender: ROUTER, amount: U256::from(u128::MAX) }.abi_encode());
    assert!(burner_check(&ok, None).is_ok());
    let unlimited = tx(usdc(), U256::ZERO, abi::approveCall { spender: ROUTER, amount: U256::MAX }.abi_encode());
    assert_eq!(burner_check(&unlimited, None).unwrap_err(), verify::APPROVE_UNBOUNDED, "L2");
    let bad = tx(usdc(), U256::ZERO, abi::approveCall { spender: EVIL, amount: U256::from(1u64) }.abi_encode());
    assert_eq!(burner_check(&bad, None).unwrap_err(), verify::SPENDER);
    // Swaps: output to the burner itself.
    let good = tx(ROUTER, U256::ZERO, allowance_swap(BURNER).abi_encode());
    assert!(burner_check(&good, Some(&req())).is_ok());
    let to_user = tx(ROUTER, U256::ZERO, allowance_swap(USER).abi_encode());
    assert_eq!(burner_check(&to_user, Some(&req())).unwrap_err(), verify::RECIPIENT);
    // No redemptions, no other contracts.
    let other = tx(EVIL, U256::ZERO, allowance_swap(BURNER).abi_encode());
    assert_eq!(burner_check(&other, Some(&req())).unwrap_err(), verify::UNKNOWN_CALL);
}


fn uint(n: u64) -> Vec<u8> {
    U256::from(n).to_be_bytes::<32>().to_vec()
}

fn pin(off: u64, v: &[u8]) -> dm::Caveat {
    let mut t = uint(off);
    t.extend_from_slice(v);
    dm::Caveat { enforcer: df::ALLOWED_CALLDATA, terms: t.into(), args: Bytes::new() }
}

fn word(a: Address) -> Vec<u8> {
    a.into_word().to_vec()
}

/// The shape uvmcp's limits_build makes.
fn delegation(recipient: Address) -> dm::Delegation {
    let mut ts = [0u8; 32];
    ts[16..].copy_from_slice(&((NOW + 86_400) as u128).to_be_bytes());
    let venues: Vec<dm::CaveatGroup> = [(0u64, 0u64), (1, 0)]
        .iter()
        .map(|(k, v)| {
            let mut b = uint(*k);
            b.extend(uint(*v));
            dm::CaveatGroup { caveats: vec![pin(356, &b)] }
        })
        .collect();
    let c = |e: Address, t: Vec<u8>| dm::Caveat { enforcer: e, terms: t.into(), args: Bytes::new() };
    dm::Delegation {
        delegate: AGENT,
        delegator: USER,
        authority: verify::ROOT_AUTHORITY,
        caveats: vec![
            c(df::ALLOWED_TARGETS, ROUTER.to_vec()),
            c(df::ALLOWED_METHODS, abi::swapWithAllowanceCall::SELECTOR.to_vec()),
            c(df::VALUE_LTE, uint(0)),
            pin(68, &uint(0x80)),
            pin(292, &uint(0xc0)),
            pin(324, &uint(1)),
            pin(4, &word(usdc())),
            pin(132, &word(chains::BASE.wnative)),
            pin(196, &word(recipient)),
            c(df::LOGICAL_OR, venues.abi_encode()),
            c(df::TIMESTAMP, ts.to_vec()),
            c(df::LIMITED_CALLS, uint(20)),
        ],
        salt: U256::from(7),
        signature: Bytes::from(vec![1u8; 65]),
    }
}

#[test]
fn limits_read_back() {
    let d = delegation(USER);
    let l = limits::read(&chain(), &d, USER, AGENT, NOW).unwrap();
    assert_eq!(l.sell_tokens, vec![usdc()]);
    assert_eq!(l.buy_tokens, vec![chains::BASE.wnative]);
    assert_eq!(l.venues, vec![(0, 0), (1, 0)]);
    assert_eq!(l.max_swaps, 20);
    // Through JSON as limits_build returns it.
    let j = limits::delegation_json(&d);
    let back = limits::parse_delegation(&j).unwrap();
    assert_eq!(verify::delegation_hash(&back), l.hash);

    assert_eq!(limits::read(&chain(), &delegation(EVIL), USER, AGENT, NOW).unwrap_err(), limits::SHAPE, "output to someone else");
    assert_eq!(limits::read(&chain(), &d, USER, EVIL, NOW).unwrap_err(), limits::WRONG_PARTIES);
    let mut extra = d.clone();
    extra.caveats.push(dm::Caveat { enforcer: EVIL, terms: Bytes::new(), args: Bytes::new() });
    assert_eq!(limits::read(&chain(), &extra, USER, AGENT, NOW).unwrap_err(), limits::SHAPE, "unknown enforcer");
    let mut missing = d.clone();
    missing.caveats.retain(|c| c.enforcer != df::LIMITED_CALLS);
    assert_eq!(limits::read(&chain(), &missing, USER, AGENT, NOW).unwrap_err(), limits::SHAPE);
    let mut wide = d.clone();
    wide.caveats[0].terms = [ROUTER.to_vec(), EVIL.to_vec()].concat().into();
    assert_eq!(limits::read(&chain(), &wide, USER, AGENT, NOW).unwrap_err(), limits::SHAPE, "another target");
    assert_eq!(limits::read(&chain(), &d, USER, AGENT, NOW + 90_000).unwrap_err(), limits::EXPIRY);
}

fn redeem(d: &dm::Delegation, inner: Vec<u8>) -> Tx {
    let mut exec = ROUTER.to_vec();
    exec.extend(uint(0));
    exec.extend(inner);
    let data = dm::redeemDelegationsCall { _permissionContexts: vec![vec![d.clone()].abi_encode().into()], _modes: vec![B256::ZERO], _executionCallDatas: vec![exec.into()] }.abi_encode();
    Tx { chain_id: 8453, from: Some(AGENT), to: df::DELEGATION_MANAGER, value: U256::ZERO, data: data.into(), gas: Some(400_000) }
}

#[test]
fn agent_redemptions() {
    let d = delegation(USER);
    let h = verify::delegation_hash(&d);
    let ok = redeem(&d, allowance_swap(USER).abi_encode());
    let a = verify::check(&chain(), &ok, Role::Agent { agent: AGENT, signed: &[h] }, Some(&req()), NOW).unwrap();
    assert!(matches!(a, Action::Redeem { .. }));
    assert_eq!(verify::check(&chain(), &ok, Role::Agent { agent: AGENT, signed: &[] }, Some(&req()), NOW).unwrap_err(), verify::DELEGATION, "not signed by the user here");
    let evil = redeem(&d, allowance_swap(EVIL).abi_encode());
    assert_eq!(verify::check(&chain(), &evil, Role::Agent { agent: AGENT, signed: &[h] }, Some(&req()), NOW).unwrap_err(), verify::RECIPIENT);
    // The agent key may not sign a plain swap or an approval.
    let plain = Tx { from: Some(AGENT), ..tx(ROUTER, U256::ZERO, allowance_swap(USER).abi_encode()) };
    assert_eq!(verify::check(&chain(), &plain, Role::Agent { agent: AGENT, signed: &[h] }, Some(&req()), NOW).unwrap_err(), verify::NOT_FOR_ROLE);
}

#[test]
fn amounts() {
    assert_eq!(verify::fmt_amount(U256::from(1_500_000u64), Some(6)), "1.5");
    assert_eq!(verify::fmt_amount(U256::from(5u64), Some(6)), "0.000005");
    assert_eq!(verify::parse_amount("0.002", 18), Some(U256::from(2_000_000_000_000_000u64)));
    assert_eq!(verify::parse_amount("50", 6), Some(U256::from(50_000_000u64)));
    assert_eq!(verify::parse_amount("1.1234567", 6), None);
    assert_eq!(verify::parse_amount("1e5", 6), None);
}
