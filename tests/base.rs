//! Base pins, budget rules and the budget flow on anvil; `UVSIGN_BASE_RPC=<url> cargo test --test base live` checks the pins on a Base node.

use alloy_primitives::{address, b256, keccak256, Address, Bytes, B256, U256};
use alloy_sol_types::{SolCall, SolValue};
use serde_json::{json, Value};
use std::{
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};
use uvsign::{
    abi::{self, dm, uv},
    chains::{self, df},
    config::{Config, Ctx, SignerKind},
    limits, ops,
    verify::{self, Action, Role, Tx},
};

const OWNER: Address = address!("2222222222222222222222222222222222222222");
const AGENT: Address = address!("3333333333333333333333333333333333333333");
const EVIL: Address = address!("6666666666666666666666666666666666666666");
const NOW: u64 = 1_800_000_000;
const FUNDER: Address = address!("f39Fd6e51aad88F6F4ce6aB8827279cffFb92266");

fn base() -> chains::Chain {
    chains::BASE
}
fn weth() -> Address {
    chains::BASE.wnative
}
fn usdc() -> Address {
    chains::BASE.token_by_symbol("USDC").unwrap().address
}
fn cbbtc() -> Address {
    chains::BASE.token_by_symbol("cbBTC").unwrap().address
}
fn dai() -> Address {
    chains::BASE.token_by_symbol("DAI").unwrap().address
}
fn word(a: Address) -> Vec<u8> {
    a.into_word().to_vec()
}
fn uint(n: u64) -> Vec<u8> {
    U256::from(n).to_be_bytes::<32>().to_vec()
}
fn cav(e: Address, t: Vec<u8>) -> dm::Caveat {
    dm::Caveat { enforcer: e, terms: t.into(), args: Bytes::new() }
}
fn pin(off: u64, v: Vec<u8>) -> dm::Caveat {
    cav(df::ALLOWED_CALLDATA, [uint(off), v].concat())
}
fn one_of(off: u64, vals: Vec<Vec<u8>>) -> dm::Caveat {
    let groups: Vec<dm::CaveatGroup> = vals.into_iter().map(|v| dm::CaveatGroup { caveats: vec![pin(off, v)] }).collect();
    cav(df::LOGICAL_OR, groups.abi_encode())
}

fn feed_of(t: Address) -> uv::TokenFeed {
    let f = chains::BASE.feed_of(t).unwrap();
    uv::TokenFeed { token: t, feed: f.address, maxAge: f.max_age_secs as u32 }
}

fn floor_caveat(tokens: Vec<uv::TokenFeed>, tol: u16, recipients: Vec<Address>) -> dm::Caveat {
    let e = chains::BASE.enforcers.unwrap();
    cav(e.floor, uv::FloorTerms { router: chains::BASE.router, toleranceBps: tol, tokens, recipients }.abi_encode())
}

fn cap_caveat(caps: &[(Address, U256)]) -> dm::Caveat {
    let e = chains::BASE.enforcers.unwrap();
    cav(e.cap, uv::CapTerms { router: chains::BASE.router, caps: caps.iter().map(|(t, c)| uv::TokenCap { token: *t, cap: *c }).collect() }.abi_encode())
}

fn base_delegation(owner: Address, agent: Address, sells: &[(Address, U256)], buys: &[Address], expiry: u64) -> dm::Delegation {
    let mut ts = [0u8; 32];
    ts[16..].copy_from_slice(&(expiry as u128).to_be_bytes());
    let venues = [(0u64, 0u64), (0, 1), (1, 0), (1, 1), (2, 0), (3, 0), (4, 0), (4, 1), (4, 2)];
    let mut traded: Vec<Address> = sells.iter().map(|s| s.0).collect();
    traded.extend(buys.iter().filter(|b| !sells.iter().any(|s| s.0 == **b)));
    dm::Delegation {
        delegate: agent,
        delegator: owner,
        authority: verify::ROOT_AUTHORITY,
        caveats: vec![
            cav(df::ALLOWED_TARGETS, chains::BASE.router.to_vec()),
            cav(df::ALLOWED_METHODS, abi::swapWithAllowanceCall::SELECTOR.to_vec()),
            cav(df::VALUE_LTE, uint(0)),
            pin(68, uint(0x80)),
            pin(4 + 0x80 + 5 * 32, uint(0xc0)),
            pin(4 + 0x80 + 6 * 32, uint(1)),
            one_of(4, sells.iter().map(|s| word(s.0)).collect()),
            one_of(4 + 0x80, buys.iter().map(|b| word(*b)).collect()),
            one_of(4 + 0x80 + 64, vec![word(owner)]),
            one_of(4 + 0x80 + 7 * 32, venues.iter().map(|(k, v)| [uint(*k), uint(*v)].concat()).collect()),
            cav(df::TIMESTAMP, ts.to_vec()),
            cav(df::LIMITED_CALLS, uint(20)),
            floor_caveat(traded.iter().filter(|t| chains::BASE.feed_of(**t).is_some()).map(|t| feed_of(*t)).collect(), 100, vec![owner]),
            cap_caveat(sells),
        ],
        salt: U256::from(7),
        signature: Bytes::new(),
    }
}

fn good() -> dm::Delegation {
    base_delegation(
        OWNER,
        AGENT,
        &[(usdc(), U256::from(5_000_000u64)), (weth(), U256::from(10u64).pow(U256::from(16)))],
        &[weth(), usdc(), cbbtc()],
        NOW + 86_400,
    )
}

fn read(d: &dm::Delegation) -> Result<limits::Limits, verify::Refusal> {
    limits::read(&base(), d, OWNER, AGENT, NOW)
}

const FLOOR_AT: usize = 12;
const CAP_AT: usize = 13;

#[test]
fn base_pins() {
    let b = chains::BASE;
    assert_eq!(b.router, address!("0Dc5Cf7AeD22AC4D0D03eC4f28227A1BCC571261"));
    assert_eq!(b.router_source, "built in");
    assert_eq!(b.router_code, Some(b256!("d02ce5e71244e2a3d7c0f039e7293d05957241e8adcfca1e5d3274953ecc9350")));
    let e = b.enforcers.unwrap();
    assert_eq!(e.floor, address!("98ac73737236Ccf0ED7fFcc9cc351e784E5D8cE5"));
    assert_eq!(e.floor_code, b256!("2e31e1f235a23c53062d613081a05864482ec3792be625ef4cfdcc6e862a4380"));
    assert_eq!(e.cap, address!("6C805c7A51e975b7dBE5eAacEb51Bd3192334b6D"));
    assert_eq!(e.cap_code, b256!("3cf0d196578f80ad9bc55a4e1435b398f34e28fd4fea3393aeba7e94c0f04210"));
    let pins = b.df_pins();
    assert_eq!(pins.len(), 12);
    for (a, name, h) in
        [(b.router, "UvRouter", b.router_code.unwrap()), (e.floor, "UvPriceFloorEnforcer", e.floor_code), (e.cap, "UvSpendCapEnforcer", e.cap_code)]
    {
        assert!(pins.contains(&(a, name, h)), "{name}");
    }
    for (sym, feed, age) in [
        ("WETH", address!("71041dddad3595F9CEd3DcCFBe3D1F4b0a16Bb70"), 3000),
        ("USDC", address!("7e860098F58bBFC8648a4311b374B1D669a2bc6B"), 88_200),
        ("cbBTC", address!("07DA0E54543a844a80ABE69c8A12F22B3aA59f9D"), 3000),
    ] {
        let f = b.token_by_symbol(sym).unwrap().feed.unwrap();
        assert_eq!((f.address, f.max_age_secs), (feed, age), "{sym}");
    }
    assert_eq!(b.sequencer, Some(address!("BCF85224fc0756B9Fa45aA7892530B47e10b6433")));
    assert_eq!(verify::MAX_FEE_BPS, 30, "the site's 0.3% (UvRouter allows 50)");
    let s = chains::BSC;
    assert!(s.router.is_zero() && s.router_code.is_none() && s.enforcers.is_none());
    assert_eq!(s.df_pins().len(), 9);
    let mut cfg = Config::default();
    cfg.routers.insert("8453".into(), EVIL);
    cfg.routers.insert("56".into(), EVIL);
    let ctx = Ctx::new(cfg, tempfile::tempdir().unwrap().keep(), false);
    let c = ctx.chain(8453).unwrap();
    assert_eq!((c.router, c.router_source, c.router_code), (b.router, "built in", b.router_code));
    let c = ctx.chain(56).unwrap();
    assert_eq!((c.router, c.router_source, c.router_code), (EVIL, "from config.toml", None));
}

#[test]
fn well_formed_base_delegation_is_read() {
    let d = good();
    assert_eq!(d.caveats[CAP_AT].terms[..32], uint(0x20)[..]);
    assert_eq!(d.caveats[FLOOR_AT].terms[..32], uint(0x20)[..]);
    let l = read(&d).unwrap();
    assert_eq!(l.sell_tokens, vec![usdc(), weth()]);
    assert_eq!(l.buy_tokens, vec![weth(), usdc(), cbbtc()]);
    assert_eq!(l.venues.len(), 9);
    assert!(l.venues.contains(&(4, 2)) && l.venues.contains(&(2, 0)) && l.venues.contains(&(3, 0)));
    assert_eq!(l.caps, vec![(usdc(), U256::from(5_000_000u64)), (weth(), U256::from(10u64).pow(U256::from(16)))]);
    assert_eq!(l.floor_tolerance_bps, Some(100));
    assert_eq!(limits::max_loss(&base()), limits::MAX_LOSS_ENFORCED);
    assert_eq!(limits::max_loss(&chains::BSC), limits::MAX_LOSS);
    let rows = limits::describe(&base(), &l);
    let floor = rows.iter().find(|(k, _)| k == "Price floor").unwrap();
    assert!(floor.1.contains("at least 99% of the input at Chainlink prices (tolerance 1%)"), "{floor:?}");
    let back = limits::parse_delegation(&limits::delegation_json(&d)).unwrap();
    assert_eq!(read(&back).unwrap(), l);
    assert_eq!(limits::cap_of(&base(), &d, usdc()).unwrap(), U256::from(5_000_000u64));
    assert_eq!(limits::cap_of(&base(), &d, cbbtc()).unwrap_err(), limits::CAP, "not a sell token");
    let mut d3 = good();
    d3.caveats[FLOOR_AT] = floor_caveat(vec![feed_of(usdc()), feed_of(weth()), feed_of(cbbtc())], 300, vec![OWNER]);
    assert_eq!(read(&d3).unwrap().floor_tolerance_bps, Some(300));
}

#[test]
fn cap_caveat_refusals() {
    let mut missing = good();
    missing.caveats.remove(CAP_AT);
    assert_eq!(read(&missing).unwrap_err(), limits::CAP, "no cap");
    let mut two = good();
    two.caveats.push(two.caveats[CAP_AT].clone());
    assert_eq!(read(&two).unwrap_err(), limits::CAP, "two caps");
    let set = |caps: &[(Address, U256)]| {
        let mut d = good();
        d.caveats[CAP_AT] = cap_caveat(caps);
        read(&d).map(|_| ())
    };
    let five = U256::from(5_000_000u64);
    let one = U256::from(1u64);
    assert_eq!(set(&[(usdc(), five)]).unwrap_err(), limits::CAP, "a sell token without a cap");
    assert_eq!(set(&[(usdc(), five), (weth(), one), (cbbtc(), one)]).unwrap_err(), limits::CAP, "a cap on a token the agent cannot sell");
    assert_eq!(set(&[(usdc(), five), (weth(), U256::ZERO)]).unwrap_err(), limits::CAP, "zero cap");
    assert_eq!(set(&[(usdc(), five), (weth(), one), (usdc(), one)]).unwrap_err(), limits::CAP, "duplicate");
    assert_eq!(set(&[]).unwrap_err(), limits::CAP, "empty");
    assert!(set(&[(weth(), one), (usdc(), five)]).is_ok(), "order does not matter");
    let many: Vec<(Address, U256)> = (1..=17u8).map(|i| (Address::repeat_byte(i), one)).collect();
    assert_eq!(set(&many).unwrap_err(), limits::CAP, "more than 16 tokens");
    let mut d = good();
    let e = chains::BASE.enforcers.unwrap();
    d.caveats[CAP_AT] =
        cav(e.cap, uv::CapTerms { router: EVIL, caps: vec![uv::TokenCap { token: usdc(), cap: five }, uv::TokenCap { token: weth(), cap: one }] }.abi_encode());
    assert_eq!(read(&d).unwrap_err(), limits::CAP, "other router");
    let mut d = good();
    let mut t = d.caveats[CAP_AT].terms.to_vec();
    t[32] = 1;
    d.caveats[CAP_AT].terms = t.into();
    assert_eq!(read(&d).unwrap_err(), limits::CAP, "non-canonical");
    let mut d = good();
    let c = d.caveats.remove(CAP_AT);
    d.caveats.push(cav(df::LOGICAL_OR, vec![dm::CaveatGroup { caveats: vec![c] }].abi_encode()));
    assert!(read(&d).is_err());
}

#[test]
fn floor_caveat_refusals() {
    let set = |c: dm::Caveat| {
        let mut d = good();
        d.caveats[FLOOR_AT] = c;
        read(&d).map(|_| ())
    };
    let all = || vec![feed_of(usdc()), feed_of(weth()), feed_of(cbbtc())];
    assert!(set(floor_caveat(all(), 100, vec![OWNER])).is_ok());
    let mut wrong_feed = all();
    wrong_feed[1].feed = EVIL;
    assert_eq!(set(floor_caveat(wrong_feed, 100, vec![OWNER])).unwrap_err(), limits::FLOOR, "wrong feed");
    let mut old = all();
    old[0].maxAge = 88_201;
    assert_eq!(set(floor_caveat(old, 100, vec![OWNER])).unwrap_err(), limits::FLOOR, "max age above the pin");
    assert_eq!(set(floor_caveat(all(), 500, vec![OWNER])).unwrap_err(), limits::FLOOR, "tolerance 5%");
    assert_eq!(set(floor_caveat(all(), 301, vec![OWNER])).unwrap_err(), limits::FLOOR, "tolerance above 3%");
    assert_eq!(set(floor_caveat(all(), 100, vec![EVIL])).unwrap_err(), limits::FLOOR, "recipient not the owner");
    assert_eq!(set(floor_caveat(all(), 100, vec![OWNER, EVIL])).unwrap_err(), limits::FLOOR, "another recipient");
    assert_eq!(set(floor_caveat(vec![feed_of(usdc()), feed_of(weth())], 100, vec![OWNER])).unwrap_err(), limits::FLOOR, "a buy token not listed");
    let mut dup = all();
    dup.push(feed_of(usdc()));
    assert_eq!(set(floor_caveat(dup, 100, vec![OWNER])).unwrap_err(), limits::FLOOR, "duplicate token");
    let mut unpinned = all();
    unpinned.push(uv::TokenFeed { token: dai(), feed: EVIL, maxAge: 100 });
    assert_eq!(set(floor_caveat(unpinned, 100, vec![OWNER])).unwrap_err(), limits::FLOOR, "a token with no pinned feed");
    let e = chains::BASE.enforcers.unwrap();
    assert_eq!(
        set(cav(e.floor, uv::FloorTerms { router: EVIL, toleranceBps: 100, tokens: all(), recipients: vec![OWNER] }.abi_encode())).unwrap_err(),
        limits::FLOOR,
        "other router"
    );
    let mut missing = good();
    missing.caveats.remove(FLOOR_AT);
    assert_eq!(read(&missing).unwrap_err(), limits::FLOOR, "no floor");
    let mut two = good();
    two.caveats.push(two.caveats[FLOOR_AT].clone());
    assert_eq!(read(&two).unwrap_err(), limits::FLOOR, "two floors");
    let d = base_delegation(OWNER, AGENT, &[(dai(), U256::from(1u64))], &[usdc()], NOW + 86_400);
    assert_eq!(read(&d).unwrap_err(), limits::FLOOR, "a sold token without a feed");
}

#[test]
fn old_shape_is_refused_on_base_and_kept_elsewhere() {
    let mut d = good();
    d.caveats.truncate(12);
    assert_eq!(read(&d).unwrap_err(), limits::CAP);
    let mut plain = chains::BASE;
    plain.enforcers = None;
    plain.router_code = None;
    assert!(limits::read(&plain, &d, OWNER, AGENT, NOW).is_ok());
    assert_eq!(limits::read(&plain, &good(), OWNER, AGENT, NOW).unwrap_err(), limits::SHAPE);
}

#[test]
fn budgets_must_equal_caps() {
    let l = read(&good()).unwrap();
    let five = U256::from(5_000_000u64);
    let w = U256::from(10u64).pow(U256::from(16));
    assert!(limits::check_budgets(&l, &[(usdc(), five), (weth(), w)]).is_ok());
    assert_eq!(limits::check_budgets(&l, &[(usdc(), five - U256::from(1)), (weth(), w)]).unwrap_err(), limits::BUDGET_NOT_CAP);
    assert_eq!(limits::check_budgets(&l, &[(usdc(), five + U256::from(1)), (weth(), w)]).unwrap_err(), limits::BUDGET_NOT_CAP);
}

#[test]
fn redemption_cap_arithmetic() {
    let cap = U256::from(1_000u64);
    assert_eq!(limits::cap_left(cap, U256::ZERO, cap).unwrap(), cap);
    assert_eq!(limits::cap_left(cap, U256::from(400u64), U256::from(600u64)).unwrap(), U256::from(600u64));
    assert_eq!(limits::cap_left(cap, U256::from(400u64), U256::from(601u64)).unwrap_err(), limits::OVER_CAP);
    assert_eq!(limits::cap_left(cap, U256::MAX, U256::from(1u64)).unwrap_err(), limits::OVER_CAP);
}

#[test]
fn every_base_hop_kind_decodes() {
    for (kind, venue) in [(0u8, 0u8), (0, 1), (1, 0), (1, 1), (2, 0), (3, 0), (4, 0), (4, 1), (4, 2)] {
        let c = abi::swapWithAllowanceCall {
            tokenIn: usdc(),
            amountIn: U256::from(5_000_000u64),
            p: abi::SwapParams {
                tokenOut: weth(),
                minOut: U256::from(1u64),
                recipient: OWNER,
                unwrapNative: false,
                feeBps: U256::from(30),
                hops: vec![abi::Hop { kind, venue, fee: alloy_primitives::aliases::U24::from(100), tokenOut: weth() }],
            },
            deadline: U256::from(NOW + 120),
        };
        let t = Tx { chain_id: 8453, from: Some(OWNER), to: chains::BASE.router, value: U256::ZERO, data: c.abi_encode().into(), gas: None };
        let req = verify::Request { sell: usdc(), amount: U256::from(5_000_000u64), buy: weth(), min_out: None };
        let a = verify::check(&base(), &t, Role::Main { user: OWNER }, Some(&req), NOW).unwrap();
        assert!(matches!(a, Action::Swap(_)), "kind {kind}");
    }
}

struct Anvil {
    child: std::process::Child,
    url: String,
    http: reqwest::Client,
}

impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

impl Anvil {
    async fn start() -> Option<Anvil> {
        let port = std::net::TcpListener::bind("127.0.0.1:0").ok()?.local_addr().ok()?.port();
        let child = std::process::Command::new("anvil")
            .args(["--chain-id", "8453", "--port", &port.to_string(), "--silent", "--base-fee", "10000000"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let a = Anvil { child, url: format!("http://127.0.0.1:{port}"), http: reqwest::Client::builder().no_proxy().build().unwrap() };
        for _ in 0..100 {
            if a.rpc("eth_chainId", json!([])).await.is_some() {
                return Some(a);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        None
    }
    async fn rpc(&self, m: &str, p: Value) -> Option<Value> {
        let r = self.http.post(&self.url).json(&json!({"jsonrpc": "2.0", "id": 1, "method": m, "params": p})).send().await.ok()?;
        let v: Value = r.json().await.ok()?;
        v.get("result").cloned()
    }
    async fn send(&self, tx: Value) -> Value {
        let h = self.rpc("eth_sendTransaction", json!([tx])).await.expect("send");
        // A loaded machine (CI, a VM) can answer before the block is mined.
        for _ in 0..100 {
            let r = self.rpc("eth_getTransactionReceipt", json!([h])).await.expect("receipt");
            if !r.is_null() {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no receipt for {h}")
    }
    async fn set_code(&self, at: Address, code: &str) {
        self.rpc("anvil_setCode", json!([at, format!("0x{}", code.trim().trim_start_matches("0x"))])).await.unwrap();
    }
    async fn feed(&self, at: Address, desc: &str, answer: u64, updated: u64) {
        self.set_code(at, include_str!("fixtures/feed.hex")).await;
        let mut slot1 = [0u8; 32];
        slot1[..desc.len()].copy_from_slice(desc.as_bytes());
        slot1[31] = (desc.len() * 2) as u8;
        self.rpc("anvil_setStorageAt", json!([at, "0x0", B256::from(U256::from(answer))])).await.unwrap();
        self.rpc("anvil_setStorageAt", json!([at, "0x1", B256::from(slot1)])).await.unwrap();
        self.rpc("anvil_setStorageAt", json!([at, "0x2", B256::from(U256::from(updated))])).await.unwrap();
    }
    async fn install_df(&self) {
        for (a, c) in [
            (df::DELEGATION_MANAGER, include_str!("fixtures/df/DelegationManager.hex")),
            (df::STATELESS_DELEGATOR, include_str!("fixtures/df/EIP7702StatelessDeleGator.hex")),
            (df::ALLOWED_TARGETS, include_str!("fixtures/df/AllowedTargetsEnforcer.hex")),
            (df::ALLOWED_METHODS, include_str!("fixtures/df/AllowedMethodsEnforcer.hex")),
            (df::ALLOWED_CALLDATA, include_str!("fixtures/df/AllowedCalldataEnforcer.hex")),
            (df::VALUE_LTE, include_str!("fixtures/df/ValueLteEnforcer.hex")),
            (df::TIMESTAMP, include_str!("fixtures/df/TimestampEnforcer.hex")),
            (df::LIMITED_CALLS, include_str!("fixtures/df/LimitedCallsEnforcer.hex")),
            (df::LOGICAL_OR, include_str!("fixtures/df/LogicalOrWrapperEnforcer.hex")),
        ] {
            self.set_code(a, c).await;
        }
    }
    async fn install_uv(&self) {
        let e = chains::BASE.enforcers.unwrap();
        self.set_code(chains::BASE.router, include_str!("fixtures/uv/UvRouter.hex")).await;
        self.set_code(e.floor, include_str!("fixtures/uv/UvPriceFloorEnforcer.hex")).await;
        self.set_code(e.cap, include_str!("fixtures/uv/UvSpendCapEnforcer.hex")).await;
    }
    /// Writes `UvSpendCapEnforcer.spent[DelegationManager][hash][token]` (storage slot 0).
    async fn set_spent(&self, hash: B256, token: Address, v: U256) {
        let s1 = keccak256([word(df::DELEGATION_MANAGER), uint(0)].concat());
        let s2 = keccak256([hash.to_vec(), s1.to_vec()].concat());
        let s3 = keccak256([word(token), s2.to_vec()].concat());
        self.rpc("anvil_setStorageAt", json!([chains::BASE.enforcers.unwrap().cap, s3, B256::from(v)])).await.unwrap();
    }
}

fn approve_settings(ctx: &Ctx) {
    use alloy_signer::SignerSync;
    let key: alloy_signer_local::PrivateKeySigner = match &ctx.cfg.keystore {
        Some(ks) if true => uvsign::keys::open_keystore(ks, "correct-horse").unwrap(),
        _ => "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80".parse().unwrap(),
    };
    let s = ops::current_settings(ctx);
    let sig = key.sign_message_sync(s.message().as_bytes()).unwrap();
    uvsign::settings::record(&ctx.home, &s, &sig.as_bytes()).unwrap();
    let salt = uvsign::seal::salt(&ctx.home);
    let bound = key.sign_message_sync(uvsign::seal::binding_message(&salt, key.address()).as_bytes()).unwrap();
    let mut keys = vec!["ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80".parse::<alloy_signer_local::PrivateKeySigner>().unwrap()];
    keys.extend(ctx.cfg.keystore.as_ref().and_then(|ks| uvsign::keys::open_keystore(ks, "correct-horse").ok()));
    let was = uvsign::seal::open_key(&ctx.home, "hot-horse-battery").ok().and_then(|(_, a)| a);
    let from_old = match keys.iter().find(|k| Some(k.address()) == was) {
        Some(k) => k.sign_message_sync(uvsign::seal::rebind_message(&salt, k.address(), key.address()).as_bytes()).unwrap().as_bytes().to_vec(),
        None => vec![],
    };
    ops::hot_setup(ctx, "hot-horse-battery", key.address(), 18, salt, &bound.as_bytes(), &from_old).unwrap();
}

fn person(pw: &'static str, seen: Arc<Mutex<Vec<String>>>) -> Arc<dyn Fn(String) + Send + Sync> {
    Arc::new(move |url: String| {
        let seen = seen.clone();
        tokio::spawn(async move {
            let c = reqwest::Client::builder().no_proxy().build().unwrap();
            let r = c.get(&url).send().await.unwrap();
            let cookie = r.headers()["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_string();
            let html = r.text().await.unwrap();
            let i = html.find("name=csrf value=\"").unwrap() + 17;
            let csrf = html[i..i + 64].to_string();
            seen.lock().unwrap().push(html);
            let base = url.split("/c/").next().unwrap().to_string();
            c.post(format!("{base}/approve"))
                .header("cookie", cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(format!("csrf={csrf}&password={pw}"))
                .send()
                .await
                .unwrap();
        });
    })
}

async fn settle(ctx: &Ctx, v: Value) -> Value {
    if v["status"] != "pending" {
        return v;
    }
    let id = v["id"].as_str().unwrap().to_string();
    for _ in 0..1200 {
        let s = ops::confirm_status(ctx, &id);
        if s["status"] != "pending" {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("still pending");
}

fn approve_json(from: Address, token: Address, amount: U256) -> Value {
    json!({"chainId": 8453, "from": from, "to": token, "value": "0", "gas": "70000", "data": Bytes::from(abi::approveCall { spender: chains::BASE.router, amount }.abi_encode())})
}

#[tokio::test]
async fn base_budget_on_anvil_with_deployed_code() {
    let Some(anvil) = Anvil::start().await else {
        eprintln!("anvil not available; skipped");
        return;
    };
    let home = tempfile::tempdir().unwrap().keep();
    let mut cfg = Config { open_browser: false, ..Config::default() };
    cfg.rpc.insert("8453".into(), anvil.url.clone());
    let mut ctx = Ctx::new(cfg, home, false);
    let mut base = chains::BASE;
    base.default_rpc = Box::leak(anvil.url.clone().into_boxed_str());
    ctx.chain_table = Some(vec![base, chains::BSC]);
    let ks = ctx.home.join("keystore.json");
    let user = uvsign::keys::new_keystore(&ks, "correct-horse").unwrap();
    ctx.cfg.keystore = Some(ks);
    ctx.cfg.address = Some(user);
    ctx.cfg.signer = SignerKind::Keystore;
    approve_settings(&ctx);
    let seen = Arc::new(Mutex::new(vec![]));
    ctx.confirm_url_sink = Some(person("correct-horse", seen.clone()));
    let agent = ops::agent_key_new(&ctx, false).unwrap();
    for a in [user, agent] {
        anvil.send(json!({"from": FUNDER, "to": a, "value": format!("{:#x}", U256::from(10u64).pow(U256::from(18)))})).await;
    }
    let r = anvil.send(json!({"from": FUNDER, "data": format!("0x{}", include_str!("fixtures/token.hex").trim().trim_start_matches("0x"))})).await;
    let deployed: Address = r["contractAddress"].as_str().unwrap().parse().unwrap();
    let code = anvil.rpc("eth_getCode", json!([deployed, "latest"])).await.unwrap();
    anvil.set_code(usdc(), code.as_str().unwrap()).await;

    let five = U256::from(5_000_000u64);
    let req = json!({"sellToken": usdc(), "sellAmount": "5000000", "buyToken": weth()});
    let r = ops::sign_and_send(&ctx, &json!({"transaction": approve_json(user, usdc(), five), "request": req})).await;
    assert_eq!(r["code"], "ROUTER_MISMATCH", "{r}");

    let d = base_delegation(user, agent, &[(usdc(), five)], &[weth()], ops::now() + 86_400);
    let built = |amount: U256| {
        json!({
            "delegation": limits::delegation_json(&d),
            "budgetTransactions": [approve_json(user, usdc(), amount)],
            "authorization": {"chainId": 8453, "address": df::STATELESS_DELEGATOR, "nonce": 1},
        })
    };
    let r = ops::sign_limits(&ctx, &json!({"chainId": 8453, "limits": built(U256::from(4_000_000u64))})).await;
    assert_eq!(r["code"], "LIMITS_BUDGET_NOT_CAP", "{r}");
    let r = ops::sign_limits(&ctx, &json!({"chainId": 8453, "limits": {"delegation": limits::delegation_json(&d)}})).await;
    assert_eq!(r["code"], "LIMITS_BUDGET_MISSING", "{r}");
    anvil.install_df().await;
    let r = ops::sign_limits(&ctx, &json!({"chainId": 8453, "limits": built(five)})).await;
    assert_eq!(r["code"], "CONTRACT_MISMATCH", "UvRouter and the enforcers are not there yet: {r}");
    anvil.install_uv().await;
    let r = settle(&ctx, ops::sign_limits(&ctx, &json!({"chainId": 8453, "limits": built(five)})).await).await;
    assert_eq!(r["status"], "approved", "{r}");
    let r = r["result"].clone();
    assert_eq!(r["maxLoss"], limits::MAX_LOSS_ENFORCED);
    let page = seen.lock().unwrap().last().cloned().unwrap();
    assert!(page.contains("Spend cap") && page.contains("5 USDC") && page.contains("left: 5 "), "cap rows on the page");
    assert!(page.contains("Price floor") && page.contains("at least 99% of the input"), "floor row on the page");
    let signed = limits::parse_delegation(&r["delegation"]).unwrap();
    let hash = verify::delegation_hash(&signed);
    assert_eq!(ops::cap_spent(&uvsign::rpc::Rpc::new(reqwest::Client::new(), anvil.url.clone()), &chains::BASE, hash, usdc()).await.unwrap(), U256::ZERO);

    let swap = |amount: u64, min_out: U256| {
        abi::swapWithAllowanceCall {
            tokenIn: usdc(),
            amountIn: U256::from(amount),
            p: abi::SwapParams {
                tokenOut: weth(),
                minOut: min_out,
                recipient: user,
                unwrapNative: false,
                feeBps: U256::from(30),
                hops: vec![abi::Hop { kind: 4, venue: 0, fee: alloy_primitives::aliases::U24::from(100), tokenOut: weth() }],
            },
            deadline: U256::from(ops::now() + 120),
        }
        .abi_encode()
    };
    let redeem = |inner: Vec<u8>| {
        let data = dm::redeemDelegationsCall {
            _permissionContexts: vec![vec![signed.clone()].abi_encode().into()],
            _modes: vec![B256::ZERO],
            _executionCallDatas: vec![[chains::BASE.router.to_vec(), uint(0), inner].concat().into()],
        }
        .abi_encode();
        json!({"chainId": 8453, "from": agent, "to": df::DELEGATION_MANAGER, "value": "0", "gas": "600000", "data": Bytes::from(data)})
    };
    let req = json!({"sellToken": usdc(), "sellAmount": "1000000", "buyToken": weth()});
    let min_out = U256::from(330_000_000_000_000u64); // 1 USDC at 3000 USD/ETH, less 1%
    anvil.set_spent(hash, usdc(), U256::from(4_500_000u64)).await;
    let r = ops::sign_and_send(&ctx, &json!({"transaction": redeem(swap(1_000_000, min_out)), "request": req})).await;
    assert_eq!(r["code"], "OVER_CAP", "{r}");

    anvil.set_spent(hash, usdc(), U256::from(1_000_000u64)).await;
    let t = ops::now();
    anvil.feed(chains::BASE.native_feed.unwrap().address, "ETH / USD", 300_000_000_000, t).await;
    anvil.feed(chains::BASE.feed_of(usdc()).unwrap().address, "USDC / USD", 100_000_000, t).await;
    anvil.feed(chains::BASE.sequencer.unwrap(), "", 0, t - 7200).await;
    let r = ops::sign_and_send(&ctx, &json!({"transaction": redeem(swap(1_000_000, min_out)), "request": req})).await;
    assert_eq!(r["status"], "sent", "{r}");
    let left = r["summary"].as_array().unwrap().iter().find(|row| row[0] == "Cap left").cloned().unwrap();
    assert_eq!(left[1], "4 of 5 USDC (after this swap: 3)", "{left}");
}

#[tokio::test]
async fn live_base_pins_and_spent() {
    let Ok(url) = std::env::var("UVSIGN_BASE_RPC") else {
        eprintln!("UVSIGN_BASE_RPC not set; skipped");
        return;
    };
    let rpc = uvsign::rpc::Rpc::new(reqwest::Client::builder().no_proxy().build().unwrap(), url);
    assert_eq!(rpc.chain_id().await.unwrap(), 8453);
    for (a, name, want) in chains::BASE.df_pins() {
        assert_eq!(keccak256(rpc.code(a).await.unwrap()), want, "{name} at {a}");
    }
    ops::check_df(&rpc, &chains::BASE).await.unwrap();
    ops::check_router(&rpc, &chains::BASE).await.unwrap();
    let spent = ops::cap_spent(&rpc, &chains::BASE, keccak256(b"uvsign live test"), usdc()).await.unwrap();
    assert_eq!(spent, U256::ZERO);
}
