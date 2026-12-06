//! Burners, price floor, confirm flow and budget mode on a local anvil (chain id 8453); skipped without `anvil`.

use alloy_primitives::{address, Address, Bytes, U256};
use alloy_sol_types::SolCall;
use serde_json::{json, Value};
use std::{process::Stdio, time::Duration};
use uvsign::{
    abi,
    chains::{self, NATIVE},
    config::{Config, Ctx},
    keys::HotKey,
    ops::{self, BurnerState},
};

const FUNDER: Address = address!("f39Fd6e51aad88F6F4ce6aB8827279cffFb92266"); // anvil's first dev account (unlocked)
const THIRD: Address = address!("70997970C51812dc3A010C7d01b50e0d17dc79C8"); // anvil's second
const ROUTER: Address = address!("1111111111111111111111111111111111111111");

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

    async fn deploy(&self, code: &str) -> Address {
        let r = self.send(json!({"from": FUNDER, "data": format!("0x{}", code.trim().trim_start_matches("0x"))})).await;
        r["contractAddress"].as_str().unwrap().parse().unwrap()
    }

    async fn token_balance(&self, token: Address, who: Address) -> U256 {
        let v = self.rpc("eth_call", json!([{"to": token, "data": Bytes::from(abi::balanceOfCall { owner: who }.abi_encode())}, "latest"])).await.unwrap();
        U256::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
    }

    async fn balance(&self, who: Address) -> U256 {
        let v = self.rpc("eth_getBalance", json!([who, "latest"])).await.unwrap();
        U256::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
    }

    async fn feed(&self, at: Address, desc: &str, answer: u64) {
        self.rpc("anvil_setCode", json!([at, format!("0x{}", include_str!("fixtures/feed.hex").trim().trim_start_matches("0x"))])).await.unwrap();
        let mut slot1 = [0u8; 32];
        slot1[..desc.len()].copy_from_slice(desc.as_bytes());
        slot1[31] = (desc.len() * 2) as u8;
        self.rpc("anvil_setStorageAt", json!([at, "0x0", alloy_primitives::B256::from(U256::from(answer))])).await.unwrap();
        self.rpc("anvil_setStorageAt", json!([at, "0x1", format!("0x{}", hex(&slot1))])).await.unwrap();
        self.rpc("anvil_setStorageAt", json!([at, "0x2", alloy_primitives::B256::from(U256::from(ops::now()))])).await.unwrap();
    }

    async fn sequencer(&self, up: bool) {
        let at = chains::BASE.sequencer.unwrap();
        self.feed(at, "", if up { 0 } else { 1 }).await;
        self.rpc("anvil_setStorageAt", json!([at, "0x2", alloy_primitives::B256::from(U256::from(ops::now() - 7200))])).await.unwrap();
    }

    async fn install_df(&self) {
        use uvsign::chains::df;
        let code = [
            (df::DELEGATION_MANAGER, include_str!("fixtures/df/DelegationManager.hex")),
            (df::STATELESS_DELEGATOR, include_str!("fixtures/df/EIP7702StatelessDeleGator.hex")),
            (df::ALLOWED_TARGETS, include_str!("fixtures/df/AllowedTargetsEnforcer.hex")),
            (df::ALLOWED_METHODS, include_str!("fixtures/df/AllowedMethodsEnforcer.hex")),
            (df::ALLOWED_CALLDATA, include_str!("fixtures/df/AllowedCalldataEnforcer.hex")),
            (df::VALUE_LTE, include_str!("fixtures/df/ValueLteEnforcer.hex")),
            (df::TIMESTAMP, include_str!("fixtures/df/TimestampEnforcer.hex")),
            (df::LIMITED_CALLS, include_str!("fixtures/df/LimitedCallsEnforcer.hex")),
            (df::LOGICAL_OR, include_str!("fixtures/df/LogicalOrWrapperEnforcer.hex")),
        ];
        for (a, c) in code {
            self.rpc("anvil_setCode", json!([a, c.trim()])).await.unwrap();
        }
    }
}

async fn settle(ctx: &Ctx, v: Value) -> Value {
    if v["status"] != "pending" {
        return v;
    }
    assert!(v.get("confirm_url").is_none() && !v.to_string().contains("127.0.0.1"), "the page address never reaches the agent: {v}");
    let id = v["id"].as_str().unwrap().to_string();
    for _ in 0..600 {
        let s = ops::confirm_status(ctx, &id);
        if s["status"] != "pending" {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("still pending");
}

fn approve_settings(ctx: &Ctx) {
    use alloy_signer::SignerSync;
    let key: alloy_signer_local::PrivateKeySigner = match &ctx.cfg.keystore {
        Some(ks) if ctx.cfg.address != Some(FUNDER) => uvsign::keys::open_keystore(ks, "correct-horse").unwrap(),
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

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ctx(anvil: &Anvil) -> Ctx {
    let home = tempfile::tempdir().unwrap().keep();
    let mut cfg = Config { address: Some(FUNDER), open_browser: false, ..Config::default() };
    cfg.rpc.insert("8453".into(), anvil.url.clone());
    cfg.routers.insert("8453".into(), ROUTER);
    let mut base = chains::BASE;
    base.router = Address::ZERO;
    base.router_code = None;
    base.enforcers = None;
    base.default_rpc = Box::leak(anvil.url.clone().into_boxed_str());
    let mut ctx = Ctx::new(cfg, home, false);
    ctx.chain_table = Some(vec![base, chains::BSC]);
    approve_settings(&ctx);
    ctx
}

fn make_burner(ctx: &Ctx, tokens: Vec<Address>, allow_unpriced: bool) -> Address {
    let dir = ctx.burners_dir();
    let tmp = HotKey::at(&dir, "tmp");
    let a = tmp.create(None).unwrap();
    let fin = HotKey::at(&dir, &format!("{a:#x}"));
    std::fs::rename(&tmp.key, &fin.key).unwrap();
    std::fs::rename(&tmp.pass, &fin.pass).unwrap();
    let st = BurnerState {
        address: a,
        chain_id: 8453,
        funder: FUNDER,
        expires: ops::now() + 3600,
        created: ops::now(),
        tokens,
        allow_unpriced,
        funded: "test".into(),
        closed: false,
        ..Default::default()
    };
    std::fs::write(dir.join(format!("{a:#x}.json")), serde_json::to_string(&st).unwrap()).unwrap();
    a
}

macro_rules! anvil_or_skip {
    () => {
        match Anvil::start().await {
            Some(a) => a,
            None => {
                eprintln!("anvil not available; skipped");
                return;
            }
        }
    };
}

#[tokio::test]
async fn sweep_goes_to_the_funder_only() {
    let anvil = anvil_or_skip!();
    let ctx = ctx(&anvil);
    let token = anvil.deploy(include_str!("fixtures/token.hex")).await;
    let burner = make_burner(&ctx, vec![token], false);
    let start_tokens = anvil.token_balance(token, FUNDER).await;
    let third_before = anvil.balance(THIRD).await;
    anvil
        .send(json!({"from": FUNDER, "to": token, "data": Bytes::from(abi::transferCall { to: burner, amount: U256::from(500_000_000u64) }.abi_encode())}))
        .await;
    anvil.send(json!({"from": FUNDER, "to": burner, "value": format!("{:#x}", U256::from(10u64).pow(U256::from(16)))})).await;
    assert_eq!(anvil.token_balance(token, burner).await, U256::from(500_000_000u64));

    let r = ops::burner_close(&ctx, burner).await.unwrap();
    assert_eq!(r["status"], "closed", "{r}");
    let returned = r["returned"].as_array().unwrap();
    assert_eq!(returned.len(), 2, "the token, then the native coin");
    assert!(returned.iter().all(|x| x["status"] == "returned"), "{r}");
    assert_eq!(returned[1]["token"], json!(NATIVE));
    assert_eq!(anvil.token_balance(token, burner).await, U256::ZERO);
    assert_eq!(anvil.token_balance(token, FUNDER).await, start_tokens);
    let left = anvil.balance(burner).await;
    assert!(left < U256::from(10u64).pow(U256::from(15)), "only dust stays: {left}");
    assert_eq!(anvil.balance(THIRD).await, third_before, "nothing to anyone else");
    let again = ops::sign_and_send(&ctx, &json!({"transaction": {"chainId": 8453, "from": burner, "to": FUNDER, "value": "1", "data": "0x"}})).await;
    assert_eq!(again["status"], "refused");
}

#[tokio::test]
async fn burner_signs_alone_within_its_rules() {
    let anvil = anvil_or_skip!();
    let ctx = ctx(&anvil);
    let burner = make_burner(&ctx, vec![], false);
    anvil.send(json!({"from": FUNDER, "to": burner, "value": format!("{:#x}", U256::from(10u64).pow(U256::from(16)))})).await;
    let r = ops::sign_and_send(&ctx, &json!({"transaction": {"chainId": 8453, "from": burner, "to": FUNDER, "value": "1000", "data": "0x"}})).await;
    assert_eq!(r["status"], "sent", "{r}");
    let r = ops::sign_and_send(&ctx, &json!({"transaction": {"chainId": 8453, "from": burner, "to": THIRD, "value": "1000", "data": "0x"}})).await;
    assert_eq!(r["code"], "TRANSFER", "{r}");
    assert!(r["reason"].as_str().unwrap().starts_with("not signed: "));
    let usdc = chains::BASE.token_by_symbol("USDC").unwrap().address;
    let data = Bytes::from(abi::approveCall { spender: THIRD, amount: U256::from(1u64) }.abi_encode());
    let r = ops::sign_and_send(&ctx, &json!({"transaction": {"chainId": 8453, "from": burner, "to": usdc, "data": data}})).await;
    assert_eq!(r["code"], "SPENDER", "{r}");
}

fn swap(burner: Address, token_in: Address, amount: U256, token_out: Address, min_out: U256) -> Bytes {
    abi::swapWithAllowanceCall {
        tokenIn: token_in,
        amountIn: amount,
        p: abi::SwapParams {
            tokenOut: token_out,
            minOut: min_out,
            recipient: burner,
            unwrapNative: false,
            feeBps: U256::from(10),
            hops: vec![abi::Hop { kind: 1, venue: 0, fee: alloy_primitives::aliases::U24::from(500), tokenOut: token_out }],
        },
        deadline: U256::from(ops::now() + 120),
    }
    .abi_encode()
    .into()
}

#[tokio::test]
async fn price_floor() {
    let anvil = anvil_or_skip!();
    let ctx = ctx(&anvil);
    let weth = chains::BASE.wnative;
    let usdc = chains::BASE.token_by_symbol("USDC").unwrap();
    anvil.sequencer(true).await;
    anvil.feed(chains::BASE.native_feed.unwrap().address, "ETH / USD", 300_000_000_000).await;
    anvil.feed(usdc.feed.unwrap().address, "USDC / USD", 1_00000000).await;
    let burner = make_burner(&ctx, vec![], false);
    let one = U256::from(10u64).pow(U256::from(18));
    let req = |out: Address| json!({"sellToken": weth, "sellAmount": one.to_string(), "buyToken": out});
    let low = swap(burner, weth, one, usdc.address, U256::from(2_000_000_000u64));
    let r = ops::sign_and_send(&ctx, &json!({"transaction": {"chainId": 8453, "from": burner, "to": ROUTER, "data": low}, "request": req(usdc.address)})).await;
    assert_eq!(r["code"], "BELOW_PRICE_FLOOR", "{r}");
    let odd = address!("9999999999999999999999999999999999999999");
    let unpriced = swap(burner, weth, one, odd, U256::from(1u64));
    let r = ops::sign_and_send(&ctx, &json!({"transaction": {"chainId": 8453, "from": burner, "to": ROUTER, "data": unpriced}, "request": req(odd)})).await;
    assert_eq!(r["code"], "UNPRICED", "{r}");
    let fair = swap(burner, weth, one, usdc.address, U256::from(2_980_000_000u64));
    let r =
        ops::sign_and_send(&ctx, &json!({"transaction": {"chainId": 8453, "from": burner, "to": ROUTER, "data": fair}, "request": req(usdc.address)})).await;
    assert_ne!(r["code"], "BELOW_PRICE_FLOOR", "{r}");
    assert_ne!(r["code"], "UNPRICED", "{r}");
    anvil.sequencer(false).await;
    let fair = swap(burner, weth, one, usdc.address, U256::from(2_980_000_000u64));
    let r =
        ops::sign_and_send(&ctx, &json!({"transaction": {"chainId": 8453, "from": burner, "to": ROUTER, "data": fair}, "request": req(usdc.address)})).await;
    assert_eq!(r["code"], "FEED_UNAVAILABLE", "{r}");
}

async fn open_page(url: &str) -> (reqwest::Client, String, String, String) {
    let c = reqwest::Client::builder().no_proxy().build().unwrap();
    let r = c.get(url).send().await.unwrap();
    let cookie = r.headers()["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_string();
    let html = r.text().await.unwrap();
    assert!(html.contains("pinned") || html.contains("You can lose up to"), "{html}");
    let i = html.find("name=csrf value=\"").unwrap() + 17;
    let csrf = html[i..i + 64].to_string();
    let base = url.split("/c/").next().unwrap().to_string();
    (c, cookie, csrf, base)
}

fn person(answers: Vec<Option<&'static str>>) -> std::sync::Arc<dyn Fn(String) + Send + Sync> {
    let left = std::sync::Arc::new(std::sync::Mutex::new(answers));
    std::sync::Arc::new(move |url: String| {
        let answer = left.lock().unwrap().remove(0);
        tokio::spawn(async move {
            let (c, cookie, csrf, base) = open_page(&url).await;
            let (path, body) = match answer {
                Some(pw) => ("approve", format!("csrf={csrf}&password={pw}")),
                None => ("reject", format!("csrf={csrf}")),
            };
            let r = c
                .post(format!("{base}/{path}"))
                .header("cookie", cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(body)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 200);
        });
    })
}

/// Manual: `UVSIGN_E2E_URL_FILE=/path cargo test --test chain wallet_page -- --ignored`, then open the URL in a browser with an EIP-6963 wallet.
#[tokio::test]
#[ignore]
async fn wallet_page_e2e() {
    let anvil = anvil_or_skip!();
    let mut ctx = ctx(&anvil);
    ctx.cfg.signer = uvsign::config::SignerKind::Browser;
    ctx.cfg.address = Some(FUNDER);
    ctx.cfg.confirm_timeout_secs = 180;
    approve_settings(&ctx);
    let file = std::env::var("UVSIGN_E2E_URL_FILE").expect("UVSIGN_E2E_URL_FILE");
    let anvil_url = anvil.url.clone();
    ctx.confirm_url_sink = Some(std::sync::Arc::new(move |u: String| std::fs::write(&file, format!("{u}\n{anvil_url}\n")).unwrap()));
    let token = anvil.deploy(include_str!("fixtures/token.hex")).await;
    let data = Bytes::from(abi::approveCall { spender: ROUTER, amount: U256::from(1_000u64) }.abi_encode());
    let args = json!({"transaction": {"chainId": 8453, "from": FUNDER, "to": token, "data": data}, "request": {"sellToken": token, "sellAmount": "1000", "buyToken": "native"}});
    let r = settle(&ctx, ops::sign_and_send(&ctx, &args).await).await;
    eprintln!("E2E RESULT {r}");
    assert_eq!(r["status"], "approved", "{r}");
    assert_eq!(r["result"]["minedCheck"], "success", "{r}");
}

#[tokio::test]
async fn keystore_signs_after_the_page_approves() {
    let anvil = anvil_or_skip!();
    let mut ctx = ctx(&anvil);
    let ks = ctx.home.join("keystore.json");
    let user = uvsign::keys::new_keystore(&ks, "correct-horse").unwrap();
    ctx.cfg.keystore = Some(ks);
    ctx.cfg.address = Some(user);
    ctx.cfg.signer = uvsign::config::SignerKind::Keystore;
    approve_settings(&ctx);
    ctx.confirm_url_sink = Some(person(vec![Some("wrong-password"), Some("correct-horse"), None]));
    anvil.send(json!({"from": FUNDER, "to": user, "value": format!("{:#x}", U256::from(10u64).pow(U256::from(17)))})).await;
    let token = anvil.deploy(include_str!("fixtures/token.hex")).await;
    let data = Bytes::from(abi::approveCall { spender: ROUTER, amount: U256::from(1_000u64) }.abi_encode());
    let args = json!({"transaction": {"chainId": 8453, "from": user, "to": token, "data": data}, "request": {"sellToken": token, "sellAmount": "1000", "buyToken": "native"}});
    let first = ops::sign_and_send(&ctx, &args).await;
    assert_eq!(first["status"], "pending", "{first}");
    let r = settle(&ctx, first).await;
    assert_eq!(r["status"], "approved", "{r}");
    let rc = anvil.rpc("eth_getTransactionReceipt", json!([r["result"]["txHash"]])).await.unwrap();
    assert_eq!(rc["status"], "0x1");
    assert_eq!(rc["from"].as_str().unwrap().parse::<Address>().unwrap(), user);
    let r = settle(&ctx, ops::sign_and_send(&ctx, &args).await).await;
    assert_eq!(r["status"], "rejected", "{r}");
    assert_eq!(ops::confirm_status(&ctx, "nope")["status"], "unknown");
}

#[tokio::test]
async fn unanswered_page_expires() {
    let anvil = anvil_or_skip!();
    let mut ctx = ctx(&anvil);
    let ks = ctx.home.join("keystore.json");
    let user = uvsign::keys::new_keystore(&ks, "correct-horse").unwrap();
    ctx.cfg.keystore = Some(ks);
    ctx.cfg.address = Some(user);
    ctx.cfg.confirm_timeout_secs = 5;
    approve_settings(&ctx);
    ctx.confirm_url_sink = Some(std::sync::Arc::new(|_| {}));
    let token = anvil.deploy(include_str!("fixtures/token.hex")).await;
    let data = Bytes::from(abi::approveCall { spender: ROUTER, amount: U256::from(1_000u64) }.abi_encode());
    let args = json!({"transaction": {"chainId": 8453, "from": user, "to": token, "data": data}, "request": {"sellToken": token, "sellAmount": "1000", "buyToken": "native"}});
    let r = settle(&ctx, ops::sign_and_send(&ctx, &args).await).await;
    assert_eq!(r["status"], "expired", "{r}");
}

#[tokio::test]
async fn unset_router_refuses_everything_that_needs_it() {
    let anvil = anvil_or_skip!();
    let mut ctx = ctx(&anvil);
    ctx.cfg.routers.clear();
    approve_settings(&ctx);
    let burner = make_burner(&ctx, vec![], false);
    let usdc = chains::BASE.token_by_symbol("USDC").unwrap().address;
    let approve = Bytes::from(abi::approveCall { spender: ROUTER, amount: U256::from(1u64) }.abi_encode());
    let req = json!({"sellToken": usdc, "sellAmount": "1", "buyToken": "native"});
    for from in [FUNDER, burner] {
        let r = ops::sign_and_send(&ctx, &json!({"transaction": {"chainId": 8453, "from": from, "to": usdc, "data": approve}, "request": req})).await;
        assert_eq!(r["code"], "NO_ROUTER", "{r}");
        let r = ops::sign_and_send(&ctx, &json!({"transaction": {"chainId": 8453, "from": from, "to": ROUTER, "data": swap(from, usdc, U256::from(1u64), chains::BASE.wnative, U256::from(1u64))}, "request": req})).await;
        assert_eq!(r["code"], "NO_ROUTER", "{r}");
    }
    let plan = ops::BurnerPlan {
        chain: ctx.chain(8453).unwrap(),
        token: usdc,
        amount: U256::from(1u64),
        gas: U256::ZERO,
        expires: ops::now() + 60,
        allow_unpriced: false,
        password_file: false,
    };
    assert_eq!(ops::burner_new(&ctx, plan).await.unwrap_err().code, "NO_ROUTER");
    let d = delegation(FUNDER, FUNDER, usdc, chains::BASE.wnative);
    let r = ops::sign_limits(&ctx, &json!({"chainId": 8453, "limits": {"delegation": uvsign::limits::delegation_json(&d)}})).await;
    assert!(r["code"] == "NO_ROUTER" || r["code"] == "NO_AGENT_KEY", "{r}");
    ops::agent_key_new(&ctx, false).unwrap();
    let d = delegation(FUNDER, ops::agent_address(&ctx).unwrap(), usdc, chains::BASE.wnative);
    let r = ops::sign_limits(&ctx, &json!({"chainId": 8453, "limits": {"delegation": uvsign::limits::delegation_json(&d)}})).await;
    assert_eq!(r["code"], "NO_ROUTER", "{r}");
}

fn word(a: Address) -> Vec<u8> {
    a.into_word().to_vec()
}

fn uint(n: u64) -> Vec<u8> {
    U256::from(n).to_be_bytes::<32>().to_vec()
}

fn delegation(owner: Address, agent: Address, sell: Address, buy: Address) -> uvsign::abi::dm::Delegation {
    use uvsign::{abi::dm, chains::df};
    let c = |e: Address, t: Vec<u8>| dm::Caveat { enforcer: e, terms: t.into(), args: Bytes::new() };
    let pin = |off: u64, v: Vec<u8>| c(df::ALLOWED_CALLDATA, [uint(off), v].concat());
    let mut ts = [0u8; 32];
    ts[16..].copy_from_slice(&((ops::now() + 86_400) as u128).to_be_bytes());
    dm::Delegation {
        delegate: agent,
        delegator: owner,
        authority: uvsign::verify::ROOT_AUTHORITY,
        caveats: vec![
            c(df::ALLOWED_TARGETS, ROUTER.to_vec()),
            c(df::ALLOWED_METHODS, abi::swapWithAllowanceCall::SELECTOR.to_vec()),
            c(df::VALUE_LTE, uint(0)),
            pin(68, uint(0x80)),
            pin(292, uint(0xc0)),
            pin(324, uint(1)),
            pin(4, word(sell)),
            pin(132, word(buy)),
            pin(196, word(owner)),
            pin(356, [uint(1), uint(0)].concat()),
            c(df::TIMESTAMP, ts.to_vec()),
            c(df::LIMITED_CALLS, uint(20)),
        ],
        salt: U256::from(42),
        signature: Bytes::new(),
    }
}

#[tokio::test]
async fn budget_mode_on_anvil() {
    use alloy_sol_types::SolValue;
    let anvil = anvil_or_skip!();
    let mut ctx = ctx(&anvil);
    let ks = ctx.home.join("keystore.json");
    let user = uvsign::keys::new_keystore(&ks, "correct-horse").unwrap();
    ctx.cfg.keystore = Some(ks);
    ctx.cfg.address = Some(user);
    ctx.cfg.signer = uvsign::config::SignerKind::Keystore;
    approve_settings(&ctx);
    ctx.confirm_url_sink = Some(person(vec![Some("correct-horse"), Some("correct-horse")]));
    let agent = ops::agent_key_new(&ctx, false).unwrap();
    for a in [user, agent] {
        anvil.send(json!({"from": FUNDER, "to": a, "value": format!("{:#x}", U256::from(10u64).pow(U256::from(18)))})).await;
    }
    let token = anvil.deploy(include_str!("fixtures/token.hex")).await;
    let weth = chains::BASE.wnative;
    let d = delegation(user, agent, token, weth);
    price_token(&mut ctx, token);
    anvil.sequencer(true).await;
    anvil.feed(chains::BASE.token_by_symbol("USDC").unwrap().feed.unwrap().address, "USDC / USD", 1_00000000).await;
    let approve = Bytes::from(abi::approveCall { spender: ROUTER, amount: U256::from(5_000u64) }.abi_encode());
    let built = json!({
        "delegation": uvsign::limits::delegation_json(&d),
        "budgetTransactions": [{"chainId": 8453, "from": user, "to": token, "value": "0", "gas": "70000", "data": approve}],
        "authorization": {"chainId": 8453, "address": uvsign::chains::df::STATELESS_DELEGATOR, "nonce": 1},
    });
    let r = ops::sign_limits(&ctx, &json!({"chainId": 8453, "limits": built})).await;
    assert_eq!(r["code"], "CONTRACT_MISMATCH", "{r}");
    anvil.install_df().await;
    let r = settle(&ctx, ops::sign_limits(&ctx, &json!({"chainId": 8453, "limits": built})).await).await;
    assert_eq!(r["status"], "approved", "{r}");
    let r = r["result"].clone();
    assert_eq!(r["status"], "signed", "{r}");
    assert_eq!(r["allowUnpriced"], false);
    let code = anvil.rpc("eth_getCode", json!([user, "latest"])).await.unwrap();
    assert_eq!(code.as_str().unwrap().to_lowercase(), format!("0xef0100{}", hex(uvsign::chains::df::STATELESS_DELEGATOR.as_slice())));
    let signed = uvsign::limits::parse_delegation(&r["delegation"]).unwrap();
    assert_eq!(signed.signature.len(), 65);
    let swap = |to: Address| {
        abi::swapWithAllowanceCall {
            tokenIn: token,
            amountIn: U256::from(1_000u64),
            p: abi::SwapParams {
                tokenOut: weth,
                minOut: U256::from(1u64),
                recipient: to,
                unwrapNative: false,
                feeBps: U256::from(10),
                hops: vec![abi::Hop { kind: 1, venue: 0, fee: alloy_primitives::aliases::U24::from(500), tokenOut: weth }],
            },
            deadline: U256::from(ops::now() + 120),
        }
        .abi_encode()
    };
    let redeem = |inner: Vec<u8>| {
        let data = uvsign::abi::dm::redeemDelegationsCall {
            _permissionContexts: vec![vec![signed.clone()].abi_encode().into()],
            _modes: vec![alloy_primitives::B256::ZERO],
            _executionCallDatas: vec![[ROUTER.to_vec(), uint(0), inner].concat().into()],
        }
        .abi_encode();
        json!({"chainId": 8453, "from": agent, "to": uvsign::chains::df::DELEGATION_MANAGER, "value": "0", "gas": "500000", "data": Bytes::from(data)})
    };
    let req = json!({"sellToken": token, "sellAmount": "1000", "buyToken": weth});
    let r = ops::sign_and_send(&ctx, &json!({"transaction": redeem(swap(user)), "request": req})).await;
    assert_eq!(r["code"], "UNPRICED", "{r}");
    let r = ops::sign_and_send(&ctx, &json!({"transaction": redeem(swap(THIRD)), "request": req})).await;
    assert_eq!(r["code"], "RECIPIENT", "{r}");
    let mut other = signed.clone();
    other.salt = U256::from(43);
    let data = uvsign::abi::dm::redeemDelegationsCall {
        _permissionContexts: vec![vec![other].abi_encode().into()],
        _modes: vec![alloy_primitives::B256::ZERO],
        _executionCallDatas: vec![[ROUTER.to_vec(), uint(0), swap(user)].concat().into()],
    }
    .abi_encode();
    let r = ops::sign_and_send(
        &ctx,
        &json!({"transaction": {"chainId": 8453, "from": agent, "to": uvsign::chains::df::DELEGATION_MANAGER, "data": Bytes::from(data)}, "request": req}),
    )
    .await;
    assert_eq!(r["code"], "DELEGATION", "{r}");

    ops::set_agent_unpriced(&ctx, true).unwrap();
    approve_settings(&ctx);
    let mut d2 = delegation(user, agent, token, weth);
    d2.salt = U256::from(44);
    let budget2 = json!([{"chainId": 8453, "from": user, "to": token, "value": "0", "gas": "70000", "data": Bytes::from(abi::approveCall { spender: ROUTER, amount: U256::from(5_000u64) }.abi_encode())}]);
    let r = settle(
        &ctx,
        ops::sign_limits(&ctx, &json!({"chainId": 8453, "limits": {"delegation": uvsign::limits::delegation_json(&d2), "budgetTransactions": budget2}})).await,
    )
    .await;
    assert_eq!(r["result"]["allowUnpriced"], true, "{r}");
    let signed2 = uvsign::limits::parse_delegation(&r["result"]["delegation"]).unwrap();
    let data = uvsign::abi::dm::redeemDelegationsCall {
        _permissionContexts: vec![vec![signed2].abi_encode().into()],
        _modes: vec![alloy_primitives::B256::ZERO],
        _executionCallDatas: vec![[ROUTER.to_vec(), uint(0), swap(user)].concat().into()],
    }
    .abi_encode();
    let r = ops::sign_and_send(&ctx, &json!({"transaction": {"chainId": 8453, "from": agent, "to": uvsign::chains::df::DELEGATION_MANAGER, "value": "0", "gas": "500000", "data": Bytes::from(data)}, "request": req})).await;
    assert_eq!(r["status"], "sent", "{r}");
    assert!(r["checks"].as_array().unwrap().iter().any(|c| c == "Delegation Framework contracts are the verified code"));
    let mut rc = Value::Null;
    for _ in 0..50 {
        rc = anvil.rpc("eth_getTransactionReceipt", json!([r["txHash"]])).await.unwrap();
        if !rc.is_null() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let txv = anvil.rpc("eth_getTransactionByHash", json!([r["txHash"]])).await;
    assert_eq!(rc["status"], "0x1", "the real DelegationManager accepted the redemption: {rc} {txv:?}");
    assert!(!rc["logs"].as_array().unwrap().is_empty(), "RedeemedDelegation was emitted");
}

#[tokio::test]
async fn burner_lifecycle() {
    let anvil = anvil_or_skip!();
    let mut ctx = ctx(&anvil);
    let ks = ctx.home.join("keystore.json");
    let user = uvsign::keys::new_keystore(&ks, "correct-horse").unwrap();
    ctx.cfg.keystore = Some(ks);
    ctx.cfg.address = Some(user);
    ctx.cfg.signer = uvsign::config::SignerKind::Keystore;
    approve_settings(&ctx);
    ctx.confirm_url_sink = Some(person(vec![None, Some("correct-horse")]));
    anvil.send(json!({"from": FUNDER, "to": user, "value": format!("{:#x}", U256::from(10u64).pow(U256::from(18)))})).await;
    let token = anvil.deploy(include_str!("fixtures/token.hex")).await;
    anvil
        .send(json!({"from": FUNDER, "to": token, "data": Bytes::from(abi::transferCall { to: user, amount: U256::from(100_000_000u64) }.abi_encode())}))
        .await;
    let plan = || ops::BurnerPlan {
        chain: ctx.chain(8453).unwrap(),
        token,
        amount: U256::from(50_000_000u64),
        gas: U256::from(10u64).pow(U256::from(15)),
        expires: ops::now() + 3600,
        allow_unpriced: false,
        password_file: false,
    };
    let r = ops::burner_new(&ctx, plan()).await;
    assert_eq!(r.unwrap_err().code, "REJECTED");
    assert!(ops::burners(&ctx).is_empty());
    assert_eq!(std::fs::read_dir(ctx.burners_dir()).map(|d| d.count()).unwrap_or(0), 0, "key files removed");
    let r = ops::burner_new(&ctx, plan()).await.unwrap();
    assert_eq!(r["status"], "funded", "{r}");
    let b: Address = r["burner"].as_str().unwrap().parse().unwrap();
    assert_eq!(anvil.token_balance(token, b).await, U256::from(50_000_000u64));
    assert_eq!(anvil.balance(b).await, U256::from(10u64).pow(U256::from(15)));
    let list = ops::burners(&ctx);
    assert_eq!((list.len(), list[0].funder, list[0].tokens.clone()), (1, user, vec![token]));
    let r = ops::burner_close(&ctx, b).await.unwrap();
    assert_eq!(r["status"], "closed", "{r}");
    assert_eq!(anvil.token_balance(token, b).await, U256::ZERO);
    assert_eq!(anvil.token_balance(token, user).await, U256::from(100_000_000u64));
}

fn price_token(ctx: &mut Ctx, token: Address) {
    let feed = chains::BASE.token_by_symbol("USDC").unwrap().feed;
    let mut tokens = chains::BASE.tokens.to_vec();
    tokens.push(chains::Token { address: token, symbol: "TEST", decimals: 18, feed });
    for c in ctx.chain_table.as_mut().unwrap().iter_mut().filter(|c| c.id == 8453) {
        c.tokens = Box::leak(tokens.clone().into_boxed_slice());
        c.native_feed = None;
    }
}
