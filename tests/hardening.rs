//! A program running as the user: hot keys without password files, the signed settings approval,
//! and Chainlink read from two RPCs. Chain tests need anvil and are skipped without it.

use alloy_primitives::{address, aliases::U24, Address, Bytes, B256, U256};
use alloy_signer::SignerSync;
use alloy_sol_types::SolCall;
use serde_json::{json, Value};
use std::{
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};
use uvsign::{
    abi, chains,
    config::{Config, Ctx, SignerKind},
    keys::{HotKey, KeyError},
    ops::{self, BurnerState},
    price::{self, Priced, Who},
    rpc::Rpc,
    settings::{self, Settings},
    verify::{self, Action, Request, Role, Tx},
};

const FUNDER: Address = address!("f39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
const FUNDER_KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const ROUTER: Address = address!("1111111111111111111111111111111111111111");
const HOT: &str = "hot-horse-battery";
const ATTACKER: Address = address!("a77ac4e7a77ac4e7a77ac4e7a77ac4e7a77ac4e7");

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
    async fn start(extra: &[&str]) -> Option<Anvil> {
        let port = std::net::TcpListener::bind("127.0.0.1:0").ok()?.local_addr().ok()?.port();
        let mut args = vec!["--port".to_string(), port.to_string(), "--silent".into(), "--base-fee".into(), "10000000".into()];
        if !extra.contains(&"--chain-id") {
            args.extend(["--chain-id".into(), "8453".into()]);
        }
        args.extend(extra.iter().map(|s| s.to_string()));
        let child = std::process::Command::new("anvil").args(&args).stdout(Stdio::null()).stderr(Stdio::null()).spawn().ok()?;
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
    async fn nonce(&self, who: Address) -> u64 {
        let v = self.rpc("eth_getTransactionCount", json!([who, "latest"])).await.unwrap();
        u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
    }
    async fn feed(&self, at: Address, desc: &str, answer: u64, updated: u64) {
        self.rpc("anvil_setCode", json!([at, format!("0x{}", include_str!("fixtures/feed.hex").trim().trim_start_matches("0x"))])).await.unwrap();
        let mut slot1 = [0u8; 32];
        slot1[..desc.len()].copy_from_slice(desc.as_bytes());
        slot1[31] = (desc.len() * 2) as u8;
        let hex: String = slot1.iter().map(|x| format!("{x:02x}")).collect();
        self.rpc("anvil_setStorageAt", json!([at, "0x0", B256::from(U256::from(answer))])).await.unwrap();
        self.rpc("anvil_setStorageAt", json!([at, "0x1", format!("0x{hex}")])).await.unwrap();
        self.rpc("anvil_setStorageAt", json!([at, "0x2", B256::from(U256::from(updated))])).await.unwrap();
    }
    /// Sequencer up, ETH at `eth` (8 decimals), USDC at 1.
    async fn prices(&self, eth: u64) {
        let t = ops::now();
        self.feed(chains::BASE.sequencer.unwrap(), "", 0, t - 7200).await;
        self.feed(chains::BASE.native_feed.unwrap().address, "ETH / USD", eth, t).await;
        self.feed(usdc().feed.unwrap().address, "USDC / USD", 100_000_000, t).await;
    }
}

macro_rules! anvil_or_skip {
    ($($a:expr),*) => {
        match Anvil::start(&[$($a),*]).await {
            Some(a) => a,
            None => {
                eprintln!("anvil not available; skipped");
                return;
            }
        }
    };
}

fn usdc() -> &'static chains::Token {
    chains::BASE.token_by_symbol("USDC").unwrap()
}

fn rpc(url: &str) -> Rpc {
    Rpc::new(reqwest::Client::builder().no_proxy().build().unwrap(), url.to_string())
}

/// The config names `user_rpc`; uvsign's built-in RPC is `builtin`.
fn ctx_for(user_rpc: &str, builtin: &str) -> Ctx {
    let home = tempfile::tempdir().unwrap().keep();
    let mut cfg = Config { address: Some(FUNDER), open_browser: false, ..Config::default() };
    cfg.rpc.insert("8453".into(), user_rpc.to_string());
    cfg.routers.insert("8453".into(), ROUTER);
    let mut b = chains::BASE;
    b.router = Address::ZERO;
    b.router_code = None;
    b.enforcers = None;
    b.default_rpc = Box::leak(builtin.to_string().into_boxed_str());
    let mut ctx = Ctx::new(cfg, home, false);
    ctx.chain_table = Some(vec![b, chains::BSC]);
    ctx
}

fn main_key(ctx: &Ctx) -> alloy_signer_local::PrivateKeySigner {
    match &ctx.cfg.keystore {
        Some(ks) => uvsign::keys::open_keystore(ks, "correct-horse").unwrap(),
        None => FUNDER_KEY.parse().unwrap(),
    }
}

fn approve_settings(ctx: &Ctx) {
    let key = main_key(ctx);
    let s = ops::current_settings(ctx);
    let sig = key.sign_message_sync(s.message().as_bytes()).unwrap();
    settings::record(&ctx.home, &s, &sig.as_bytes()).unwrap();
}

fn with_keystore(ctx: &mut Ctx) -> Address {
    let ks = ctx.home.join("keystore.json");
    let user = uvsign::keys::new_keystore(&ks, "correct-horse").unwrap();
    ctx.cfg.keystore = Some(ks);
    ctx.cfg.address = Some(user);
    ctx.cfg.signer = SignerKind::Keystore;
    user
}

/// The hot-key password set up and bound to the main address, then locked again.
fn bind(ctx: &Ctx) -> uvsign::seal::Unlocked {
    let key = main_key(ctx);
    let salt = uvsign::seal::salt(&ctx.home);
    let bound = key.sign_message_sync(uvsign::seal::binding_message(&salt, key.address()).as_bytes()).unwrap();
    ops::hot_setup(ctx, HOT, key.address(), 18, salt, &bound.as_bytes(), &[]).unwrap();
    ctx.hot.lock().unwrap().take().unwrap()
}

/// A burner paying back to the main address: under the hot-key password (record sealed), or
/// with a password file.
fn burner(ctx: &Ctx, password: Option<&str>, expires: u64) -> Address {
    let dir = ctx.burners_dir();
    let tmp = HotKey::at(&dir, "tmp");
    let a = tmp.create_with(password, 10).unwrap();
    tmp.rename_to(&HotKey::at(&dir, &format!("{a:#x}"))).unwrap();
    let mut st =
        BurnerState { address: a, chain_id: 8453, funder: ctx.user().unwrap(), expires, created: ops::now(), funded: "test".into(), ..Default::default() };
    if password.is_some() {
        st.seal_with(&bind(ctx).key);
    }
    write_burner(ctx, &st);
    a
}

fn write_burner(ctx: &Ctx, st: &BurnerState) {
    std::fs::write(ctx.burners_dir().join(format!("{:#x}.json", st.address)), serde_json::to_string(st).unwrap()).unwrap();
}

fn edit_burner(ctx: &Ctx, a: Address, f: impl FnOnce(&mut BurnerState)) {
    let p = ctx.burners_dir().join(format!("{a:#x}.json"));
    let mut st: BurnerState = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    f(&mut st);
    std::fs::write(&p, serde_json::to_string(&st).unwrap()).unwrap();
}

/// Answers each page in turn (a password, or None to reject) and keeps its HTML.
fn person(answers: Vec<Option<&'static str>>, seen: Arc<Mutex<Vec<String>>>) -> Arc<dyn Fn(String) + Send + Sync> {
    let left = Arc::new(Mutex::new(answers));
    Arc::new(move |url: String| {
        let answer = left.lock().unwrap().remove(0);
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
            let (path, body) = match answer {
                Some(pw) => ("approve", format!("csrf={csrf}&password={pw}")),
                None => ("reject", format!("csrf={csrf}")),
            };
            c.post(format!("{base}/{path}"))
                .header("cookie", cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(body)
                .send()
                .await
                .unwrap();
        });
    })
}

fn no_page() -> Arc<dyn Fn(String) + Send + Sync> {
    Arc::new(|_| panic!("no page may open here"))
}

async fn settle(ctx: &Ctx, v: Value) -> Value {
    if v["status"] != "pending" {
        return v;
    }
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

fn approve_args(from: Address, token: Address, amount: u64) -> Value {
    let data = Bytes::from(abi::approveCall { spender: ROUTER, amount: U256::from(amount) }.abi_encode());
    json!({"transaction": {"chainId": 8453, "from": from, "to": token, "value": "0", "gas": "70000", "data": data}, "request": {"sellToken": token, "sellAmount": amount.to_string(), "buyToken": "native"}})
}

fn weth_for_usdc(recipient: Address, min_out: u64) -> Bytes {
    abi::swapWithAllowanceCall {
        tokenIn: chains::BASE.wnative,
        amountIn: U256::from(10u64).pow(U256::from(18)),
        p: abi::SwapParams {
            tokenOut: usdc().address,
            minOut: U256::from(min_out),
            recipient,
            unwrapNative: false,
            feeBps: U256::from(10),
            hops: vec![abi::Hop { kind: 1, venue: 0, fee: U24::from(500), tokenOut: usdc().address }],
        },
        deadline: U256::from(ops::now() + 120),
    }
    .abi_encode()
    .into()
}

fn sell_one_weth(min_out: u64) -> verify::Swap {
    let user = address!("2222222222222222222222222222222222222222");
    let tx = Tx { chain_id: 8453, from: Some(user), to: chains::BASE.router, value: U256::ZERO, data: weth_for_usdc(user, min_out), gas: Some(900_000) };
    let req = Request { sell: chains::BASE.wnative, amount: U256::from(10u64).pow(U256::from(18)), buy: usdc().address, min_out: None };
    match verify::check(&chains::BASE, &tx, Role::Main { user }, Some(&req), ops::now()).unwrap() {
        Action::Swap(s) => s,
        _ => panic!(),
    }
}

#[test]
fn new_hot_keys_have_no_password_file() {
    let dir = tempfile::tempdir().unwrap();
    let k = HotKey::at(dir.path(), "k");
    let a = k.create(Some(HOT)).unwrap();
    assert!(!k.pass.exists());
    assert_eq!(k.open(None).unwrap_err(), KeyError::Locked);
    assert_eq!(k.open(Some("wrong-horse")).unwrap_err(), KeyError::WrongPassword);
    assert_eq!(k.open(Some(HOT)).unwrap().address(), a);
    assert_eq!(k.lock(HOT).unwrap_err(), KeyError::Locked, "nothing to migrate");
    let ks: Value = serde_json::from_str(&std::fs::read_to_string(&k.key).unwrap()).unwrap();
    assert_eq!((ks["crypto"]["kdf"].as_str(), ks["crypto"]["kdfparams"]["n"].as_u64()), (Some("scrypt"), Some(1 << uvsign::keys::HOT_LOG_N)));
    const { assert!(uvsign::keys::HOT_LOG_N >= 18) };
}

#[test]
fn lock_recovers_when_the_password_file_outlived_the_new_key() {
    let dir = tempfile::tempdir().unwrap();
    let k = HotKey::at(dir.path(), "k");
    let a = k.create_with(None, 10).unwrap();
    let pass = std::fs::read(&k.pass).unwrap();
    k.lock(HOT).unwrap();
    std::fs::write(&k.pass, pass).unwrap();
    assert_eq!(k.lock(HOT).unwrap(), a);
    assert!(!k.pass.exists());
}

#[test]
fn lock_moves_a_password_file_key_to_the_hot_password() {
    let dir = tempfile::tempdir().unwrap();
    let k = HotKey::at(dir.path(), "k");
    let a = k.create(None).unwrap();
    assert!(k.pass.exists());
    assert_eq!(k.open(None).unwrap().address(), a);
    assert_eq!(k.lock(HOT).unwrap(), a);
    assert!(!k.pass.exists());
    assert_eq!(k.open(None).unwrap_err(), KeyError::Locked);
    assert_eq!(k.open(Some(HOT)).unwrap().address(), a);
    let left: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    assert_eq!(left, vec!["k.key.json".to_string()]);
}

#[test]
fn new_hot_keys_need_the_password_or_an_explicit_file() {
    let ctx = ctx_for("http://127.0.0.1:9", "http://127.0.0.1:9");
    assert_eq!(ops::agent_key_new(&ctx, false).unwrap_err().code, "HOT_KEY_LOCKED");
    assert!(!ops::agent_key(&ctx).exists() && !ops::agent_key(&ctx).pass.exists());

    let a = ops::agent_key_new(&ctx, true).unwrap();
    burner(&ctx, None, ops::now() + 60);
    assert_eq!(ops::pass_files(&ctx), 2);
    let locked = ops::lock_hot_keys(&ctx, HOT);
    assert_eq!(locked.len(), 2);
    assert!(locked.iter().all(|(_, r)| r.is_ok()));
    assert_eq!(ops::pass_files(&ctx), 0);
    assert_eq!(ops::agent_key(&ctx).open(Some(HOT)).unwrap().address(), a);

    bind(&ctx);
    ops::hot_unlock(&ctx, HOT).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut other = ctx.clone();
    other.home = dir.path().to_path_buf();
    ops::agent_key_new(&other, false).unwrap();
    assert!(!ops::agent_key(&other).pass.exists());
    assert!(ops::agent_key(&other).open(Some(HOT)).is_ok());
}

#[tokio::test]
async fn locked_burner_is_unlocked_once_on_the_page() {
    let anvil = anvil_or_skip!();
    let mut ctx = ctx_for(&anvil.url, &anvil.url);
    approve_settings(&ctx);
    let b = burner(&ctx, Some(HOT), ops::now() + 3600);
    anvil.send(json!({"from": FUNDER, "to": b, "value": format!("{:#x}", U256::from(10u64).pow(U256::from(17)))})).await;
    let token = anvil.deploy(include_str!("fixtures/token.hex")).await;
    let pages = Arc::new(Mutex::new(vec![]));
    ctx.confirm_url_sink = Some(person(vec![Some("wrong-horse"), Some(HOT)], pages.clone()));

    let r = settle(&ctx, ops::sign_and_send(&ctx, &approve_args(b, token, 1)).await).await;
    assert_eq!(r["status"], "approved", "{r}");
    let seen = pages.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|h| h.contains("Unlock hot keys") && h.contains("Hot-key password")), "{}", seen[0]);
    assert!(seen[1].contains("The password was wrong"));
    assert_eq!(anvil.nonce(b).await, 1);

    let r = ops::sign_and_send(&ctx, &approve_args(b, token, 2)).await;
    assert_eq!(r["status"], "sent", "unlocked for the rest of the run: {r}");
    assert_eq!(pages.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn rejected_unlock_signs_nothing() {
    let anvil = anvil_or_skip!();
    let mut ctx = ctx_for(&anvil.url, &anvil.url);
    approve_settings(&ctx);
    let b = burner(&ctx, Some(HOT), ops::now() + 3600);
    let token = anvil.deploy(include_str!("fixtures/token.hex")).await;
    let pages = Arc::new(Mutex::new(vec![]));
    ctx.confirm_url_sink = Some(person(vec![None], pages.clone()));
    let r = settle(&ctx, ops::sign_and_send(&ctx, &approve_args(b, token, 1)).await).await;
    assert_eq!(r["status"], "rejected", "{r}");
    assert!(ctx.hot.lock().unwrap().is_none());
    assert_eq!(anvil.nonce(b).await, 0);
}

#[tokio::test]
async fn background_sweep_never_asks() {
    let anvil = anvil_or_skip!();
    let mut ctx = ctx_for(&anvil.url, &anvil.url);
    ctx.confirm_url_sink = Some(no_page());
    approve_settings(&ctx);
    burner(&ctx, Some(HOT), ops::now() - 1);
    let out = ops::close_expired(&ctx).await;
    assert_eq!(out.len(), 1);
    assert_eq!(out[0]["code"], "HOT_KEY_LOCKED", "{out:?}");

    ctx.cfg.rpc.insert("56".into(), "http://127.0.0.1:9".into());
    let out = ops::close_expired(&ctx).await;
    assert_eq!(out[0]["code"], "SETTINGS_NOT_APPROVED", "{out:?}");
}

#[tokio::test]
async fn changed_rpc_must_be_approved_and_the_page_shows_it() {
    let anvil = anvil_or_skip!();
    let other = anvil_or_skip!();
    let mut ctx = ctx_for(&anvil.url, &anvil.url);
    let user = with_keystore(&mut ctx);
    approve_settings(&ctx);
    anvil.send(json!({"from": FUNDER, "to": user, "value": format!("{:#x}", U256::from(10u64).pow(U256::from(17)))})).await;
    let token = anvil.deploy(include_str!("fixtures/token.hex")).await;

    ctx.cfg.rpc.insert("56".into(), other.url.clone());
    let pages = Arc::new(Mutex::new(vec![]));
    ctx.confirm_url_sink = Some(person(vec![None], pages.clone()));
    let r = settle(&ctx, ops::sign_and_send(&ctx, &approve_args(user, token, 1)).await).await;
    assert_eq!((r["status"].as_str(), r["code"].as_str()), (Some("failed"), Some("SETTINGS_NOT_APPROVED")), "{r}");
    let html = pages.lock().unwrap()[0].clone();
    assert!(html.contains("Approve uvsign settings") && html.contains("CHANGED"), "{html}");
    assert!(html.contains("RPC, chain 56") && html.contains(&other.url), "{html}");
    assert!(!html.contains("RPC, chain 8453"), "only the change is listed: {html}");
    assert_eq!(anvil.nonce(user).await, 0);

    pages.lock().unwrap().clear();
    ctx.confirm_url_sink = Some(person(vec![Some("correct-horse"), Some("correct-horse"), Some("correct-horse")], pages.clone()));
    let r = settle(&ctx, ops::sign_and_send(&ctx, &approve_args(user, token, 1)).await).await;
    assert_eq!(r["status"], "approved", "{r}");
    assert!(matches!(settings::status(&ctx.home, &ops::current_settings(&ctx)), settings::Status::Approved));
    let r = settle(&ctx, ops::sign_and_send(&ctx, &approve_args(user, token, 2)).await).await;
    assert_eq!(r["status"], "approved", "{r}");
    let seen = pages.lock().unwrap().clone();
    assert_eq!(seen.len(), 3, "the settings page only once");
    assert!(seen[0].contains("Approve uvsign settings") && !seen[1].contains("Approve uvsign settings"));
    assert_eq!(anvil.nonce(user).await, 2);
}

#[tokio::test]
async fn rewritten_approval_file_and_hot_keys_still_ask() {
    let anvil = anvil_or_skip!();
    let mut ctx = ctx_for(&anvil.url, &anvil.url);
    with_keystore(&mut ctx);
    approve_settings(&ctx);
    let b = burner(&ctx, None, ops::now() + 3600);
    let token = anvil.deploy(include_str!("fixtures/token.hex")).await;

    ctx.cfg.unpriced_max_usd = 1e9;
    let p = ctx.home.join(settings::FILE);
    let mut rec: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    rec["settings"] = serde_json::to_value(ops::current_settings(&ctx)).unwrap();
    std::fs::write(&p, rec.to_string()).unwrap();
    assert!(matches!(settings::status(&ctx.home, &ops::current_settings(&ctx)), settings::Status::Unapproved));

    let pages = Arc::new(Mutex::new(vec![]));
    ctx.confirm_url_sink = Some(person(vec![None], pages.clone()));
    let r = settle(&ctx, ops::sign_and_send(&ctx, &approve_args(b, token, 1)).await).await;
    assert_eq!(r["code"], "SETTINGS_NOT_APPROVED", "a burner does not sign either: {r}");
    let html = pages.lock().unwrap()[0].clone();
    assert!(html.contains("has not approved these uvsign settings") && html.contains("$1000000000"), "{html}");
    assert_eq!(anvil.nonce(b).await, 0);
}

#[test]
fn settings_cover_the_agent_flag_and_the_address() {
    let ctx = ctx_for("http://127.0.0.1:9", "http://127.0.0.1:9");
    approve_settings(&ctx);
    assert!(ops::settings_approved(&ctx));
    ops::set_agent_unpriced(&ctx, true).unwrap();
    assert!(!ops::settings_approved(&ctx), "touching allow-unpriced needs an approval");
    ops::set_agent_unpriced(&ctx, false).unwrap();
    assert!(ops::settings_approved(&ctx));
    let mut moved = ctx.clone();
    moved.cfg.address = Some(ROUTER);
    assert!(matches!(settings::status(&moved.home, &ops::current_settings(&moved)), settings::Status::Unapproved));
    let d = Settings::diff(&ops::current_settings(&ctx), &ops::current_settings(&moved));
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].0, "Your address");
}

#[tokio::test]
async fn rpc_must_be_on_the_chain_and_up_to_date() {
    let good = anvil_or_skip!();
    let wrong = anvil_or_skip!("--chain-id", "1");
    let old = (ops::now() - 3600).to_string();
    let stale = anvil_or_skip!("--timestamp", &old);
    assert_eq!(ops::check_rpc(&rpc(&good.url), &chains::BASE).await, Ok(()));
    assert_eq!(ops::check_rpc(&rpc(&wrong.url), &chains::BASE).await.unwrap_err().code, "RPC_WRONG_CHAIN");
    assert_eq!(ops::check_rpc(&rpc(&stale.url), &chains::BASE).await.unwrap_err().code, "RPC_STALE");
}

#[tokio::test]
async fn chainlink_is_read_from_both_rpcs() {
    let user = anvil_or_skip!();
    let builtin = anvil_or_skip!();
    let (u, b) = (rpc(&user.url), rpc(&builtin.url));
    let t = ops::now();
    let base = chains::BASE;
    let fair = sell_one_weth(2_970_000_000);
    user.prices(300_000_000_000).await;

    builtin.prices(300_000_000_000).await;
    assert!(matches!(price::check(&u, Some(&b), &base, &fair, 100, t).await, Ok(Priced::Floor(_))));

    builtin.prices(310_000_000_000).await;
    assert_eq!(price::check(&u, Some(&b), &base, &fair, 100, t).await.unwrap_err(), price::SOURCES_DISAGREE);
    let hot = Who::Hot { max_usd: 25.0, unpriced: Some(price::UNPRICED) };
    assert_eq!(price::assess(&u, Some(&b), &base, &fair, 100, &hot, t).await.unwrap_err(), price::SOURCES_DISAGREE);

    builtin.prices(301_000_000_000).await;
    assert_eq!(price::check(&u, Some(&b), &base, &fair, 100, t).await.unwrap_err(), price::BELOW_FLOOR, "the floor uses the higher of the two ETH prices");
    assert!(matches!(price::check(&u, None, &base, &fair, 100, t).await, Ok(Priced::Floor(_))));

    let down = rpc("http://127.0.0.1:9");
    assert_eq!(price::check(&u, Some(&down), &base, &fair, 100, t).await, Ok(Priced::Unavailable));
    assert_eq!(price::assess(&u, Some(&down), &base, &fair, 100, &hot, t).await.unwrap_err(), price::FEED_UNAVAILABLE);

    let other_chain = anvil_or_skip!("--chain-id", "1");
    other_chain.prices(300_000_000_000).await;
    assert_eq!(price::check(&u, Some(&rpc(&other_chain.url)), &base, &fair, 100, t).await, Ok(Priced::Unavailable));
}

#[tokio::test]
async fn lying_rpc_cannot_make_a_bad_swap_look_fair() {
    let liar = anvil_or_skip!();
    let honest = anvil_or_skip!();
    liar.prices(330_000_000_000).await;
    honest.prices(300_000_000_000).await;
    let mut ctx = ctx_for(&liar.url, &honest.url);
    ctx.confirm_url_sink = Some(no_page());
    approve_settings(&ctx);
    let b = burner(&ctx, None, ops::now() + 3600);
    let weth = chains::BASE.wnative;
    let req = json!({"sellToken": weth, "sellAmount": U256::from(10u64).pow(U256::from(18)).to_string(), "buyToken": usdc().address});
    let args = json!({"transaction": {"chainId": 8453, "from": b, "to": ROUTER, "data": weth_for_usdc(b, 3_267_000_000)}, "request": req});
    let r = ops::sign_and_send(&ctx, &args).await;
    assert_eq!(r["code"], "PRICE_SOURCES_DISAGREE", "{r}");

    let mut single = ctx.clone();
    single.chain_table.as_mut().unwrap()[0].default_rpc = Box::leak(liar.url.clone().into_boxed_str());
    let r = ops::sign_and_send(&single, &args).await;
    assert_ne!(r["code"], "PRICE_SOURCES_DISAGREE", "with one source the lie is not seen: {r}");
}

async fn balance(anvil: &Anvil, who: Address) -> U256 {
    let v = anvil.rpc("eth_getBalance", json!([who, "latest"])).await.unwrap();
    U256::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

async fn fund(anvil: &Anvil, who: Address) {
    anvil.send(json!({"from": FUNDER, "to": who, "value": format!("{:#x}", U256::from(10u64).pow(U256::from(18)))})).await;
}

#[tokio::test]
async fn rewritten_burner_records_are_refused() {
    let anvil = anvil_or_skip!();
    let mut ctx = ctx_for(&anvil.url, &anvil.url);
    ctx.confirm_url_sink = Some(no_page());
    approve_settings(&ctx);
    let b = burner(&ctx, Some(HOT), ops::now() + 3600);
    fund(&anvil, b).await;
    let token = anvil.deploy(include_str!("fixtures/token.hex")).await;
    ops::hot_unlock(&ctx, HOT).unwrap();

    edit_burner(&ctx, b, |st| st.funder = ATTACKER);
    assert_eq!(ops::burner_close(&ctx, b).await.unwrap_err().code, "BURNER_FUNDER");
    assert_eq!(ops::sign_and_send(&ctx, &approve_args(b, token, 1)).await["code"], "BURNER_FUNDER");
    edit_burner(&ctx, b, |st| st.funder = FUNDER);

    for edit in [|st: &mut BurnerState| st.allow_unpriced = true, |st: &mut BurnerState| st.expires += 86_400, |st: &mut BurnerState| st.seal = None] {
        let before: BurnerState = serde_json::from_str(&std::fs::read_to_string(ctx.burners_dir().join(format!("{b:#x}.json"))).unwrap()).unwrap();
        edit_burner(&ctx, b, edit);
        let r = ops::sign_and_send(&ctx, &approve_args(b, token, 1)).await;
        assert_eq!(r["code"], "HOT_STATE_TAMPERED", "{r}");
        write_burner(&ctx, &before);
    }
    assert_eq!(anvil.nonce(b).await, 0);

    edit_burner(&ctx, b, |st| st.expires = 1);
    let out = ops::close_expired(&ctx).await;
    assert_eq!(out[0]["status"], "closed", "a broken seal still lets the funds go home: {out:?}");
    assert!(balance(&anvil, ATTACKER).await.is_zero());
}

#[tokio::test]
async fn agent_key_relabelled_as_a_burner_only_pays_the_main_address() {
    let anvil = anvil_or_skip!();
    let mut ctx = ctx_for(&anvil.url, &anvil.url);
    ctx.confirm_url_sink = Some(no_page());
    approve_settings(&ctx);
    let b = burner(&ctx, Some(HOT), ops::now() + 3600);
    ops::hot_unlock(&ctx, HOT).unwrap();
    let agent = ops::agent_key_new(&ctx, false).unwrap();
    fund(&anvil, agent).await;
    let token = anvil.deploy(include_str!("fixtures/token.hex")).await;

    std::fs::copy(ops::agent_key(&ctx).key, ctx.burners_dir().join(format!("{agent:#x}.key.json"))).unwrap();
    let real: BurnerState = serde_json::from_str(&std::fs::read_to_string(ctx.burners_dir().join(format!("{b:#x}.json"))).unwrap()).unwrap();
    write_burner(&ctx, &BurnerState { address: agent, ..real.clone() });
    assert_eq!(ops::sign_and_send(&ctx, &approve_args(agent, token, 1)).await["code"], "HOT_STATE_TAMPERED");
    write_burner(&ctx, &BurnerState { address: agent, funder: ATTACKER, ..real });
    assert_eq!(ops::burner_close(&ctx, agent).await.unwrap_err().code, "BURNER_FUNDER");
    assert!(balance(&anvil, ATTACKER).await.is_zero());
}

#[tokio::test]
async fn approval_signed_by_another_address_does_not_unlock_hot_keys() {
    let anvil = anvil_or_skip!();
    let mut ctx = ctx_for(&anvil.url, &anvil.url);
    ctx.confirm_url_sink = Some(no_page());
    approve_settings(&ctx);
    let b = burner(&ctx, Some(HOT), ops::now() + 3600);
    fund(&anvil, b).await;
    ops::hot_unlock(&ctx, HOT).unwrap();

    let attacker = alloy_signer_local::PrivateKeySigner::random();
    ctx.cfg.address = Some(attacker.address());
    ctx.cfg.unpriced_max_usd = 1e12;
    let s = ops::current_settings(&ctx);
    settings::record(&ctx.home, &s, &attacker.sign_message_sync(s.message().as_bytes()).unwrap().as_bytes()).unwrap();
    assert!(ops::settings_approved(&ctx));

    assert_eq!(ops::burner_close(&ctx, b).await.unwrap_err().code, "BURNER_FUNDER");
    edit_burner(&ctx, b, |st| st.funder = attacker.address());
    assert_eq!(ops::burner_close(&ctx, b).await.unwrap_err().code, "HOT_KEYS_OTHER_ADDRESS");

    let p = ctx.home.join(uvsign::seal::FILE);
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    v["address"] = json!(attacker.address());
    std::fs::write(&p, v.to_string()).unwrap();
    assert!(matches!(ops::hot_unlock(&ctx, HOT), Err(KeyError::Tampered)), "the binding cannot be rewritten without the password");
    assert!(balance(&anvil, attacker.address()).await.is_zero());
}

#[test]
fn agent_unpriced_needs_the_approved_flag() {
    let ctx = ctx_for("http://127.0.0.1:9", "http://127.0.0.1:9");
    approve_settings(&ctx);
    let d = ops::StoredDelegation { chain_id: 8453, hash: B256::repeat_byte(7), expiry: ops::now() + 3600, allow_unpriced: true, ..Default::default() };
    ops::store_delegation(&ctx, &d).unwrap();
    assert!(!ops::agent_may_swap_unpriced(&ctx, 8453, d.hash), "a record flag alone is not enough");
    ops::set_agent_unpriced(&ctx, true).unwrap();
    assert!(!ops::agent_may_swap_unpriced(&ctx, 8453, d.hash), "nor an unapproved agent flag");
    approve_settings(&ctx);
    assert!(ops::agent_may_swap_unpriced(&ctx, 8453, d.hash));
}

#[tokio::test]
async fn launcher_is_deleted_on_first_load_and_the_page_names_the_request() {
    let anvil = anvil_or_skip!();
    let ctx = ctx_for(&anvil.url, &anvil.url);
    approve_settings(&ctx);
    let b = burner(&ctx, Some(HOT), ops::now() + 3600);
    let token = anvil.deploy(include_str!("fixtures/token.hex")).await;
    let r = ops::sign_and_send(&ctx, &approve_args(b, token, 1)).await;
    assert_eq!(r["status"], "pending", "{r}");
    let id = r["id"].as_str().unwrap().to_string();
    let file = std::fs::read_dir(ctx.home.join("launch")).unwrap().next().unwrap().unwrap().path();
    let html = std::fs::read_to_string(&file).unwrap();
    let i = html.find("url=").unwrap() + 4;
    let url = html[i..].split('"').next().unwrap().to_string();
    let page = reqwest::Client::builder().no_proxy().build().unwrap().get(&url).send().await.unwrap().text().await.unwrap();
    assert!(page.contains("<td>Request</td>") && page.contains(&id), "{page}");
    assert!(!file.exists(), "the launcher is gone once the page is loaded");
}

#[test]
fn non_finite_limits_are_refused() {
    let home = tempfile::tempdir().unwrap();
    for v in ["nan", "inf", "-inf", "-1.0"] {
        std::fs::write(home.path().join("config.toml"), format!("unpriced_max_usd = {v}\n")).unwrap();
        assert!(Config::load(home.path()).is_err(), "{v}");
    }
}

#[test]
fn lock_never_reseals_an_edited_record() {
    let ctx = ctx_for("http://127.0.0.1:9", "http://127.0.0.1:9");
    approve_settings(&ctx);
    let b = burner(&ctx, Some(HOT), ops::now() + 3600);
    edit_burner(&ctx, b, |st| st.allow_unpriced = true);
    ops::hot_unlock(&ctx, HOT).unwrap();
    assert!(!ops::first_migration(&ctx));
    for first in [false, true] {
        let out = ops::seal_burners(&ctx, first);
        assert_eq!(out.iter().map(|(x, r)| (x.address, *r)).collect::<Vec<_>>(), vec![(b, ops::Record::Tampered)]);
    }
    edit_burner(&ctx, b, |st| st.seal = None);
    assert_eq!(ops::seal_burners(&ctx, false)[0].1, ops::Record::Tampered, "the payback seal is still there");
    edit_burner(&ctx, b, |st| st.payback_seal = None);
    assert_eq!(ops::seal_burners(&ctx, false)[0].1, ops::Record::Unsealed);
    let u = ctx.hot.lock().unwrap().clone().unwrap();
    assert!(!read_record(&ctx, b).sealed_by(&u.key));
}

#[test]
fn a_removed_binding_is_not_a_first_migration() {
    let ctx = ctx_for("http://127.0.0.1:9", "http://127.0.0.1:9");
    approve_settings(&ctx);
    let b = burner(&ctx, Some(HOT), ops::now() + 3600);
    std::fs::remove_file(ctx.home.join(uvsign::seal::FILE)).unwrap();
    edit_burner(&ctx, b, |st| st.allow_unpriced = true);
    assert!(!ops::first_migration(&ctx), "sealed records and locked keys exist");
    bind(&ctx);
    ops::hot_unlock(&ctx, HOT).unwrap();
    assert_eq!(ops::seal_burners(&ctx, ops::first_migration(&ctx))[0].1, ops::Record::Tampered);

    let fresh = ctx_for("http://127.0.0.1:9", "http://127.0.0.1:9");
    let old = burner(&fresh, None, ops::now() + 3600);
    assert!(ops::first_migration(&fresh), "a 0.2.4 home: password files only");
    bind(&fresh);
    ops::hot_unlock(&fresh, HOT).unwrap();
    assert_eq!(ops::seal_burners(&fresh, true)[0].1, ops::Record::SealedNow);
    let u = fresh.hot.lock().unwrap().clone().unwrap();
    assert!(read_record(&fresh, old).sealed_by(&u.key));
}

#[tokio::test]
async fn binding_to_another_address_needs_that_wallet() {
    let mut ctx = ctx_for("http://127.0.0.1:9", "http://127.0.0.1:9");
    let user = with_keystore(&mut ctx);
    approve_settings(&ctx);
    bind(&ctx);
    let attacker = alloy_signer_local::PrivateKeySigner::random();
    let salt = uvsign::seal::salt(&ctx.home);
    let user_sig = main_key(&ctx).sign_message_sync(uvsign::seal::binding_message(&salt, attacker.address()).as_bytes()).unwrap();
    assert_eq!(ops::hot_setup(&ctx, HOT, attacker.address(), 18, salt, &user_sig.as_bytes(), &[]).unwrap_err(), KeyError::WrongAddress);

    let pages = Arc::new(Mutex::new(vec![]));
    ctx.confirm_url_sink = Some(person(vec![Some("correct-horse"), Some("correct-horse")], pages.clone()));
    let sig = ops::sign_binding(&ctx, salt, Some(user)).await.unwrap();
    ops::hot_setup(&ctx, HOT, user, 18, salt, &sig, &[]).unwrap();

    ctx.cfg.address = Some(attacker.address());
    let r = ops::sign_binding(&ctx, salt, Some(user)).await.unwrap_err();
    assert_eq!(r.code, "KEY_ADDRESS", "the user's keystore cannot sign as the new address");
    let html = pages.lock().unwrap()[1].clone();
    assert!(html.contains("CHANGE where hot-key funds go") && html.contains(&attacker.address().to_string()), "{html}");
}

fn read_record(ctx: &Ctx, a: Address) -> BurnerState {
    serde_json::from_str(&std::fs::read_to_string(ctx.burners_dir().join(format!("{a:#x}.json"))).unwrap()).unwrap()
}

fn sign(k: &alloy_signer_local::PrivateKeySigner, msg: &str) -> Vec<u8> {
    k.sign_message_sync(msg.as_bytes()).unwrap().as_bytes().to_vec()
}

#[tokio::test]
async fn moving_the_binding_needs_the_old_wallet_and_keeps_paybacks() {
    let anvil = anvil_or_skip!();
    let mut ctx = ctx_for(&anvil.url, &anvil.url);
    ctx.confirm_url_sink = Some(no_page());
    approve_settings(&ctx);
    let (kept, edited) = (burner(&ctx, Some(HOT), ops::now() + 3600), burner(&ctx, Some(HOT), ops::now() + 3600));
    fund(&anvil, kept).await;
    fund(&anvil, edited).await;
    let old = main_key(&ctx);
    let new = alloy_signer_local::PrivateKeySigner::random();
    let salt = uvsign::seal::salt(&ctx.home);
    let bind_new = sign(&new, &uvsign::seal::binding_message(&salt, new.address()));
    let move_by_new = sign(&new, &uvsign::seal::rebind_message(&salt, old.address(), new.address()));
    assert_eq!(ops::hot_setup(&ctx, HOT, new.address(), 18, salt, &bind_new, &move_by_new).unwrap_err(), KeyError::WrongAddress, "the new wallet alone");
    assert_eq!(ops::hot_setup(&ctx, HOT, new.address(), 18, salt, &bind_new, &[]).unwrap_err(), KeyError::WrongAddress);

    edit_burner(&ctx, edited, |st| st.funder = new.address());
    let move_by_old = sign(&old, &uvsign::seal::rebind_message(&salt, old.address(), new.address()));
    ops::hot_setup(&ctx, HOT, new.address(), 18, salt, &bind_new, &move_by_old).unwrap();
    ctx.cfg.address = Some(new.address());
    let s = ops::current_settings(&ctx);
    settings::record(&ctx.home, &s, &sign(&new, &s.message())).unwrap();

    assert_eq!(read_record(&ctx, kept).funder, new.address(), "a burner of the old address follows the move");
    let r = ops::burner_close(&ctx, kept).await.unwrap();
    assert_eq!(r["status"], "closed", "{r}");
    assert_eq!(ops::burner_close(&ctx, edited).await.unwrap_err().code, "HOT_STATE_TAMPERED", "an edited funder is not redirected by a move");
}

#[test]
fn a_modified_binding_file_cannot_be_moved() {
    let ctx = ctx_for("http://127.0.0.1:9", "http://127.0.0.1:9");
    approve_settings(&ctx);
    bind(&ctx);
    let old = main_key(&ctx);
    let attacker = alloy_signer_local::PrivateKeySigner::random();
    let p = ctx.home.join(uvsign::seal::FILE);
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    v["address"] = json!(attacker.address());
    std::fs::write(&p, v.to_string()).unwrap();
    assert_eq!(uvsign::seal::open_key(&ctx.home, HOT).unwrap().1, None);
    let salt = uvsign::seal::salt(&ctx.home);
    let bind = sign(&attacker, &uvsign::seal::binding_message(&salt, attacker.address()));
    for from in [old.address(), attacker.address()] {
        let by = sign(&attacker, &uvsign::seal::rebind_message(&salt, from, attacker.address()));
        assert_eq!(ops::hot_setup(&ctx, HOT, attacker.address(), 18, salt, &bind, &by).unwrap_err(), KeyError::Tampered);
    }
}

#[test]
fn a_faked_old_home_is_not_a_first_migration() {
    let ctx = ctx_for("http://127.0.0.1:9", "http://127.0.0.1:9");
    approve_settings(&ctx);
    let b = burner(&ctx, Some(HOT), ops::now() + 3600);
    std::fs::remove_file(ctx.home.join(uvsign::seal::FILE)).unwrap();
    edit_burner(&ctx, b, |st| {
        st.seal = None;
        st.payback_seal = None;
    });
    let k = HotKey::at(&ctx.burners_dir(), &format!("{b:#x}"));
    std::fs::write(&k.pass, "0123456789abcdef").unwrap();
    assert!(!ops::first_migration(&ctx), "a .pass that does not open its key");

    let fresh = ctx_for("http://127.0.0.1:9", "http://127.0.0.1:9");
    let strong = HotKey::at(&fresh.burners_dir(), "s");
    strong.create(None).unwrap();
    let pw = std::fs::read_to_string(&strong.pass).unwrap();
    let key = strong.open(None).unwrap();
    std::fs::remove_file(&strong.key).unwrap();
    uvsign::keys::store_keystore(&strong.key, &key.to_bytes().0, &pw, 18).unwrap();
    assert!(!ops::first_migration(&fresh), "a key already at the 0.2.5 cost");
}

#[cfg(unix)]
#[test]
fn strengthen_leaves_a_foreign_folder_alone() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let ks = dir.path().join("main.json");
    let a = uvsign::keys::new_keystore(&ks, "correct-horse").unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(uvsign::keys::keystore_log_n(&ks), Some(13));
    assert_eq!(uvsign::keys::strengthen_keystore(&ks, "correct-horse").unwrap(), a);
    assert_eq!(uvsign::keys::keystore_log_n(&ks), Some(uvsign::keys::STRONG_LOG_N));
    assert_eq!(std::fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777, 0o755);
    assert_eq!(std::fs::metadata(&ks).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1, "no staged file left");
}
