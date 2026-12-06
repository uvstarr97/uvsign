use crate::{
    chains::{self, NATIVE},
    config::{self, Config, Ctx},
    mcp, ops, setup, ui,
    update::{self, UpdateError, Version},
    verify::{self, Action, Role},
};
use alloy_primitives::{Address, U256};
use serde_json::{json, Value};
use std::{io::Read, sync::Arc, time::Instant};

const HELP: &str = "\
uvsign · the local signer for uvmcp

Examples
  uvsign                                  guided setup (first run)
  uvsign status                           connection, chains, wallets
  uvsign verify swap.json --from 0xYOU    decode and check a transaction (reads your RPC)
  uvsign burner new --fund 50 USDC --expires 24h
  uvsign burner list
  uvsign agent-key new                    key for budget mode

Commands
  serve [--tor]        run as an MCP server on stdio (what your MCP client starts)
  setup [--json]       print the config block for Claude Desktop, Claude Code, Cursor
  status [--json]      check uvmcp, the RPCs and your wallets
  verify <file|->      independent decode; --from, --sell --amount --buy [--min-out]
  keystore new|import|strengthen
                       create or import an encrypted keystore; strengthen re-encrypts an
                       older one with a slower KDF (same password)
  agent-key new|show   the agent key for budget mode (--allow-unpriced to opt in)
  burner new|list|sweep|close
  hot-keys lock        bind hot keys to your main address; move older keys off their .pass
                       files (and offer a new agent key: those keys count as exposed)
  update [--check|--yes|--rollback]
                       install the latest signed release (checks SHA-256 and the release signature)

Flags
  --tor    everything through Tor (socks5h://127.0.0.1:9050)
  --ref=CODE  with no command: save a referral code (sent to uvmcp as ?ref=CODE)
  --password-file  with agent-key new / burner new: keep the key's password in a file
           next to it, for unattended use (any program running as you can then use the key)
  --json   machine-readable output
  --debug  show internal errors
";

struct Args {
    rest: Vec<String>,
    ref_code: Option<String>,
    tor: bool,
    json: bool,
    debug: bool,
}

impl Args {
    fn parse() -> Args {
        let mut a = Args { rest: vec![], ref_code: None, tor: false, json: false, debug: false };
        for s in std::env::args().skip(1) {
            match s.as_str() {
                "--tor" => a.tor = true,
                "--json" => a.json = true,
                "--debug" => a.debug = true,
                r if r.starts_with("--ref=") => a.ref_code = Some(r["--ref=".len()..].to_ascii_lowercase()),
                _ => a.rest.push(s),
            }
        }
        a
    }

    fn flag(&mut self, name: &str) -> bool {
        let before = self.rest.len();
        self.rest.retain(|s| s != name);
        self.rest.len() != before
    }

    fn value(&mut self, name: &str) -> Option<String> {
        let i = self.rest.iter().position(|s| s == name)?;
        if i + 1 >= self.rest.len() {
            return None;
        }
        let v = self.rest.remove(i + 1);
        self.rest.remove(i);
        Some(v)
    }

    fn values(&mut self, name: &str, n: usize) -> Option<Vec<String>> {
        let i = self.rest.iter().position(|s| s == name)?;
        if i + n >= self.rest.len() {
            return None;
        }
        let v: Vec<String> = self.rest.drain(i..=i + n).skip(1).collect();
        Some(v)
    }
}

type Fail = (String, String);

fn fail(what: impl Into<String>, todo: impl Into<String>) -> Fail {
    (what.into(), todo.into())
}

pub fn main() -> i32 {
    crate::keys::harden_process();
    let mut a = Args::parse();
    if !a.debug {
        std::panic::set_hook(Box::new(|_| ui::error("uvsign hit an internal error.", "Run again with --debug and report what it prints.")));
    }
    if a.rest.first().is_some_and(|s| s == "--help" || s == "-h" || s == "help") {
        print!("{HELP}");
        return 0;
    }
    if a.rest.first().is_some_and(|s| s == "--version" || s == "-V") {
        println!("uvsign {}", env!("CARGO_PKG_VERSION"));
        return 0;
    }
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio");
    match rt.block_on(run(&mut a)) {
        Ok(code) => code,
        Err((what, todo)) => {
            ui::error(&what, &todo);
            1
        }
    }
}

fn load(a: &Args) -> Result<Ctx, Fail> {
    let home = config::home();
    config::check_home(&home).map_err(|e| fail(e, ""))?;
    let cfg = Config::load(&home).map_err(|e| fail(format!("The config file is not valid: {e}"), "Fix it, or delete it and run uvsign again."))?;
    let mut ctx = Ctx::new(cfg, home, a.tor);
    ctx.interactive = true;
    Ok(ctx)
}

async fn run(a: &mut Args) -> Result<i32, Fail> {
    let cmd = if a.rest.is_empty() { String::new() } else { a.rest.remove(0) };
    match cmd.as_str() {
        "" => {
            let home = config::home();
            let first = !home.join("config.toml").exists();
            if let Some(r) = &a.ref_code {
                if !(3..=32).contains(&r.len()) || !r.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
                    return Err(fail("A referral code is 3 to 32 letters and digits.", "Check the code and run uvsign --ref=CODE again."));
                }
            }
            if first && std::io::IsTerminal::is_terminal(&std::io::stdin()) && std::io::IsTerminal::is_terminal(&std::io::stdout()) {
                setup::wizard(&home).await.map_err(|e| fail(e, "Run uvsign again to restart the setup."))?;
            } else if a.ref_code.is_none() {
                print!("{HELP}");
            }
            if let Some(r) = a.ref_code.take() {
                if !home.join("config.toml").exists() {
                    return Err(fail(
                        "No uvsign config yet, so the referral code was not saved.",
                        "Run uvsign in a terminal to set it up, then uvsign --ref=CODE.",
                    ));
                }
                config::check_home(&home).map_err(|e| fail(e, ""))?;
                let mut cfg =
                    Config::load(&home).map_err(|e| fail(format!("The config file is not valid: {e}"), "Fix it, then run uvsign --ref=CODE again."))?;
                cfg.ref_code = Some(r.clone());
                cfg.save(&home).map_err(|e| fail(format!("Could not save the config: {e}"), ""))?;
                println!("{}", ui::ok_line(&format!("Referral code {r} saved. uvsign sends it to uvmcp as ?ref={r}.")));
            }
            Ok(0)
        }
        "serve" => {
            let mut ctx = load(a)?;
            ctx.interactive = false;
            if ctx.tor {
                tor_check(&ctx).await?;
            }
            if ctx.user().is_some() && !ops::settings_approved(&ctx) {
                eprintln!(
                    "uvsign: the settings are not approved by your wallet (or changed since); the next signature asks you to approve them on the confirm page."
                );
            }
            let n = ops::pass_files(&ctx);
            if n > 0 {
                eprintln!(
                    "uvsign: {n} hot key(s) have a password file on disk that any program running as you can read; run `uvsign hot-keys lock` in a terminal."
                );
            }
            mcp::serve(Arc::new(ctx)).await.map_err(|e| fail(e, ""))?;
            Ok(0)
        }
        "setup" => {
            let ctx = load(a)?;
            if a.flag("--wizard") {
                setup::wizard(&ctx.home).await.map_err(|e| fail(e, "Run uvsign setup --wizard again."))?;
            } else {
                setup::print_blocks(&ctx, a.json);
            }
            Ok(0)
        }
        "status" => status(&load(a)?, a.json).await,
        "verify" => verify_cmd(a).await,
        "keystore" => {
            let ctx = load(a)?;
            let mut cfg = ctx.cfg.clone();
            let import = match a.rest.first().map(String::as_str) {
                Some("new") => false,
                Some("import") => true,
                Some("strengthen") => {
                    let path = ctx.cfg.keystore.clone().ok_or_else(|| fail("No keystore is configured.", ""))?;
                    if crate::keys::keystore_log_n(&path).is_some_and(|n| n >= crate::keys::STRONG_LOG_N) {
                        println!("{}", ui::ok_line("The keystore already uses the stronger encryption."));
                        return Ok(0);
                    }
                    let pw = zeroize::Zeroizing::new(
                        rpassword::prompt_password(format!("{} {} ", ui::accent("?"), ui::bold("Keystore password"))).unwrap_or_default(),
                    );
                    let addr = crate::keys::strengthen_keystore(&path, &pw).map_err(|e| fail(format!("Not changed: {}.", e.reason()), ""))?;
                    println!("{}", ui::ok_line(&format!("Keystore {addr} re-encrypted with scrypt n = 2^{}; same password.", crate::keys::STRONG_LOG_N)));
                    return Ok(0);
                }
                _ => return Err(fail("Say which: uvsign keystore new, import or strengthen.", "")),
            };
            if ctx.home.join("keystore.json").exists() {
                return Err(fail(format!("{} already exists.", ctx.home.join("keystore.json").display()), "Move it away first if you want a new one."));
            }
            let addr = setup::keystore_flow(&mut cfg, &ctx.home, Some(import)).map_err(|e| fail(e, ""))?;
            cfg.save(&ctx.home).map_err(|e| fail(format!("Could not save the config: {e}"), ""))?;
            println!("{}", ui::ok_line(&format!("Keystore ready · {addr}")));
            Ok(0)
        }
        "agent-key" => {
            let ctx = load(a)?;
            let unpriced = a.flag("--allow-unpriced");
            let password_file = a.flag("--password-file");
            match a.rest.first().map(String::as_str) {
                Some("new") => {
                    if !password_file && !ops::agent_key(&ctx).exists() {
                        setup::hot_password_for_new(&ctx).await.map_err(|e| fail(format!("No agent key: {e}."), "Run it again in a terminal."))?;
                    }
                    let addr = ops::agent_key_new(&ctx, password_file).map_err(|r| fail(r.reason, ""))?;
                    if password_file && !a.json {
                        println!("{}", ui::warn_line(ops::PASS_FILE_WARNING));
                    }
                    ops::set_agent_unpriced(&ctx, unpriced).map_err(|r| fail(r.reason, ""))?;
                    if unpriced && !a.json {
                        println!(
                            "{}",
                            ui::warn_line("Unpriced swaps allowed: budgets you sign from now on let the agent swap pairs no Chainlink feed prices.")
                        );
                    }
                    if a.json {
                        println!("{}", json!({"agentKey": addr}));
                    } else {
                        println!("{}", ui::ok_line(&format!("Agent key {addr}")));
                        println!(
                            "  {}",
                            ui::dim("Fund it with a little native coin for gas. Ask your agent to set up a budget (limits_build, then sign_limits).")
                        );
                        println!("  {}", ui::dim(&format!("On Base: {}", crate::limits::MAX_LOSS_ENFORCED)));
                    }
                }
                Some("unpriced") => {
                    let on = match a.rest.get(1).map(String::as_str) {
                        Some("on") => true,
                        Some("off") => false,
                        _ => return Err(fail("Say on or off.", "uvsign agent-key unpriced on|off")),
                    };
                    ops::set_agent_unpriced(&ctx, on).map_err(|r| fail(r.reason, ""))?;
                    println!(
                        "{}",
                        if on {
                            ui::warn_line("Unpriced swaps allowed for budgets you sign from now on.")
                        } else {
                            ui::ok_line("Unpriced swaps refused for budgets you sign from now on.")
                        }
                    );
                }
                Some("show") | None => match ops::agent_address(&ctx) {
                    Some(addr) => println!("{addr}"),
                    None => return Err(fail("There is no agent key yet.", "Create one with: uvsign agent-key new")),
                },
                _ => return Err(fail("Unknown agent-key command.", "Use: uvsign agent-key new [--allow-unpriced] | show | unpriced on|off")),
            }
            Ok(0)
        }
        "burner" => burner(a).await,
        "hot-keys" => {
            let ctx = load(a)?;
            if a.rest.first().map(String::as_str) != Some("lock") {
                return Err(fail("Unknown hot-keys command.", "Use: uvsign hot-keys lock"));
            }
            lock_hot_keys(&ctx).await?;
            Ok(0)
        }
        "update" => update_cmd(a).await,
        other => Err(fail(format!("Unknown command: {other}"), "See uvsign --help.")),
    }
}

async fn tor_check(ctx: &Ctx) -> Result<(), Fail> {
    if let Some(p) = ctx.tor_problem() {
        return Err(fail(format!("Tor mode refused: {p}."), "Change signer or tor_proxy in the config, or run without --tor."));
    }
    let hp = ctx.cfg.tor_proxy.trim_start_matches("socks5h://").to_string();
    tokio::net::TcpStream::connect(&hp).await.map_err(|_| {
        fail(
            format!("Tor is not reachable at {}.", ctx.cfg.tor_proxy),
            "Start Tor (e.g. `brew services start tor` / `sudo systemctl start tor`) and try again.",
        )
    })?;
    ctx.server_url().map_err(|e| fail(e, "Set onion_url in the config."))?;
    Ok(())
}

async fn status(ctx: &Ctx, as_json: bool) -> Result<i32, Fail> {
    let mut out = json!({});
    let quiet = as_json;
    let say = |s: String| {
        if !quiet {
            println!("{s}");
        }
    };
    if !quiet {
        println!("{} {}\n", ui::accent("uvsign status"), ui::dim(&format!("· {}", ctx.home.join("config.toml").display())));
    }
    let url = ctx.server_url();
    let sp = (!quiet).then(|| ui::Spinner::start("Connecting to uvmcp"));
    let t0 = Instant::now();
    let uvsign = mcp::Uvsign::new(Arc::new(ctx.clone()));
    let tools = uvsign.tools().await;
    let remote = tools.len().saturating_sub(mcp::LOCAL_TOOLS.len());
    let ms = t0.elapsed().as_millis();
    let shown = url.clone().unwrap_or_default();
    if let Some(sp) = sp {
        if remote > 0 {
            sp.ok(&format!("uvmcp      {} {}", shown, ui::dim(&format!("· {remote} tools · {ms} ms{}", if ctx.tor { " · via Tor" } else { "" }))));
        } else {
            sp.fail(&format!("uvmcp      {} {}", shown, ui::dim("· not reachable (local tools still work)")));
        }
    }
    out["server"] = json!({"url": shown, "reachable": remote > 0, "tools": remote, "ms": ms, "tor": ctx.tor});
    let mut chains_out = vec![];
    for c in chains::CHAINS {
        let chain = ctx.chain(c.id).unwrap();
        let rpc = ctx.rpc(&chain);
        let sp = (!quiet).then(|| ui::Spinner::start(&format!("Checking {}", chain.name)));
        let id = rpc.chain_id().await.ok();
        let router = if chain.router.is_zero() {
            "router not set: every swap is refused".to_string()
        } else {
            format!("router {} pinned {}", short(chain.router), ui::tick())
        };
        let line =
            format!("{:<10} {}", chain.name, ui::dim(&format!("· rpc {} · {router}", if id == Some(chain.id) { "ok" } else { "unreachable or wrong chain" })));
        if let Some(sp) = sp {
            if id != Some(chain.id) || chain.router.is_zero() {
                sp.fail(&line)
            } else {
                sp.ok(&line)
            }
        }
        chains_out.push(
            json!({"chainId": chain.id, "name": chain.name, "rpcOk": id == Some(chain.id), "router": chain.router, "routerSet": !chain.router.is_zero()}),
        );
    }
    out["chains"] = json!(chains_out);
    let signer = format!("{:?}", ctx.cfg.signer).to_lowercase();
    match ctx.user() {
        Some(a) => say(ui::ok_line(&format!("Signer     {signer} {}", ui::dim(&format!("· {a}"))))),
        None => say(ui::fail_line(&format!("Signer     {signer} {}", ui::dim("· no address set; run uvsign")))),
    }
    out["signer"] = json!({"kind": ctx.cfg.signer, "address": ctx.user()});
    if let Some(ks) = ctx.cfg.keystore.as_ref().filter(|_| ctx.cfg.signer == crate::config::SignerKind::Keystore) {
        if crate::keys::keystore_log_n(ks).is_some_and(|n| n < crate::keys::STRONG_LOG_N) {
            say(ui::warn_line("Keystore   uses light encryption; uvsign keystore strengthen re-encrypts it (optional, same password)"));
        }
    }
    let cur = ops::current_settings(ctx);
    let settings = crate::settings::status(&ctx.home, &cur);
    match &settings {
        crate::settings::Status::Approved => say(ui::ok_line(&format!("Settings   {}", ui::dim("· approved by your wallet")))),
        crate::settings::Status::Changed(old) => {
            say(ui::fail_line("Settings   changed since your wallet approved them; the next signature asks you to approve:"));
            for (k, v) in crate::settings::Settings::diff(old, &cur) {
                say(format!("           {}", ui::dim(&format!("{k}: {v}"))));
            }
        }
        crate::settings::Status::Unapproved => say(ui::warn_line("Settings   not approved by your wallet yet; the next signature asks you to approve them")),
    }
    out["settings"] = json!({"approved": matches!(settings, crate::settings::Status::Approved), "fingerprint": cur.fingerprint()});
    let t = ops::now();
    let agent = ops::agent_address(ctx);
    let dels: Vec<_> = ops::delegations(ctx).into_iter().filter(|d| d.expiry > t).collect();
    if let Some(a) = agent {
        say(ui::ok_line(&format!("Agent key  {a} {}", ui::dim(&format!("· {} active budget(s)", dels.len())))));
        for d in &dels {
            say(format!(
                "           {} {}",
                ui::dim(&short_hash(&d.hash.to_string())),
                ui::dim(&format!("· chain {} · expires in {}", d.chain_id, ui::until(d.expiry, t)))
            ));
        }
    }
    out["agentKey"] =
        json!({"address": agent, "budgets": dels.iter().map(|d| json!({"chainId": d.chain_id, "hash": d.hash, "expires": d.expiry})).collect::<Vec<_>>()});
    ops::reconcile_burners(ctx).await;
    ops::reconcile_disables(ctx).await;
    let open: Vec<_> = ops::burners(ctx).into_iter().filter(|b| !b.closed).collect();
    let mut bs = vec![];
    for b in &open {
        let v = ops::burner_view(ctx, b).await;
        say(format!(
            "{} Burner     {} {}",
            if b.expires > t { ui::accent(ui::tick()) } else { ui::accent("!") },
            b.address,
            ui::dim(&format!(
                "· {} · {} · expires in {}",
                v["chain"].as_str().unwrap_or(""),
                v["balances"].as_array().map(|x| x.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")).unwrap_or_default(),
                ui::until(b.expires, t)
            ))
        ));
        bs.push(v);
    }
    if open.is_empty() {
        say(ui::dim("  No open burners."));
    }
    out["burners"] = json!(bs);
    let files = ops::pass_files(ctx);
    out["hotKeyPasswordFiles"] = json!(files);
    if files > 0 && !quiet {
        say(ui::warn_line(&format!(
            "Hot keys   {files} password file(s) on disk: any program running as you, an agent with a shell included, can read them and use the keys."
        )));
        if std::io::IsTerminal::is_terminal(&std::io::stdin())
            && ui::yes("Encrypt them with your hot-key password and delete the files now (uvsign hot-keys lock)?", true)
        {
            lock_hot_keys(ctx).await?;
        }
    }
    let newer = if ctx.cfg.update_check || ctx.cfg.auto_update {
        match update_source(ctx) {
            Some(src) => update::daily(&src, &ctx.home, ops::now()).await,
            None => None,
        }
    } else {
        None
    };
    if let Some(v) = newer {
        say(ui::warn_line(&update::notice(v)));
    }
    out["update"] = json!({"current": update::CURRENT, "available": newer.map(|v| v.to_string()), "check": ctx.cfg.update_check});
    if as_json {
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    }
    Ok(0)
}

/// Binds the hot keys to the main address, moves keys off their password files, seals the burner
/// records of a first migration, and offers a new agent key: keys that had a password file must
/// count as exposed.
async fn lock_hot_keys(ctx: &Ctx) -> Result<(), Fail> {
    let first = ops::first_migration(ctx);
    if !crate::seal::exists(&ctx.home) && !first {
        println!("{}", ui::fail_line("The hot-key binding file is missing, but hot keys or sealed burners exist: another program may have removed it."));
        println!("  {}", ui::dim("You can bind again; no burner record is sealed again, so close those burners and fund new ones."));
    }
    setup::hot_bind(ctx).await.map_err(|e| fail(format!("Nothing changed: {e}."), "Run uvsign hot-keys lock in a terminal."))?;
    let pw = ctx.hot.lock().unwrap().as_ref().map(|u| u.password.clone()).expect("set above");
    let mut failed = false;
    let migrated = ops::lock_hot_keys(ctx, &pw);
    for (path, r) in &migrated {
        match r {
            Ok(a) => println!("{}", ui::ok_line(&format!("{a} locked; its password file is deleted"))),
            Err(e) => {
                failed = true;
                println!("{}", ui::fail_line(&format!("{}: {}", path.display(), e.reason())));
            }
        }
    }
    for (b, r) in ops::seal_burners(ctx, first) {
        let fields = format!(
            "chain {}, pays back to {}, expires {}, unpriced swaps {}",
            b.chain_id,
            b.funder,
            ui::utc(b.expires),
            if b.allow_unpriced { "ALLOWED" } else { "refused" }
        );
        let line = match r {
            ops::Record::SealedNow => ui::ok_line(&format!("Burner {} sealed: {fields}. Check these are yours.", b.address)),
            ops::Record::Tampered => ui::fail_line(&format!(
                "Burner {} TAMPERED: its record no longer matches its seal ({fields}). uvsign will not swap with it; uvsign burner close {} returns its funds to your main address.",
                b.address, b.address
            )),
            ops::Record::Unsealed => ui::fail_line(&format!(
                "Burner {} has no seal ({fields}). uvsign will not swap with it; uvsign burner close {} returns its funds to your main address.",
                b.address, b.address
            )),
            ops::Record::OtherFunder => {
                ui::fail_line(&format!("Burner {} pays back to {}, not your main address; uvsign will not sign for it.", b.address, b.funder))
            }
        };
        println!("{line}");
    }
    if failed {
        return Err(fail("Some hot keys were not locked.", "Their password files are kept; check the errors above, then run uvsign hot-keys lock again."));
    }
    if migrated.is_empty() {
        println!("{}", ui::ok_line("No hot-key password files on disk; hot keys are bound to your main address."));
        return Ok(());
    }
    println!("  {}", ui::dim("uvsign now asks for the hot-key password once per run, on the confirm page or in the terminal."));
    println!("{}", ui::warn_line("These keys had their password in a file, so any program that ran as you could have copied them. Treat them as exposed:"));
    println!("  {}", ui::dim("close old burners (uvsign burner close; funds go back to your main address) and fund new ones;"));
    println!("  {}", ui::dim("use a new agent key, sign new limits for it, and revoke the old budgets."));
    let agent_moved = migrated.iter().any(|(p, r)| r.is_ok() && *p == ops::agent_key(ctx).key);
    if agent_moved && std::io::IsTerminal::is_terminal(&std::io::stdin()) && ui::yes("Replace the agent key with a new one now?", true) {
        let (old, new) = ops::agent_key_replace(ctx).map_err(|r| fail(r.reason, ""))?;
        println!("{}", ui::ok_line(&format!("New agent key {new}")));
        println!(
            "  {}",
            ui::dim(&format!(
                "The old key {old} is kept in {} with its gas money. Ask your agent to revoke its budgets and set up new ones.",
                ctx.home.join(format!("agent-retired-{old:#x}")).display()
            ))
        );
    }
    Ok(())
}

fn short(a: Address) -> String {
    let s = a.to_string();
    format!("{}…{}", &s[..6], &s[s.len() - 4..])
}

fn short_hash(s: &str) -> String {
    format!("{}…{}", &s[..10], &s[s.len() - 6..])
}

async fn online(ctx: &Ctx, chain: &chains::Chain, action: &Action, from: Option<Address>) -> Result<(Vec<String>, Vec<String>), verify::Refusal> {
    let rpc = ctx.rpc(chain);
    ops::check_rpc(&rpc, chain).await?;
    let (mut checks, mut warns) = (vec!["your RPC is on this chain and up to date".to_string()], vec![]);
    let to_router = match action {
        Action::Swap(_) | Action::Redeem { .. } => true,
        Action::Approve { spender, amount, .. } => *spender == chain.router && !amount.is_zero(),
        _ => false,
    };
    if to_router {
        ops::check_router(&rpc, chain).await?;
        if chain.router_code.is_some() {
            checks.push("UvRouter is the verified code".into());
        }
    }
    if matches!(action, Action::Redeem { .. } | Action::Disable { .. }) {
        ops::check_df(&rpc, chain).await?;
        checks.push("Delegation Framework contracts are the verified code".into());
    }
    if let Action::Swap(s) | Action::Redeem { swap: s, .. } = action {
        let p = crate::price::assess(
            &rpc,
            ctx.reference_rpc(chain).as_ref(),
            chain,
            s,
            ctx.cfg.price_tolerance_bps,
            &crate::price::Who::Main { max_usd: ctx.cfg.unpriced_max_usd, allow_unpriced: false },
            ops::now(),
        )
        .await?;
        checks.extend(p.checks);
        warns.extend(p.warnings);
    }
    if let (Some(user), Action::Approve { token, amount, .. }) = (from, action) {
        if !amount.is_zero() && rpc.token_balance(*token, user).await.map_or(true, |b| *amount > b) {
            warns.push("the approval is for MORE than your current balance of this token (or the balance could not be read)".into());
        }
    }
    Ok((checks, warns))
}

async fn verify_cmd(a: &mut Args) -> Result<i32, Fail> {
    let from = a.value("--from").map(|s| s.parse::<Address>()).transpose().map_err(|_| fail("--from is not an address.", ""))?;
    let sell = a.value("--sell");
    let amount = a.value("--amount");
    let buy = a.value("--buy");
    let min_out = a.value("--min-out");
    let chain_flag = a.value("--chain").map(|c| c.parse::<u64>()).transpose().map_err(|_| fail("--chain is not a chain id.", ""))?;
    let router = a.value("--router").map(|c| c.parse::<Address>()).transpose().map_err(|_| fail("--router is not an address.", ""))?;
    let src = a.rest.first().cloned().ok_or_else(|| {
        fail("Give a file with the transaction JSON, or - for stdin.", "Example: uvsign verify swap.json --from 0xYOU --sell 0x… --amount 1000000 --buy native")
    })?;
    let mut text = String::new();
    if src == "-" {
        std::io::stdin().read_to_string(&mut text).map_err(|_| fail("Could not read stdin.", ""))?;
    } else {
        text = std::fs::read_to_string(&src).map_err(|_| fail(format!("Could not read {src}."), "Check the path."))?;
    }
    let v: Value = serde_json::from_str(&text).map_err(|_| fail("That is not JSON.", "Pass one transaction object, or swap_build's whole answer."))?;
    let txs: Vec<Value> = match v.get("transactions").and_then(Value::as_array) {
        Some(l) => l.clone(),
        None => vec![v.clone()],
    };
    let req = match (sell, amount, buy) {
        (Some(s), Some(m), Some(b)) => {
            Some(verify::parse_request(&json!({"sellToken": s, "sellAmount": m, "buyToken": b, "minBuyAmount": min_out})).map_err(|r| fail(r.reason, ""))?)
        }
        (None, None, None) => None,
        _ => return Err(fail("--sell, --amount and --buy go together.", "")),
    };
    let home = config::home();
    config::check_home(&home).map_err(|e| fail(e, ""))?;
    let cfg = Config::load(&home).unwrap_or_default();
    let mut ctx = Ctx::new(cfg, home, false);
    let t = ops::now();
    let mut all_ok = true;
    let mut results = vec![];
    for (i, tv) in txs.iter().enumerate() {
        let title = format!("Transaction {} of {}", i + 1, txs.len());
        let r = (|| {
            let tx = verify::parse_tx(tv, chain_flag)?;
            if let Some(r) = router {
                ctx.cfg.routers.insert(tx.chain_id.to_string(), r);
            }
            let chain = ctx.chain(tx.chain_id)?;
            let action = match from {
                Some(f) => verify::check(&chain, &tx, Role::Main { user: f }, req.as_ref(), t)?,
                None => {
                    let act = verify::decode(&chain, &tx, t)?;
                    if let (Action::Swap(s), Some(r)) = (&act, &req) {
                        verify::matches_request(&chain, s, r)?;
                    }
                    act
                }
            };
            let me = from.unwrap_or(Address::ZERO);
            let rows = verify::describe(&chain, &action, me, &|a| chain.decimals(a));
            let role = Role::Main { user: me };
            let mut checks: Vec<String> = verify::passed(&action, &role, req.as_ref()).into_iter().map(String::from).collect();
            let mut warns = vec![];
            if from.is_none() {
                checks.retain(|c| !c.starts_with("recipient"));
                warns.push("recipient not checked: pass --from <your address>".to_string());
            }
            if req.is_none() && matches!(action, Action::Swap(_)) {
                warns.push("amounts not compared with a request: pass --sell --amount --buy".to_string());
            }
            Ok::<_, verify::Refusal>((rows, checks, warns, action, chain))
        })();
        let r = match r {
            Ok((rows, mut checks, mut warns, action, chain)) => match online(&ctx, &chain, &action, from).await {
                Ok((c, w)) => {
                    checks.extend(c);
                    warns.extend(w);
                    Ok((rows, checks, warns))
                }
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        };
        match r {
            Ok((rows, checks, warns)) => {
                if a.json {
                    results.push(json!({"ok": true, "summary": rows, "checks": checks, "warnings": warns}));
                } else {
                    let mut lines = ui::rows(&rows);
                    lines.push(String::new());
                    lines.extend(checks.iter().map(|c| ui::ok_line(c)));
                    lines.extend(warns.iter().map(|w| ui::warn_line(w)));
                    print!("{}", ui::boxed(&title, &lines));
                }
            }
            Err(r) => {
                all_ok = false;
                if a.json {
                    results.push(json!({"ok": false, "code": r.code, "reason": format!("not signed: {}", r.reason)}));
                } else {
                    print!("{}", ui::boxed(&title, &[ui::fail_line(&format!("not signed: {}", r.reason)), ui::dim(&format!("  {}", r.code))]));
                }
            }
        }
    }
    if a.json {
        println!("{}", serde_json::to_string_pretty(&json!({"ok": all_ok, "transactions": results})).unwrap());
    }
    Ok(if all_ok { 0 } else { 1 })
}

async fn burner(a: &mut Args) -> Result<i32, Fail> {
    let ctx = load(a)?;
    // Blocks `uvsign update` while a burner is funded or swept.
    let _busy = crate::update::busy(&ctx.home);
    let sub = if a.rest.is_empty() { "list".to_string() } else { a.rest.remove(0) };
    let closed = ops::close_expired(&ctx).await;
    for c in &closed {
        if !a.json {
            print_close(c);
        }
    }
    match sub.as_str() {
        "new" => {
            let fund = a.values("--fund", 2).ok_or_else(|| fail("Say how much to fund.", "Example: uvsign burner new --fund 50 USDC --expires 24h"))?;
            let chain_id = a
                .value("--chain")
                .map(|c| c.parse::<u64>())
                .transpose()
                .map_err(|_| fail("--chain is not a chain id.", "Use 8453 (Base) or 56 (BNB Chain)."))?
                .unwrap_or(8453);
            let chain = ctx.chain(chain_id).map_err(|r| fail(r.reason, "Use 8453 (Base) or 56 (BNB Chain)."))?;
            let token = if fund[1].eq_ignore_ascii_case(chain.native_symbol) || fund[1].eq_ignore_ascii_case("native") {
                NATIVE
            } else if let Some(t) = chain.token_by_symbol(&fund[1]) {
                t.address
            } else {
                fund[1].parse::<Address>().map_err(|_| {
                    fail(format!("{} is not a token uvsign knows on {}.", fund[1], chain.name), "Use a symbol (USDC, WETH, …) or a token address.")
                })?
            };
            let dec = match token {
                NATIVE => Some(18),
                t => chain.decimals(t),
            };
            let dec = match dec {
                Some(d) => d,
                None => {
                    ctx.rpc(&chain).decimals(token).await.ok_or_else(|| fail("Could not read that token's decimals.", "Check the address and your RPC."))?
                }
            };
            let amount = verify::parse_amount(&fund[0], dec)
                .filter(|x| !x.is_zero())
                .ok_or_else(|| fail(format!("{} is not an amount.", fund[0]), "Example: 50 or 0.25"))?;
            let gas = match a.value("--gas") {
                Some(g) => verify::parse_amount(&g, 18).ok_or_else(|| fail("--gas is not an amount.", "Example: --gas 0.002"))?,
                None => U256::from(chain.default_burner_gas),
            };
            let dur = match a.value("--expires") {
                Some(d) => ops::parse_duration(&d).ok_or_else(|| fail("--expires is not a duration.", "Examples: 30m, 24h, 7d"))?,
                None => 86_400,
            };
            if dur > ops::MAX_BURNER_SECS {
                return Err(fail("A burner can live at most 30 days.", "Use a shorter --expires."));
            }
            let allow_unpriced = a.flag("--allow-unpriced");
            let password_file = a.flag("--password-file");
            if !password_file {
                setup::hot_password_for_new(&ctx).await.map_err(|e| fail(format!("No burner: {e}."), "Run it again in a terminal, or add --password-file."))?;
            }
            let plan = ops::BurnerPlan { chain, token, amount, gas, expires: ops::now() + dur, allow_unpriced, password_file };
            let r = ops::burner_new(&ctx, plan)
                .await
                .map_err(|r| fail(format!("No burner: {}.", r.reason), "Nothing was moved unless the summary above says so."))?;
            if a.json {
                println!("{}", serde_json::to_string_pretty(&r).unwrap());
            } else {
                if r["status"] != "funded" {
                    println!("{}", ui::warn_line(&format!("Burner {}: its key is kept.", r["burner"].as_str().unwrap_or(""))));
                    println!("  {}", ui::dim(r["next"].as_str().unwrap_or("")));
                } else {
                    println!("{}", ui::ok_line(&format!("Burner {} funded with {}", r["burner"].as_str().unwrap_or(""), r["funded"].as_str().unwrap_or(""))));
                    println!(
                        "  {}",
                        ui::dim(&format!(
                            "Expires {}. Your agent can now use it as the taker in uvmcp_swap_build.",
                            ui::utc(r["expires"].as_u64().unwrap_or(0))
                        ))
                    );
                }
            }
            Ok(0)
        }
        "list" => {
            let t = ops::now();
            let mut rows = vec![];
            for b in ops::burners(&ctx) {
                rows.push(ops::burner_view(&ctx, &b).await);
            }
            if a.json {
                println!("{}", serde_json::to_string_pretty(&rows).unwrap());
                return Ok(0);
            }
            if rows.is_empty() {
                println!("{}", ui::dim("No burners. Create one: uvsign burner new --fund 50 USDC --expires 24h"));
            }
            for r in rows {
                let closed = r["closed"].as_bool().unwrap_or(false);
                let exp = r["expires"].as_u64().unwrap_or(0);
                let lines = ui::rows(&[
                    ("Chain".into(), r["chain"].as_str().unwrap_or("").into()),
                    ("Funder".into(), format!("{} (you)", r["funder"].as_str().unwrap_or(""))),
                    (
                        "Balances".into(),
                        r["balances"].as_array().map(|x| x.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")).unwrap_or_default(),
                    ),
                    ("Expires".into(), if closed { "closed".into() } else { format!("{} (in {})", ui::utc(exp), ui::until(exp, t)) }),
                    (
                        "Funded".into(),
                        if r["pendingFunding"] == true {
                            format!("{} (not seen on chain yet)", r["funded"].as_str().unwrap_or(""))
                        } else {
                            r["funded"].as_str().unwrap_or("").into()
                        },
                    ),
                ]);
                print!("{}", ui::boxed(&format!("burner {}", r["address"].as_str().unwrap_or("")), &lines));
            }
            Ok(0)
        }
        "close" => {
            let targets: Vec<Address> = match a.rest.first() {
                Some(s) => vec![s.parse().map_err(|_| fail("That is not an address.", "uvsign burner list shows your burners."))?],
                None => ops::burners(&ctx).into_iter().filter(|b| !b.closed).map(|b| b.address).collect(),
            };
            if targets.is_empty() {
                println!("{}", ui::dim("No open burners."));
            }
            for t in targets {
                let sp = (!a.json).then(|| ui::Spinner::start(&format!("Sweeping {t} back to the funder")));
                let r = ops::burner_close(&ctx, t).await.unwrap_or_else(|r| r.json());
                drop(sp);
                if a.json {
                    println!("{}", serde_json::to_string_pretty(&r).unwrap());
                } else {
                    print_close(&r);
                }
            }
            Ok(0)
        }
        "sweep" => {
            let token = a.rest.first().ok_or_else(|| fail("Say which token to sweep.", "uvsign burner sweep <token address> [--burner <address>]"))?;
            let token: Address = token.parse().map_err(|_| fail("That is not a token address.", "uvsign burner sweep <token address> [--burner <address>]"))?;
            let open: Vec<Address> = ops::burners(&ctx).into_iter().filter(|b| !b.closed).map(|b| b.address).collect();
            let burner = match a.value("--burner") {
                Some(b) => b.parse().map_err(|_| fail("--burner is not an address.", ""))?,
                None if open.len() == 1 => open[0],
                None => return Err(fail("More than one burner is open.", "Say which with --burner <address>.")),
            };
            let r = ops::burner_sweep(&ctx, burner, token).await.unwrap_or_else(|r| r.json());
            if a.json {
                println!("{}", serde_json::to_string_pretty(&r).unwrap());
            } else {
                print_close(&r);
            }
            Ok(0)
        }
        other => Err(fail(format!("Unknown burner command: {other}"), "Use: uvsign burner new | list | sweep | close")),
    }
}

fn print_close(r: &Value) {
    if r.get("status").and_then(Value::as_str) == Some("refused") {
        println!("{}", ui::fail_line(r["reason"].as_str().unwrap_or("")));
        return;
    }
    let mut lines = vec![];
    for x in r["returned"].as_array().into_iter().flatten() {
        let s = x["status"].as_str().unwrap_or("");
        let l = format!("{} → {}", x["amount"].as_str().unwrap_or(""), r["funder"].as_str().unwrap_or(""));
        lines.push(if s == "returned" { ui::ok_line(&l) } else { ui::fail_line(&format!("{l} ({s})")) });
    }
    if lines.is_empty() {
        lines.push(ui::dim("Nothing to return."));
    }
    lines.push(ui::dim(&format!("status: {}", r["status"].as_str().unwrap_or(""))));
    let title = if r.get("status").is_some() { "closed" } else { "swept" };
    print!("{}", ui::boxed(&format!("burner {} {title}", r["burner"].as_str().unwrap_or("")), &lines));
}

fn update_source(ctx: &Ctx) -> Option<update::Source> {
    if !ctx.tor {
        return Some(update::Source::official(None));
    }
    ctx.cfg.tor_proxy.starts_with("socks5h://").then(|| update::Source::official(Some(&ctx.cfg.tor_proxy)))
}

/// The notice goes to stderr only, never into a tool result.
pub async fn update_at_start(ctx: &Ctx) {
    if !ctx.cfg.update_check && !ctx.cfg.auto_update {
        return;
    }
    let Some(src) = update_source(ctx) else { return };
    let Some(v) = update::daily(&src, &ctx.home, ops::now()).await else { return };
    if !ctx.cfg.auto_update {
        eprintln!("uvsign: {}", update::notice(v));
        return;
    }
    let r = async {
        let sums = update::latest(&src).await?;
        let exe = update::current_exe()?;
        update::update_to(&src, &sums, &ctx.home, &exe, true).await?;
        Ok::<_, UpdateError>(sums.version)
    }
    .await;
    match r {
        Ok(v) => eprintln!(
            "uvsign: installed {v} (auto_update); it runs from the next time your MCP client starts uvsign. `uvsign update --rollback` goes back to {}.",
            update::CURRENT
        ),
        Err(e) => eprintln!("uvsign: {} Automatic update not done: {}.", update::notice(v), e.reason()),
    }
}

fn update_fail(e: UpdateError) -> Fail {
    let todo = match e {
        UpdateError::Network => "Check your connection (or Tor) and try again.",
        UpdateError::BadSignature | UpdateError::BadSums | UpdateError::ChecksumMismatch | UpdateError::Downgrade => {
            "Do not install this release by hand. Report it (SECURITY.md) and keep the version you have."
        }
        UpdateError::Busy => "Finish or reject the open confirmation, then run uvsign update again.",
        UpdateError::Io(_) => "If uvsign was installed by a package manager or into a system folder, update it the same way.",
        _ => "",
    };
    fail(format!("Update not installed: {}.", e.reason()), todo)
}

async fn update_cmd(a: &mut Args) -> Result<i32, Fail> {
    let ctx = load(a)?;
    let exe = update::current_exe().map_err(update_fail)?;
    if a.flag("--rollback") {
        let _idle = update::idle(&ctx.home).map_err(update_fail)?;
        update::rollback(&exe).map_err(|e| match e {
            UpdateError::NoPrevious => fail(format!("There is no previous version next to {}.", exe.display()), "uvsign keeps one after an update."),
            e => update_fail(e),
        })?;
        println!("{}", ui::ok_line(&format!("Rolled back: {} is the previous version again.", exe.display())));
        println!("  {}", ui::dim("Restart your MCP client so it runs it. uvsign update installs the latest again."));
        return Ok(0);
    }
    let check_only = a.flag("--check");
    let yes = a.flag("--yes") || a.flag("-y");
    let src = update_source(&ctx)
        .ok_or_else(|| fail("Tor mode refused: tor_proxy must be a socks5h:// URL.", "Fix tor_proxy in the config, or run without --tor."))?;
    if ctx.tor {
        tokio::net::TcpStream::connect(ctx.cfg.tor_proxy.trim_start_matches("socks5h://"))
            .await
            .map_err(|_| fail(format!("Tor is not reachable at {}.", ctx.cfg.tor_proxy), "Start Tor and try again, or run without --tor."))?;
    }
    let sp = (!a.json).then(|| ui::Spinner::start("Looking for a new release"));
    let sums = match update::latest(&src).await {
        Ok(s) => s,
        Err(e) => {
            drop(sp);
            return Err(update_fail(e));
        }
    };
    let current = Version::current();
    match update::refuse_old(sums.version, current) {
        Ok(()) => {}
        Err(UpdateError::UpToDate) => {
            if let Some(sp) = sp {
                sp.ok(&format!("uvsign {current} is the latest release"));
            } else {
                println!("{}", json!({"current": update::CURRENT, "latest": sums.version.to_string(), "available": false}));
            }
            return Ok(0);
        }
        Err(e) => {
            drop(sp);
            return Err(update_fail(e));
        }
    }
    let v = sums.version;
    let notes = update::changelog(&src, &sums).await.map(|c| update::changelog_excerpt(&c, current, 30)).unwrap_or_default();
    if a.json && (check_only || !yes) {
        println!("{}", json!({"current": update::CURRENT, "latest": v.to_string(), "available": true, "changes": notes}));
        return Ok(0);
    }
    if let Some(sp) = sp {
        sp.ok(&format!("uvsign {v} is available {}", ui::dim(&format!("· you have {current} · signature checked"))));
        if !notes.is_empty() {
            println!();
            for l in &notes {
                println!("  {}", ui::dim(l));
            }
            println!();
        }
    }
    if check_only {
        println!("{}", ui::dim("Install it with: uvsign update"));
        return Ok(0);
    }
    if !yes {
        if !(std::io::IsTerminal::is_terminal(&std::io::stdin()) && std::io::IsTerminal::is_terminal(&std::io::stdout())) {
            println!("{}", ui::dim("Run uvsign update --yes to install it."));
            return Ok(0);
        }
        if !ui::yes(&format!("Install uvsign {v}?"), false) {
            return Ok(0);
        }
    }
    let sp = (!a.json).then(|| ui::Spinner::start(&format!("Downloading uvsign {v}")));
    if let Err(e) = update::update_to(&src, &sums, &ctx.home, &exe, true).await {
        drop(sp);
        return Err(update_fail(e));
    }
    let prev = update::prev_path(&exe);
    if a.json {
        println!("{}", json!({"installed": v.to_string(), "path": exe, "previous": prev}));
        return Ok(0);
    }
    if let Some(sp) = sp {
        sp.ok(&format!("Installed uvsign {v} {}", ui::dim("· SHA-256 and release signature checked")));
    }
    println!("  {}", ui::dim(&format!("{current} is kept at {}; uvsign update --rollback restores it.", prev.display())));
    println!("  {}", ui::dim("MCP clients run the new version the next time they start uvsign (restart them)."));
    Ok(0)
}
