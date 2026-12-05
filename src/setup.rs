//! `uvsign setup` and the first-run wizard: MCP client config blocks, signer,
//! Tor.

use crate::{
    config::{Config, Ctx, SignerKind},
    keys, ops, ui,
};
use alloy_primitives::Address;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Client {
    ClaudeDesktop,
    ClaudeCode,
    Cursor,
}

impl Client {
    pub const ALL: [Client; 3] = [Client::ClaudeDesktop, Client::ClaudeCode, Client::Cursor];

    pub fn name(&self) -> &'static str {
        match self {
            Client::ClaudeDesktop => "Claude Desktop",
            Client::ClaudeCode => "Claude Code",
            Client::Cursor => "Cursor",
        }
    }

    /// The JSON config file it reads (Claude Code is set up with its CLI).
    pub fn config_path(&self) -> Option<PathBuf> {
        let home = PathBuf::from(std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?);
        match self {
            Client::ClaudeDesktop => {
                #[cfg(target_os = "macos")]
                return Some(home.join("Library/Application Support/Claude/claude_desktop_config.json"));
                #[cfg(target_os = "windows")]
                return std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join("Claude").join("claude_desktop_config.json"));
                #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                return Some(home.join(".config/Claude/claude_desktop_config.json"));
            }
            Client::Cursor => Some(home.join(".cursor").join("mcp.json")),
            Client::ClaudeCode => None,
        }
    }

    pub fn installed(&self) -> bool {
        match self {
            Client::ClaudeCode => on_path("claude").is_some(),
            c => c.config_path().and_then(|p| p.parent().map(Path::exists)).unwrap_or(false),
        }
    }
}

fn on_path(bin: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join(bin)).find(|p| p.is_file())
}

pub fn exe() -> String {
    std::env::current_exe().ok().and_then(|p| p.canonicalize().ok()).map(|p| p.display().to_string()).unwrap_or_else(|| "uvsign".into())
}

fn args(tor: bool) -> Vec<&'static str> {
    if tor {
        vec!["serve", "--tor"]
    } else {
        vec!["serve"]
    }
}

pub fn entry(tor: bool) -> Value {
    json!({"command": exe(), "args": args(tor)})
}

pub fn claude_code_command(tor: bool) -> String {
    format!("claude mcp add --scope user uvsign -- {} {}", shell_quote(&exe()), args(tor).join(" "))
}

fn shell_quote(s: &str) -> String {
    if s.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b)) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

pub fn print_blocks(ctx: &Ctx, as_json: bool) {
    let block = json!({"mcpServers": {"uvsign": entry(ctx.tor)}});
    if as_json {
        let v = json!({
            "configFile": ctx.home.join("config.toml"),
            "claudeDesktop": {"file": Client::ClaudeDesktop.config_path(), "merge": block},
            "cursor": {"file": Client::Cursor.config_path(), "merge": block},
            "claudeCode": {"command": claude_code_command(ctx.tor), "projectFile": ".mcp.json", "merge": block},
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return;
    }
    let pretty = serde_json::to_string_pretty(&block).unwrap();
    println!("{} {}\n", ui::accent("uvsign setup"), ui::dim(&format!("config: {}", ctx.home.join("config.toml").display())));
    for c in [Client::ClaudeDesktop, Client::Cursor] {
        let p = c.config_path().map(|p| p.display().to_string()).unwrap_or_default();
        println!("{} {}", ui::bold(c.name()), ui::dim(&format!("· merge into {p}")));
        println!("{pretty}\n");
    }
    println!("{} {}", ui::bold("Claude Code"), ui::dim("· run once (or put the block above in .mcp.json)"));
    println!("{}\n", claude_code_command(ctx.tor));
    println!("{}", ui::dim("Restart the client afterwards. Run `uvsign` with no arguments for the guided setup."));
}

fn diff(old: Option<&Value>, new: &Value) -> Vec<String> {
    let lines = |v: &Value| serde_json::to_string_pretty(&json!({"uvsign": v})).unwrap().lines().map(String::from).collect::<Vec<_>>();
    let mut out = vec![];
    if let Some(o) = old {
        out.extend(lines(o).into_iter().map(|l| ui::red(&format!("- {l}"))));
    }
    out.extend(lines(new).into_iter().map(|l| ui::accent(&format!("+ {l}"))));
    out
}

/// Merges our entry into a client's JSON file, after showing the diff and asking.
fn write_client(path: &Path, tor: bool) -> Result<bool, String> {
    let mut doc: Value = match std::fs::read_to_string(path) {
        Ok(s) if !s.trim().is_empty() => serde_json::from_str(&s).map_err(|_| format!("{} is not valid JSON; not touching it", path.display()))?,
        _ => json!({}),
    };
    if !doc.is_object() {
        return Err(format!("{} is not a JSON object; not touching it", path.display()));
    }
    let new = entry(tor);
    let old = doc.get("mcpServers").and_then(|m| m.get("uvsign")).cloned();
    if old.as_ref() == Some(&new) {
        println!("{}", ui::ok_line(&format!("{} already has uvsign", path.display())));
        return Ok(true);
    }
    println!("\n  {}", ui::dim(&path.display().to_string()));
    for l in diff(old.as_ref(), &new) {
        println!("  {l}");
    }
    if !ui::yes("Write this change?", true) {
        return Ok(false);
    }
    if path.exists() {
        let bak = path.with_extension(format!("json.bak-{}", ops::now()));
        std::fs::copy(path, &bak).map_err(|e| format!("backup failed: {e}"))?;
        println!("{}", ui::dim(&format!("  backup: {}", bak.display())));
    } else if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    let servers = doc.as_object_mut().unwrap().entry("mcpServers").or_insert_with(|| json!({}));
    servers.as_object_mut().ok_or("mcpServers is not an object")?.insert("uvsign".into(), new);
    std::fs::write(path, serde_json::to_string_pretty(&doc).unwrap() + "\n").map_err(|e| e.to_string())?;
    println!("{}", ui::ok_line(&format!("wrote {}", path.display())));
    Ok(true)
}

fn ask_address(q: &str) -> Address {
    loop {
        match ui::input(q, "0x…").parse::<Address>() {
            Ok(a) if !a.is_zero() => return a,
            _ => println!("  {}", ui::red("That is not an address (0x and 40 hex digits).")),
        }
    }
}

fn ask_password(confirm: bool) -> Zeroizing<String> {
    loop {
        let p = Zeroizing::new(rpassword::prompt_password(format!("{} {} ", ui::accent("?"), ui::bold("Keystore password"))).unwrap_or_default());
        if p.len() < 8 {
            println!("  {}", ui::red("Use at least 8 characters."));
            continue;
        }
        if confirm {
            let q = Zeroizing::new(rpassword::prompt_password(format!("{} {} ", ui::accent("?"), ui::bold("Again"))).unwrap_or_default());
            if *q != *p {
                println!("  {}", ui::red("They do not match."));
                continue;
            }
        }
        return p;
    }
}

pub fn keystore_flow(cfg: &mut Config, home: &Path, import: Option<bool>) -> Result<Address, String> {
    let choice = match import {
        Some(false) => 0,
        Some(true) => 1,
        None => ui::select("Keystore", &[("Create a new key", "a fresh key, encrypted on this computer"), ("Import a private key", "typed into a hidden prompt"), ("Use an existing keystore file", "e.g. from cast wallet or geth")]),
    };
    let path = home.join("keystore.json");
    let addr = match choice {
        0 => {
            let pw = ask_password(true);
            keys::new_keystore(&path, &pw).map_err(|e| e.reason().to_string())?
        }
        1 => {
            let key = Zeroizing::new(rpassword::prompt_password(format!("{} {} ", ui::accent("?"), ui::bold("Private key (hidden)"))).unwrap_or_default());
            let pw = ask_password(true);
            keys::import_keystore(&path, &key, &pw).map_err(|e| e.reason().to_string())?
        }
        _ => {
            let p = PathBuf::from(ui::input("Keystore file", "path"));
            let pw = ask_password(false);
            let s = keys::open_keystore(&p, &pw).map_err(|e| e.reason().to_string())?;
            cfg.keystore = Some(p);
            cfg.address = Some(s.address());
            cfg.signer = SignerKind::Keystore;
            return Ok(s.address());
        }
    };
    cfg.keystore = Some(path);
    cfg.address = Some(addr);
    cfg.signer = SignerKind::Keystore;
    Ok(addr)
}

async fn main_wallet(cfg: &mut Config, home: &Path) -> Result<(), String> {
    let mut opts = vec![("Browser wallet", "MetaMask, Rabby, Coinbase Wallet, … through a local page"), ("Ledger", "the device screen confirms")];
    let trezor = cfg!(feature = "trezor");
    opts.push(("Trezor", if trezor { "the device screen confirms (swaps and funding)" } else { "not in this build (cargo install --features trezor)" }));
    opts.push(("Keystore file", "an encrypted key on this computer; password per signature"));
    loop {
        match ui::select("How do you sign?", &opts) {
            0 => {
                cfg.signer = SignerKind::Browser;
                cfg.address = Some(ask_address("Your wallet address"));
            }
            1 => {
                cfg.signer = SignerKind::Ledger;
                let sp = ui::Spinner::start("Reading the address from your Ledger (unlock it, open the Ethereum app)");
                let ctx = Ctx::new(cfg.clone(), home.to_path_buf(), false);
                match ops::hardware(&ctx, 1).await {
                    Ok(s) => {
                        sp.ok(&format!("Ledger account {}", s.address()));
                        cfg.address = Some(s.address());
                    }
                    Err(_) => {
                        sp.fail("Could not read the Ledger");
                        cfg.address = Some(ask_address("Your Ledger address"));
                    }
                }
            }
            2 if !trezor => {
                println!("  {}", ui::dim("This build has no Trezor support. Pick another, or reinstall with --features trezor."));
                continue;
            }
            2 => {
                cfg.signer = SignerKind::Trezor;
                cfg.address = Some(ask_address("Your Trezor address"));
            }
            _ => {
                keystore_flow(cfg, home, None)?;
            }
        }
        return Ok(());
    }
}

pub async fn wizard(home: &Path) -> Result<(), String> {
    let mut cfg = Config::load(home).unwrap_or_default();
    print!(
        "{}",
        ui::boxed(
            "uvsign",
            &[
                "The local signer for uvmcp.".into(),
                ui::dim("Your agent builds swaps with uvmcp; uvsign checks each one here and you approve it."),
                ui::dim("Your key never leaves this computer."),
            ]
        )
    );
    println!();
    let mode = ui::select(
        "What should your agent be able to do?",
        &[
            ("Ask me every time", "you approve each transaction"),
            ("Burner wallet", "a small funded hot wallet the agent uses alone; most you can lose = what you fund"),
            ("Budget", "the agent swaps from your wallet within on-chain limits; most you can lose = the budget (on Base: about cap × (tolerance + oracle gap))"),
        ],
    );
    println!();
    main_wallet(&mut cfg, home).await?;
    let addr = cfg.address.unwrap_or_default();
    println!("{}", ui::ok_line(&format!("Main wallet {addr}")));
    let ctx = Ctx::new(cfg.clone(), home.to_path_buf(), false);
    let mut extra = vec![];
    match mode {
        1 => extra.push(format!("Create a burner when you need one: {}", ui::accent("uvsign burner new --fund 50 USDC --expires 24h"))),
        2 => {
            let a = ops::agent_key_new(&ctx).map_err(|r| r.reason.to_string())?;
            println!("{}", ui::ok_line(&format!("Agent key {a}")));
            extra.push("Ask your agent to set up a budget (limits_build, then sign_limits).".into());
        }
        _ => {}
    }
    println!();
    let tor = ui::yes("Route everything through Tor? (needs Tor running on 127.0.0.1:9050)", false);
    if tor {
        let o = ui::input("uvmcp onion URL", "leave empty to set later");
        if !o.is_empty() {
            cfg.onion_url = Some(o);
        }
    }
    cfg.save(home).map_err(|e| format!("could not save the config: {e}"))?;
    println!("{}", ui::ok_line(&format!("Saved {}", home.join("config.toml").display())));
    println!();
    let found: Vec<Client> = Client::ALL.into_iter().filter(Client::installed).collect();
    let opts: Vec<(&str, &str)> = Client::ALL.iter().map(|c| (c.name(), if found.contains(c) { "found" } else { "not found" })).chain([("Skip", "print the config with uvsign setup later")]).collect();
    let pick = ui::select("Which app runs your agent?", &opts);
    let mut client_name = "your MCP client";
    if pick < 3 {
        let c = Client::ALL[pick];
        client_name = c.name();
        match c {
            Client::ClaudeCode => {
                let cmd = claude_code_command(tor);
                println!("\n  {}", ui::accent(&cmd));
                if on_path("claude").is_some() && ui::yes("Run it now?", true) {
                    let mut it = vec!["mcp", "add", "--scope", "user", "uvsign", "--"];
                    let exe = exe();
                    it.push(&exe);
                    it.extend(args(tor));
                    let ok = std::process::Command::new("claude").args(&it).status().is_ok_and(|s| s.success());
                    println!("{}", if ok { ui::ok_line("Added to Claude Code") } else { ui::fail_line("claude mcp add failed; run the command above yourself") });
                }
            }
            _ => {
                if let Some(p) = c.config_path() {
                    if let Err(e) = write_client(&p, tor) {
                        ui::error(&e, "Run `uvsign setup` and add the block by hand.");
                    }
                }
            }
        }
    }
    println!();
    let mut lines = vec![
        format!("{} {}", ui::accent("✓"), ui::bold("You're ready.")),
        String::new(),
        format!("Restart {client_name}, then try:"),
        ui::accent("  \"Swap 10 USDC for ETH on Base with uvmcp and send it with uvsign.\""),
        String::new(),
        ui::dim("uvsign status    check the connection, chains and wallets"),
        ui::dim("uvsign setup     print the client config again"),
    ];
    lines.extend(extra.into_iter().map(|e| ui::dim(&e)));
    print!("{}", ui::boxed("ready", &lines));
    Ok(())
}
