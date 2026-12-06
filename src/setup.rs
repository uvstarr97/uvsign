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
    GeminiCli,
    Codex,
    OpenCode,
    Hermes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    JsonFile,
    Command,
    Print,
}

impl Client {
    pub const ALL: [Client; 7] =
        [Client::ClaudeDesktop, Client::ClaudeCode, Client::Cursor, Client::GeminiCli, Client::Codex, Client::OpenCode, Client::Hermes];

    pub fn name(&self) -> &'static str {
        match self {
            Client::ClaudeDesktop => "Claude Desktop",
            Client::ClaudeCode => "Claude Code",
            Client::Cursor => "Cursor",
            Client::GeminiCli => "Gemini CLI",
            Client::Codex => "Codex CLI",
            Client::OpenCode => "OpenCode",
            Client::Hermes => "Hermes Agent",
        }
    }

    pub fn how(&self) -> How {
        match self {
            Client::ClaudeDesktop | Client::Cursor | Client::GeminiCli => How::JsonFile,
            Client::ClaudeCode | Client::Codex | Client::OpenCode => How::Command,
            Client::Hermes => How::Print,
        }
    }

    pub fn config_path(&self) -> Option<PathBuf> {
        let home = user_home()?;
        match self {
            Client::ClaudeDesktop => {
                #[cfg(target_os = "macos")]
                return Some(home.join("Library/Application Support/Claude/claude_desktop_config.json"));
                #[cfg(target_os = "windows")]
                return claude_desktop_windows();
                #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                return Some(home.join(".config/Claude/claude_desktop_config.json"));
            }
            Client::Cursor => Some(home.join(".cursor").join("mcp.json")),
            Client::GeminiCli => Some(home.join(".gemini").join("settings.json")),
            _ => None,
        }
    }

    pub fn bin(&self) -> Option<&'static str> {
        match self {
            Client::ClaudeCode => Some("claude"),
            Client::Codex => Some("codex"),
            Client::OpenCode => Some("opencode"),
            Client::Hermes => Some("hermes"),
            _ => None,
        }
    }

    pub fn add_args(&self, exe: &str, tor: bool) -> Vec<String> {
        let mut v: Vec<String> = match self {
            Client::ClaudeCode => vec!["mcp", "add", "--scope", "user", "uvsign", "--", exe],
            Client::Codex => vec!["mcp", "add", "uvsign", "--", exe],
            Client::OpenCode => vec!["mcp", "add", "--global", "uvsign", "--", exe],
            Client::Hermes => vec!["mcp", "add", "uvsign", "--command", exe, "--args"],
            _ => return vec![],
        }
        .into_iter()
        .map(String::from)
        .collect();
        v.extend(args(tor).into_iter().map(String::from));
        v
    }

    pub fn add_command(&self, tor: bool) -> Option<String> {
        let bin = self.bin()?;
        Some(std::iter::once(bin.to_string()).chain(self.add_args(&exe(), tor).iter().map(|a| shell_quote(a))).collect::<Vec<_>>().join(" "))
    }

    pub fn snippet(&self, tor: bool) -> String {
        let exe = exe();
        let a = args(tor);
        match self {
            Client::Codex => {
                let list = a.iter().map(|x| toml::Value::String(x.to_string()).to_string()).collect::<Vec<_>>().join(", ");
                format!("[mcp_servers.uvsign]\ncommand = {}\nargs = [{list}]\n", toml::Value::String(exe))
            }
            // Single-quoted YAML has no escapes; a quote is doubled.
            Client::Hermes => {
                let q = |x: &str| format!("'{}'", x.replace('\'', "''"));
                format!("mcp_servers:\n  uvsign:\n    command: {}\n    args: [{}]\n", q(&exe), a.iter().map(|x| q(x)).collect::<Vec<_>>().join(", "))
            }
            Client::OpenCode => {
                let mut cmd = vec![exe];
                cmd.extend(a.iter().map(|x| x.to_string()));
                serde_json::to_string_pretty(&json!({"mcp": {"servers": {"uvsign": {"type": "local", "command": cmd}}}})).unwrap() + "\n"
            }
            _ => serde_json::to_string_pretty(&json!({"mcpServers": {"uvsign": entry(tor)}})).unwrap() + "\n",
        }
    }

    pub fn installed(&self) -> bool {
        match self {
            Client::GeminiCli => on_path("gemini").is_some() || self.config_path().and_then(|p| p.parent().map(Path::exists)).unwrap_or(false),
            Client::Hermes => on_path("hermes").is_some() || user_home().is_some_and(|h| h.join(".hermes").exists()),
            c if c.how() == How::JsonFile => c.config_path().and_then(|p| p.parent().map(Path::exists)).unwrap_or(false),
            c => c.bin().and_then(on_path).is_some(),
        }
    }
}

/// `USERPROFILE` on Windows: a `HOME` from Git Bash or MSYS may be a Unix-style path.
fn user_home() -> Option<PathBuf> {
    #[cfg(windows)]
    let h = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
    #[cfg(not(windows))]
    let h = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    h.filter(|h| !h.is_empty()).map(PathBuf::from)
}

/// The Microsoft Store build keeps it under its package's `LocalCache\Roaming\Claude`.
#[cfg(windows)]
fn claude_desktop_windows() -> Option<PathBuf> {
    let file = "claude_desktop_config.json";
    let classic = std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join("Claude"));
    if classic.as_ref().is_some_and(|d| d.exists()) {
        return classic.map(|d| d.join(file));
    }
    let packages = PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("Packages");
    let msix = std::fs::read_dir(packages).ok().into_iter().flatten().flatten().find_map(|e| {
        let d = e.path().join("LocalCache").join("Roaming").join("Claude");
        (e.file_name().to_string_lossy().starts_with("Claude_") && d.is_dir()).then_some(d)
    });
    msix.or(classic).map(|d| d.join(file))
}

/// On Windows also PATHEXT variants: npm installs `claude.cmd`.
fn on_path(bin: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    let names: Vec<String> = {
        let ext = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
        ext.split(';').filter(|e| !e.is_empty()).map(|e| format!("{bin}{}", e.to_ascii_lowercase())).collect()
    };
    #[cfg(not(windows))]
    let names = [bin.to_string()];
    std::env::split_paths(&std::env::var_os("PATH")?).flat_map(|d| names.iter().map(move |n| d.join(n))).find(|p| p.is_file())
}

pub fn exe() -> String {
    std::env::current_exe().ok().and_then(|p| p.canonicalize().ok()).map(|p| plain_path(&p.display().to_string())).unwrap_or_else(|| "uvsign".into())
}

pub fn plain_path(p: &str) -> String {
    if let Some(rest) = p.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = p.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        p.to_string()
    }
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
    Client::ClaudeCode.add_command(tor).unwrap_or_default()
}

pub fn shell_quote(s: &str) -> String {
    if s.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b)) {
        s.to_string()
    } else if cfg!(windows) {
        format!("\"{s}\"")
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

pub fn print_blocks(ctx: &Ctx, as_json: bool) {
    let block = json!({"mcpServers": {"uvsign": entry(ctx.tor)}});
    if as_json {
        let file = |c: Client| json!({"file": c.config_path(), "merge": block});
        let cmd = |c: Client| json!({"command": c.add_command(ctx.tor), "snippet": c.snippet(ctx.tor)});
        let v = json!({
            "configFile": ctx.home.join("config.toml"),
            "claudeDesktop": file(Client::ClaudeDesktop),
            "cursor": file(Client::Cursor),
            "geminiCli": file(Client::GeminiCli),
            "claudeCode": {"command": claude_code_command(ctx.tor), "projectFile": ".mcp.json", "merge": block},
            "codex": cmd(Client::Codex),
            "openCode": cmd(Client::OpenCode),
            "hermes": cmd(Client::Hermes),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return;
    }
    let pretty = serde_json::to_string_pretty(&block).unwrap();
    println!("{} {}\n", ui::accent("uvsign setup"), ui::dim(&format!("config: {}", ctx.home.join("config.toml").display())));
    for c in Client::ALL {
        match c.how() {
            How::JsonFile => {
                let p = c.config_path().map(|p| p.display().to_string()).unwrap_or_default();
                println!("{} {}", ui::bold(c.name()), ui::dim(&format!("· merge into {p}")));
                println!("{pretty}\n");
            }
            _ => {
                let hint = match c {
                    Client::ClaudeCode => "· run once (or put the Claude Desktop block in .mcp.json)",
                    Client::Codex => "· run once, or add to ~/.codex/config.toml:",
                    Client::OpenCode => "· run once, or add to ~/.config/opencode/opencode.json (OpenCode 2.x layout; what `opencode mcp add` 2.2 writes):",
                    _ => "· run once (it asks which tools to allow), or add to ~/.hermes/config.yaml:",
                };
                println!("{} {}", ui::bold(c.name()), ui::dim(hint));
                println!("{}", c.add_command(ctx.tor).unwrap_or_default());
                if c != Client::ClaudeCode {
                    print!("{}", c.snippet(ctx.tor));
                }
                println!();
            }
        }
    }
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

/// Keeps key order (serde_json's `preserve_order` is crate-wide).
#[derive(Debug, Clone)]
enum Ordered {
    Scalar(Value),
    Array(Vec<Ordered>),
    Object(Vec<(String, Ordered)>),
}

impl<'de> serde::Deserialize<'de> for Ordered {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Ordered;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Ordered, E> {
                Ok(Ordered::Scalar(v.into()))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Ordered, E> {
                Ok(Ordered::Scalar(v.into()))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Ordered, E> {
                Ok(Ordered::Scalar(v.into()))
            }
            fn visit_f64<E>(self, v: f64) -> Result<Ordered, E> {
                Ok(Ordered::Scalar(v.into()))
            }
            fn visit_str<E>(self, v: &str) -> Result<Ordered, E> {
                Ok(Ordered::Scalar(v.into()))
            }
            fn visit_unit<E>(self) -> Result<Ordered, E> {
                Ok(Ordered::Scalar(Value::Null))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut a: A) -> Result<Ordered, A::Error> {
                let mut v = vec![];
                while let Some(x) = a.next_element()? {
                    v.push(x);
                }
                Ok(Ordered::Array(v))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut a: A) -> Result<Ordered, A::Error> {
                let mut v: Vec<(String, Ordered)> = vec![];
                while let Some((k, x)) = a.next_entry::<String, Ordered>()? {
                    v.retain(|(e, _)| *e != k);
                    v.push((k, x));
                }
                Ok(Ordered::Object(v))
            }
        }
        d.deserialize_any(V)
    }
}

impl serde::Serialize for Ordered {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{SerializeMap, SerializeSeq};
        match self {
            Ordered::Scalar(v) => v.serialize(s),
            Ordered::Array(a) => {
                let mut q = s.serialize_seq(Some(a.len()))?;
                for x in a {
                    q.serialize_element(x)?;
                }
                q.end()
            }
            Ordered::Object(o) => {
                let mut m = s.serialize_map(Some(o.len()))?;
                for (k, x) in o {
                    m.serialize_entry(k, x)?;
                }
                m.end()
            }
        }
    }
}

pub fn merge_client(existing: Option<&str>, new: &Value) -> Result<(String, Option<Value>), String> {
    let mut doc = match existing {
        Some(s) if !s.trim().is_empty() => serde_json::from_str(s).map_err(|_| "is not valid JSON; not touching it".to_string())?,
        _ => Ordered::Object(vec![]),
    };
    let Ordered::Object(top) = &mut doc else { return Err("is not a JSON object; not touching it".into()) };
    if !top.iter().any(|(k, _)| k == "mcpServers") {
        top.push(("mcpServers".into(), Ordered::Object(vec![])));
    }
    let Some((_, Ordered::Object(servers))) = top.iter_mut().find(|(k, _)| k == "mcpServers") else {
        return Err("has an mcpServers that is not an object; not touching it".into());
    };
    let ours: Ordered = serde_json::from_value(new.clone()).map_err(|e| e.to_string())?;
    let old = match servers.iter_mut().find(|(k, _)| k == "uvsign") {
        Some((_, slot)) => Some(serde_json::to_value(std::mem::replace(slot, ours)).map_err(|e| e.to_string())?),
        None => {
            servers.push(("uvsign".into(), ours));
            None
        }
    };
    Ok((serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())? + "\n", old))
}

fn write_client(path: &Path, tor: bool) -> Result<bool, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => Some(t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("{} could not be read ({e}); not touching it", path.display())),
    };
    let new = entry(tor);
    let (merged, old) = merge_client(text.as_deref(), &new).map_err(|e| format!("{} {e}", path.display()))?;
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
    replace_file(path, merged.as_bytes()).map_err(|e| format!("could not write {}: {e}", path.display()))?;
    println!("{}", ui::ok_line(&format!("wrote {}", path.display())));
    Ok(true)
}

pub fn replace_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let target = if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) { std::fs::canonicalize(path)? } else { path.to_path_buf() };
    let dir = target.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = target.file_name().ok_or_else(|| std::io::Error::other("no file name"))?;
    let tmp = dir.join(format!(".{}.{}.tmp", name.to_string_lossy(), *keys::random_hex(8)));
    let res = (|| {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        // Created owner-only: nobody else can open it before the old file's mode is copied.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = o.open(&tmp)?;
        if let Ok(m) = std::fs::metadata(&target) {
            std::fs::set_permissions(&tmp, m.permissions())?;
        }
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &target)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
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

/// `None` when there is no terminal to ask on.
pub fn ask_secret(label: &str, new: bool) -> Option<Zeroizing<String>> {
    loop {
        let p = Zeroizing::new(rpassword::prompt_password(format!("{} {} ", ui::accent("?"), ui::bold(label))).ok()?);
        if !new {
            return Some(p);
        }
        if p.len() < 12 {
            println!("  {}", ui::red("Use at least 12 characters, e.g. four random words."));
            continue;
        }
        let q = Zeroizing::new(rpassword::prompt_password(format!("{} {} ", ui::accent("?"), ui::bold("Again"))).ok()?);
        if *q != *p {
            println!("  {}", ui::red("They do not match."));
            continue;
        }
        return Some(p);
    }
}

const NO_TERMINAL: &str = "no terminal to ask for the hot-key password on";

/// Unlocks the hot keys in the terminal before a new one is made; they must already be bound to
/// the configured main address. Sets up the hot-key password if there is none yet.
pub async fn hot_password_for_new(ctx: &Ctx) -> Result<(), String> {
    if ctx.hot.lock().unwrap().is_some() {
        return Ok(());
    }
    if !crate::seal::exists(&ctx.home) {
        if !ops::first_migration(ctx) {
            return Err("the hot-key binding file is missing while hot keys or sealed burners exist; run uvsign hot-keys lock".into());
        }
        return hot_bind(ctx).await;
    }
    let main = ctx.user().ok_or("set your main address first: run uvsign")?;
    for _ in 0..3 {
        let pw = ask_secret("Hot-key password", false).ok_or(NO_TERMINAL)?;
        match ops::hot_unlock(ctx, &pw) {
            Ok(u) if u.anchor == main => return Ok(()),
            Ok(u) => {
                *ctx.hot.lock().unwrap() = None;
                return Err(format!(
                    "your hot keys are bound to {}, but config.toml names {main}; if you changed it yourself, run uvsign hot-keys lock",
                    u.anchor
                ));
            }
            Err(keys::KeyError::WrongPassword) => println!("  {}", ui::red("That is not the hot-key password.")),
            Err(e) => return Err(e.reason().into()),
        }
    }
    Err("the hot-key password was wrong three times".into())
}

/// Asks for the hot-key password (a new one if there is none) and binds the hot keys to the
/// configured main address: the person confirms any change by typing, and the main wallet signs.
pub async fn hot_bind(ctx: &Ctx) -> Result<(), String> {
    let main = ctx.user().ok_or("set your main address first: run uvsign")?;
    let exists = crate::seal::exists(&ctx.home);
    let locked: Vec<_> = ops::hot_keys(ctx).into_iter().filter(|k| !k.has_pass_file()).collect();
    if !exists {
        println!(
            "  {}",
            ui::dim("Hot keys (agent key, burners) are encrypted with a hot-key password. uvsign keeps it in memory only and asks for it once per run.")
        );
        println!("  {}", ui::dim("Use a password of its own: not your keystore's, and not one you use elsewhere."));
    }
    let mut tries = 0;
    let (pw, bound) = loop {
        tries += 1;
        if tries > 3 {
            return Err("the hot-key password was wrong three times".into());
        }
        let fresh = !exists && locked.is_empty();
        let pw = ask_secret(if fresh { "New hot-key password" } else { "Hot-key password" }, fresh).ok_or(NO_TERMINAL)?;
        if fresh {
            let main_ks = ctx.cfg.keystore.as_ref().filter(|_| ctx.cfg.signer == SignerKind::Keystore);
            if main_ks.is_some_and(|ks| keys::open_keystore(ks, &pw).is_ok()) {
                println!("  {}", ui::red("That is your main keystore's password. Choose another one."));
                tries -= 1;
                continue;
            }
            break (pw, None);
        }
        let ok = if exists {
            match crate::seal::open_key(&ctx.home, &pw) {
                Ok((_, bound)) => Some(bound),
                Err(keys::KeyError::WrongPassword) => None,
                Err(e) => return Err(e.reason().into()),
            }
        } else {
            locked[0].open(Some(&pw)).is_ok().then_some(None)
        };
        if let Some(bound) = ok {
            break (pw, bound);
        }
        println!("  {}", ui::red("That is not the hot-key password."));
    };
    let salt = crate::seal::salt(&ctx.home);
    match (exists, bound) {
        (true, None) => Err(format!(
            "the hot-key binding file in {} was modified by another program, so uvsign cannot tell which address your hot keys belong to. Start with new hot keys (see SECURITY.md, \"An agent with a shell\")",
            ctx.home.display()
        )),
        (true, Some(old)) if old == main => {
            ops::hot_setup(ctx, &pw, main, keys::HOT_LOG_N, salt, &[], &[]).map_err(|e| e.reason().to_string())
        }
        (true, Some(old)) => {
            println!();
            println!("  {}", ui::red(&format!("CHANGE where hot-key funds go: {old} → {main}")));
            println!("  {}", ui::dim("Only continue if you changed your main address yourself. Another program can edit config.toml."));
            println!("  {}", ui::dim(&format!("Both wallets sign: first {old}, the one the hot keys belong to now, then {main}.")));
            let tail = format!("{main:x}");
            let tail = &tail[tail.len() - 6..];
            let typed = ui::input(&format!("Type the last 6 characters of {main} to confirm, or press Enter to cancel"), "");
            if !typed.trim().eq_ignore_ascii_case(tail) {
                return Err("the hot keys were not rebound".into());
            }
            let mut old_ctx = ctx.clone();
            old_ctx.cfg.address = Some(old);
            match ctx.cfg.signer {
                SignerKind::Keystore => {
                    let p = ui::input(&format!("Keystore file of {old}"), "Enter for the configured one");
                    if !p.trim().is_empty() {
                        old_ctx.cfg.keystore = Some(PathBuf::from(p.trim()));
                    }
                }
                SignerKind::Ledger | SignerKind::Trezor => {
                    let i = ui::input(&format!("Account index of {old}"), "Enter for the configured one");
                    if let Ok(i) = i.trim().parse() {
                        old_ctx.cfg.hd_index = i;
                    }
                }
                SignerKind::Browser => println!("  {}", ui::dim(&format!("Switch your wallet to {old} for the first page."))),
            }
            let from_old =
                ops::sign_rebind(&old_ctx, salt, main).await.map_err(|r| format!("the wallet the hot keys belong to did not sign the move: {}", r.reason))?;
            let sig = ops::sign_binding(ctx, salt, Some(old)).await.map_err(|r| format!("your main wallet did not sign the binding: {}", r.reason))?;
            ops::hot_setup(ctx, &pw, main, keys::HOT_LOG_N, salt, &sig, &from_old).map_err(|e| e.reason().to_string())
        }
        (false, _) => {
            println!("  {}", ui::dim(&format!("Burner funds will only ever be returned to your main address {main}.")));
            if !ui::yes(&format!("Bind your hot keys to {main}? Your main wallet signs this on the confirm page."), false) {
                return Err("the hot keys were not bound".into());
            }
            let sig = ops::sign_binding(ctx, salt, None).await.map_err(|r| format!("your main wallet did not sign the binding: {}", r.reason))?;
            ops::hot_setup(ctx, &pw, main, keys::HOT_LOG_N, salt, &sig, &[]).map_err(|e| e.reason().to_string())
        }
    }
}

pub fn keystore_flow(cfg: &mut Config, home: &Path, import: Option<bool>) -> Result<Address, String> {
    let choice = match import {
        Some(false) => 0,
        Some(true) => 1,
        None => ui::select(
            "Keystore",
            &[
                ("Create a new key", "a fresh key, encrypted on this computer"),
                ("Import a private key", "typed into a hidden prompt"),
                ("Use an existing keystore file", "e.g. from cast wallet or geth"),
            ],
        ),
    };
    let path = home.join("keystore.json");
    let addr = match choice {
        0 => {
            let pw = ask_password(true);
            keys::store_keystore(&path, &keys::random_key(), &pw, keys::STRONG_LOG_N).map_err(|e| e.reason().to_string())?
        }
        1 => {
            let key = Zeroizing::new(rpassword::prompt_password(format!("{} {} ", ui::accent("?"), ui::bold("Private key (hidden)"))).unwrap_or_default());
            let key = keys::parse_private_key(&key).map_err(|e| e.reason().to_string())?;
            let pw = ask_password(true);
            keys::store_keystore(&path, &key, &pw, keys::STRONG_LOG_N).map_err(|e| e.reason().to_string())?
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
    crate::config::check_home(home)?;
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
            (
                "Budget",
                "the agent swaps from your wallet within on-chain limits; most you can lose = the budget (on Base: about cap × (tolerance + oracle gap))",
            ),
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
            if !ops::agent_key(&ctx).exists() {
                hot_password_for_new(&ctx).await?;
            }
            let a = ops::agent_key_new(&ctx, false).map_err(|r| r.reason.to_string())?;
            println!("{}", ui::ok_line(&format!("Agent key {a}")));
            extra.push("Ask your agent to set up a budget (limits_build, then sign_limits).".into());
        }
        _ => {}
    }
    println!();
    let tor = ui::yes("Route everything through Tor? (needs the tor service on 127.0.0.1:9050; Tor Browser uses 9150, see the README)", false);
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
    let opts: Vec<(&str, &str)> = Client::ALL
        .iter()
        .map(|c| (c.name(), if found.contains(c) { "found" } else { "not found" }))
        .chain([("Skip", "print the config with uvsign setup later")])
        .collect();
    let pick = ui::select("Which app runs your agent?", &opts);
    let mut client_name = "your MCP client";
    if pick < Client::ALL.len() {
        let c = Client::ALL[pick];
        client_name = c.name();
        match c.how() {
            How::JsonFile => {
                if let Some(p) = c.config_path() {
                    if let Err(e) = write_client(&p, tor) {
                        ui::error(&e, "Run `uvsign setup` and add the block by hand.");
                    }
                }
            }
            How::Command => {
                println!("\n  {}", ui::accent(&c.add_command(tor).unwrap_or_default()));
                if let Some(bin) = c.bin().and_then(on_path).filter(|_| ui::yes("Run it now?", true)) {
                    let ok = std::process::Command::new(bin).args(c.add_args(&exe(), tor)).status().is_ok_and(|s| s.success());
                    let fail = format!("{} mcp add failed; run the command above yourself", c.bin().unwrap_or_default());
                    println!("{}", if ok { ui::ok_line(&format!("Added to {}", c.name())) } else { ui::fail_line(&fail) });
                }
            }
            How::Print => {
                println!("\n  {}", ui::dim("Run this (it asks which of uvsign's tools to allow):"));
                println!("  {}", ui::accent(&c.add_command(tor).unwrap_or_default()));
                println!("  {}", ui::dim("or add this to ~/.hermes/config.yaml (merge it if mcp_servers: is already there):"));
                for l in c.snippet(tor).lines() {
                    println!("  {l}");
                }
            }
        }
    }
    println!();
    let mut lines = vec![
        format!("{} {}", ui::accent(ui::tick()), ui::bold("You're ready.")),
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
