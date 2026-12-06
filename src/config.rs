use crate::{
    chains::{self, Chain},
    rpc::{http_client, Rpc},
    verify::{self, Refusal},
};
use alloy_primitives::Address;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

pub const DEFAULT_SERVER: &str = "https://mcp.uvstack.xyz/mcp";
pub const DEFAULT_TOR_PROXY: &str = "socks5h://127.0.0.1:9050";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignerKind {
    #[default]
    Keystore,
    Ledger,
    Trezor,
    Browser,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub server_url: String,
    pub onion_url: Option<String>,
    pub tor_proxy: String,
    #[serde(rename = "ref")]
    pub ref_code: Option<String>,
    pub signer: SignerKind,
    pub address: Option<Address>,
    pub keystore: Option<PathBuf>,
    pub hd_index: usize,
    pub confirm_timeout_secs: u64,
    pub open_browser: bool,
    /// Basis points below Chainlink and the own quote; at most 300 is used.
    pub price_tolerance_bps: u64,
    pub unpriced_max_usd: f64,
    pub tx_seen_timeout_secs: u64,
    pub rpc: BTreeMap<String, String>,
    pub routers: BTreeMap<String, Address>,
    pub update_check: bool,
    pub auto_update: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            server_url: DEFAULT_SERVER.into(),
            onion_url: None,
            tor_proxy: DEFAULT_TOR_PROXY.into(),
            ref_code: None,
            signer: SignerKind::Keystore,
            address: None,
            keystore: None,
            hd_index: 0,
            confirm_timeout_secs: 300,
            open_browser: true,
            price_tolerance_bps: 100,
            unpriced_max_usd: 25.0,
            tx_seen_timeout_secs: 90,
            rpc: BTreeMap::new(),
            routers: BTreeMap::new(),
            update_check: true,
            auto_update: false,
        }
    }
}

/// Windows: `%LOCALAPPDATA%`, not roaming: it holds hot-key passwords.
pub fn home() -> PathBuf {
    if let Some(h) = std::env::var_os("UVSIGN_HOME") {
        return PathBuf::from(h);
    }
    #[cfg(windows)]
    {
        let local = crate::win::local_app_data()
            .or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from))
            .or_else(|| std::env::var_os("USERPROFILE").map(|u| PathBuf::from(u).join("AppData").join("Local")));
        if let Some(l) = local {
            return l.join("uvsign");
        }
    }
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(x).join("uvsign");
    }
    PathBuf::from(std::env::var_os("HOME").unwrap_or_else(|| ".".into())).join(".config").join("uvsign")
}

/// An existing home must be the user's own, so another account cannot plant a config.
pub fn check_home(home: &Path) -> Result<(), String> {
    let refuse = |why: String| {
        format!("{} {why}; not reading its config. Use a folder only you control (UVSIGN_HOME), or remove it and run uvsign again.", home.display())
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(link) = std::fs::symlink_metadata(home) else { return Ok(()) };
        let me = unsafe { libc::geteuid() };
        if link.file_type().is_symlink() && link.uid() != me {
            return Err(refuse(format!("is a symlink of another account (uid {})", link.uid())));
        }
        let d = match std::fs::metadata(home) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(refuse(format!("cannot be checked ({e})"))),
        };
        if d.uid() != me {
            return Err(refuse(format!("belongs to another account (uid {})", d.uid())));
        }
        if d.mode() & 0o022 != 0 {
            return Err(refuse(format!("is writable by other accounts (mode {:o})", d.mode() & 0o777)));
        }
        match std::fs::symlink_metadata(home.join("config.toml")) {
            Ok(m) if !m.file_type().is_file() => return Err(refuse("holds a config.toml that is not a regular file (a symlink?)".into())),
            Ok(m) if m.uid() != me => return Err(refuse(format!("holds a config.toml of another account (uid {})", m.uid()))),
            Ok(m) if m.mode() & 0o022 != 0 => return Err(refuse(format!("holds a config.toml writable by other accounts (mode {:o})", m.mode() & 0o777))),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(refuse(format!("holds a config.toml that cannot be checked ({e})"))),
        }
    }
    #[cfg(windows)]
    if home.exists() {
        crate::win::private_dir(home).map_err(|e| refuse(format!("is not private to you ({e})")))?;
    }
    Ok(())
}

impl Config {
    pub fn load(home: &Path) -> Result<Config, String> {
        check_home(home)?;
        let p = home.join("config.toml");
        match std::fs::read_to_string(&p) {
            Ok(s) => {
                let c: Config = toml::from_str(&s).map_err(|e| format!("{}: {e}", p.display()))?;
                if !c.unpriced_max_usd.is_finite() || c.unpriced_max_usd < 0.0 {
                    return Err(format!("{}: unpriced_max_usd must be a number of dollars", p.display()));
                }
                Ok(c)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("{}: {e}", p.display())),
        }
    }

    pub fn save(&self, home: &Path) -> std::io::Result<()> {
        crate::keys::private_dir(home)?;
        crate::keys::write_private(&home.join("config.toml"), toml::to_string_pretty(self).expect("serializable").as_bytes())
    }
}

#[derive(Clone)]
pub struct Ctx {
    pub cfg: Config,
    pub home: PathBuf,
    pub tor: bool,
    pub http: reqwest::Client,
    pub interactive: bool,
    pub confirm_url_sink: Option<std::sync::Arc<dyn Fn(String) + Send + Sync>>,
    pub pending: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, serde_json::Value>>>,
    pub send_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
    pub page_slot: std::sync::Arc<tokio::sync::Mutex<()>>,
    pub chain_table: Option<Vec<Chain>>,
    /// Set once the user typed the hot-key password; never written anywhere.
    pub hot: std::sync::Arc<std::sync::Mutex<Option<crate::seal::Unlocked>>>,
    /// Shown on the confirm page and returned to the MCP client, so the two can be compared.
    pub request_id: Option<String>,
}

impl Ctx {
    pub fn new(cfg: Config, home: PathBuf, tor: bool) -> Ctx {
        let http = http_client(tor.then_some(cfg.tor_proxy.as_str()));
        Ctx {
            cfg,
            home,
            tor,
            http,
            interactive: false,
            confirm_url_sink: None,
            pending: Default::default(),
            send_lock: Default::default(),
            page_slot: Default::default(),
            chain_table: None,
            hot: Default::default(),
            request_id: None,
        }
    }

    pub fn chain(&self, id: u64) -> Result<Chain, Refusal> {
        let mut c = match &self.chain_table {
            Some(t) => t.iter().copied().find(|c| c.id == id),
            None => chains::chain(id),
        }
        .ok_or(verify::UNKNOWN_CHAIN)?;
        // A built-in router is never replaced from the config.
        if c.router.is_zero() {
            if let Some(r) = self.cfg.routers.get(&id.to_string()) {
                c.router = *r;
                c.router_source = "from config.toml";
                c.router_code = None;
            }
        }
        Ok(c)
    }

    pub fn tor_problem(&self) -> Option<&'static str> {
        if !self.tor {
            return None;
        }
        if !self.cfg.tor_proxy.starts_with("socks5h://") {
            return Some("tor_proxy must be a socks5h:// URL, so names are resolved through Tor as well");
        }
        if self.cfg.signer == SignerKind::Browser {
            return Some("a browser wallet sends transactions through its own connection, outside Tor; use a keystore, Ledger or Trezor with --tor");
        }
        None
    }

    pub fn rpc(&self, chain: &Chain) -> Rpc {
        let url = self.cfg.rpc.get(&chain.id.to_string()).cloned().unwrap_or_else(|| chain.default_rpc.to_string());
        Rpc::new(self.http.clone(), url)
    }

    /// The built-in RPC, when the config names another one: prices are read from both.
    pub fn reference_rpc(&self, chain: &Chain) -> Option<Rpc> {
        let url = self.cfg.rpc.get(&chain.id.to_string())?;
        (url.trim_end_matches('/') != chain.default_rpc.trim_end_matches('/')).then(|| Rpc::new(self.http.clone(), chain.default_rpc.to_string()))
    }

    pub fn server_url(&self) -> Result<String, String> {
        let base = if self.tor { self.cfg.onion_url.clone().ok_or("--tor needs onion_url in the config")? } else { self.cfg.server_url.clone() };
        Ok(match &self.cfg.ref_code {
            Some(r) if !r.is_empty() => {
                if !r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                    return Err("ref may only contain letters, digits, - and _".into());
                }
                format!("{base}{}ref={r}", if base.contains('?') { '&' } else { '?' })
            }
            _ => base,
        })
    }

    pub fn agent_dir(&self) -> PathBuf {
        self.home.join("agent")
    }

    pub fn delegations_dir(&self) -> PathBuf {
        self.home.join("delegations")
    }

    pub fn burners_dir(&self) -> PathBuf {
        self.home.join("burners")
    }

    pub fn user(&self) -> Option<Address> {
        self.cfg.address
    }
}
