//! `config.toml` and the files under uvsign's home directory.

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
    /// The uvmcp onion address, used with `--tor`.
    pub onion_url: Option<String>,
    pub tor_proxy: String,
    #[serde(rename = "ref")]
    pub ref_code: Option<String>,
    pub signer: SignerKind,
    /// Your main address. Checked against the signer before every signature.
    pub address: Option<Address>,
    pub keystore: Option<PathBuf>,
    pub hd_index: usize,
    pub confirm_timeout_secs: u64,
    /// Open the confirm page in the default browser (otherwise the URL is printed).
    pub open_browser: bool,
    /// How far below the Chainlink value, and below uvsign's own on-chain
    /// quote, a swap's minimum output may be (default 100, at most 300 is used).
    pub price_tolerance_bps: u64,
    /// With no price at all (no feed, no route uvsign can quote), your own
    /// wallet still signs a swap worth up to this many USD; above, it refuses.
    pub unpriced_max_usd: f64,
    /// How long to look for a transaction a browser wallet reported before calling it unverified.
    pub tx_seen_timeout_secs: u64,
    /// RPC per chain id; public defaults otherwise.
    pub rpc: BTreeMap<String, String>,
    /// UvRouter per chain id, until the built-in table has them.
    pub routers: BTreeMap<String, Address>,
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
        }
    }
}

pub fn home() -> PathBuf {
    if let Some(h) = std::env::var_os("UVSIGN_HOME") {
        return PathBuf::from(h);
    }
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(x).join("uvsign");
    }
    #[cfg(windows)]
    if let Some(a) = std::env::var_os("APPDATA") {
        return PathBuf::from(a).join("uvsign");
    }
    PathBuf::from(std::env::var_os("HOME").unwrap_or_else(|| ".".into())).join(".config").join("uvsign")
}

impl Config {
    pub fn load(home: &Path) -> Result<Config, String> {
        let p = home.join("config.toml");
        match std::fs::read_to_string(&p) {
            Ok(s) => toml::from_str(&s).map_err(|e| format!("{}: {e}", p.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("{}: {e}", p.display())),
        }
    }

    /// The config can hold keyed RPC URLs, so it is written like the key files.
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
    /// A person is at the terminal (CLI commands): reviews are printed too.
    pub interactive: bool,
    /// Where the confirm page's URL goes instead of the browser (tests, embedding).
    pub confirm_url_sink: Option<std::sync::Arc<dyn Fn(String) + Send + Sync>>,
    /// Confirmations still waiting for a person, by id (`confirm_status`).
    pub pending: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, serde_json::Value>>>,
    /// Held while sending, so two approvals never race for a nonce.
    pub send_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
    /// Held while a confirm page is open: one confirmation at a time.
    pub page_slot: std::sync::Arc<tokio::sync::Mutex<()>>,
    /// Replaces the built-in chain table (tests, embedding). Never read from config.toml.
    pub chain_table: Option<Vec<Chain>>,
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

    /// Why this setup cannot keep everything inside Tor, if it cannot.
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

    /// The uvmcp URL, with `?ref=` kept on it.
    pub fn server_url(&self) -> Result<String, String> {
        let base = if self.tor {
            self.cfg.onion_url.clone().ok_or("--tor needs onion_url in the config")?
        } else {
            self.cfg.server_url.clone()
        };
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
