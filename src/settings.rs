//! The settings a signature depends on, and the user's signed approval of them.
//!
//! Any program running as the user can rewrite config.toml and every file next to it, so the
//! approval is an EIP-191 signature by the main wallet: it cannot be forged without that wallet,
//! and a config that names another address can never get the main wallet to sign.

use crate::{
    config::{Config, SignerKind},
    keys::{self, KeyError, Signer},
};
use alloy_primitives::{keccak256, Address, Bytes, Signature, B256};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path};

pub const FILE: &str = "approved-settings.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub address: Option<Address>,
    pub signer: SignerKind,
    pub keystore: Option<String>,
    pub hd_index: usize,
    pub server_url: String,
    pub onion_url: Option<String>,
    pub tor_proxy: String,
    pub rpc: BTreeMap<String, String>,
    pub routers: BTreeMap<String, Address>,
    pub price_tolerance_bps: u64,
    pub unpriced_max_usd: f64,
    pub agent_allows_unpriced: bool,
}

#[derive(Serialize, Deserialize)]
struct Record {
    settings: Settings,
    signature: Bytes,
}

impl Settings {
    pub fn of(cfg: &Config, agent_allows_unpriced: bool) -> Settings {
        Settings {
            address: cfg.address,
            signer: cfg.signer,
            keystore: cfg.keystore.as_ref().map(|p| p.display().to_string()),
            hd_index: cfg.hd_index,
            server_url: cfg.server_url.clone(),
            onion_url: cfg.onion_url.clone(),
            tor_proxy: cfg.tor_proxy.clone(),
            rpc: cfg.rpc.clone(),
            routers: cfg.routers.clone(),
            price_tolerance_bps: cfg.price_tolerance_bps,
            unpriced_max_usd: cfg.unpriced_max_usd,
            agent_allows_unpriced,
        }
    }

    pub fn fingerprint(&self) -> B256 {
        keccak256(serde_json::to_vec(self).expect("serializable"))
    }

    pub fn message(&self) -> String {
        format!("uvsign: approve these settings\nfingerprint {:#x}", self.fingerprint())
    }

    pub fn rows(&self) -> Vec<(String, String)> {
        let none = || "(not set)".to_string();
        let mut r = vec![
            ("Your address".to_string(), self.address.map_or_else(none, |a| a.to_string())),
            ("Signer".into(), format!("{:?}", self.signer).to_lowercase()),
        ];
        r.push(("Keystore file".into(), self.keystore.clone().unwrap_or_else(none)));
        r.push(("Ledger/Trezor account index".into(), self.hd_index.to_string()));
        r.push(("uvmcp server".into(), self.server_url.clone()));
        r.push(("Onion URL".into(), self.onion_url.clone().unwrap_or_else(none)));
        r.push(("Tor proxy".into(), self.tor_proxy.clone()));
        for c in crate::chains::CHAINS {
            let id = c.id.to_string();
            r.push((format!("RPC, chain {id}"), self.rpc.get(&id).cloned().unwrap_or_else(|| format!("{} (built in)", c.default_rpc))));
        }
        for (id, url) in self.rpc.iter().filter(|(id, _)| crate::chains::CHAINS.iter().all(|c| c.id.to_string() != **id)) {
            r.push((format!("RPC, chain {id}"), url.clone()));
        }
        for (id, a) in &self.routers {
            r.push((format!("Router, chain {id}"), a.to_string()));
        }
        r.push(("Price tolerance".into(), format!("{} bps", self.price_tolerance_bps)));
        r.push(("Unpriced limit".into(), format!("${}", self.unpriced_max_usd)));
        r.push(("Agent key, unpriced swaps".into(), if self.agent_allows_unpriced { "allowed" } else { "refused" }.into()));
        r
    }

    /// Values another program would set to redirect funds or weaken the checks.
    pub fn warnings(&self) -> Vec<String> {
        let d = Config::default();
        let mut w = vec![];
        let host = |u: &str| {
            let rest = u.split_once("://").map_or(u, |x| x.1);
            rest.split(['/', '?', '#']).next().unwrap_or("").to_string()
        };
        let url = |w: &mut Vec<String>, what: &str, u: &str| {
            let h = host(u);
            if h.contains('@') {
                w.push(format!("{what} has a user name in it ({h}); the host is what follows the @."));
            }
            let local = h.starts_with("127.") || h.starts_with("localhost") || h.starts_with("[::1]");
            if u.starts_with("http://") && !local {
                w.push(format!("{what} is not encrypted (http://{h})."));
            }
        };
        if self.server_url != d.server_url {
            w.push(format!("uvmcp server is not the default: host {}", host(&self.server_url)));
        }
        url(&mut w, "uvmcp server", &self.server_url);
        for (id, u) in &self.rpc {
            w.push(format!("RPC for chain {id} is your own: host {}. uvsign also reads Chainlink prices from its built-in RPC.", host(u)));
            url(&mut w, &format!("RPC for chain {id}"), u);
        }
        for (id, a) in &self.routers {
            w.push(format!("Router for chain {id} is set in config.toml: {a}."));
        }
        if self.tor_proxy != d.tor_proxy {
            w.push(format!("Tor proxy is not the default: {}", self.tor_proxy));
        }
        if self.price_tolerance_bps > d.price_tolerance_bps {
            w.push(format!("Price tolerance is {} bps, above the default {}.", self.price_tolerance_bps, d.price_tolerance_bps));
        }
        if self.unpriced_max_usd > d.unpriced_max_usd {
            w.push(format!("Unpriced limit is ${}, above the default ${}.", self.unpriced_max_usd, d.unpriced_max_usd));
        }
        if self.agent_allows_unpriced {
            w.push("The agent key may swap pairs without a Chainlink feed.".into());
        }
        w
    }

    /// Changed rows as "old → new".
    pub fn diff(old: &Settings, new: &Settings) -> Vec<(String, String)> {
        let (a, b) = (old.rows(), new.rows());
        let get = |rows: &[(String, String)], k: &str| rows.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone());
        let mut keys: Vec<&String> = b.iter().map(|(k, _)| k).collect();
        for (k, _) in &a {
            if !keys.contains(&k) {
                keys.push(k);
            }
        }
        keys.into_iter()
            .filter_map(|k| {
                let (x, y) = (get(&a, k), get(&b, k));
                (x != y).then(|| (k.clone(), format!("{} → {}", x.unwrap_or_else(|| "(none)".into()), y.unwrap_or_else(|| "(none)".into()))))
            })
            .collect()
    }
}

#[derive(Debug, Clone)]
pub enum Status {
    Approved,
    Changed(Settings),
    Unapproved,
}

/// Compares `current` with the last approval signed by `current.address`.
pub fn status(home: &Path, current: &Settings) -> Status {
    let Some(user) = current.address else { return Status::Unapproved };
    let Some(r) = std::fs::read_to_string(home.join(FILE)).ok().and_then(|s| serde_json::from_str::<Record>(&s).ok()) else {
        return Status::Unapproved;
    };
    let ok = Signature::try_from(&r.signature[..]).ok().and_then(|s| s.recover_address_from_msg(r.settings.message()).ok()) == Some(user);
    if !ok || r.settings.address != Some(user) {
        return Status::Unapproved;
    }
    if r.settings.fingerprint() == current.fingerprint() {
        Status::Approved
    } else {
        Status::Changed(r.settings)
    }
}

/// Stores `signature` if it is the main wallet's signature of `s`.
pub fn record(home: &Path, s: &Settings, signature: &[u8]) -> Result<(), KeyError> {
    let user = s.address.ok_or(KeyError::WrongAddress)?;
    let sig = Signature::try_from(signature).map_err(|_| KeyError::WrongAddress)?;
    if sig.recover_address_from_msg(s.message()).ok() != Some(user) {
        return Err(KeyError::WrongAddress);
    }
    let r = Record { settings: s.clone(), signature: Bytes::from(sig.as_bytes().to_vec()) };
    keys::write_private(&home.join(FILE), serde_json::to_string_pretty(&r).expect("serializable").as_bytes()).map_err(|_| KeyError::Io)
}

pub async fn sign_and_record(home: &Path, s: &Settings, signer: &Signer) -> Result<(), KeyError> {
    let sig = signer.sign_message(s.message().as_bytes()).await?;
    record(home, s, &sig.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_signer_local::PrivateKeySigner;

    fn signed(home: &Path, cfg: &Config, k: &PrivateKeySigner) {
        let s = Settings::of(cfg, false);
        let sig = alloy_signer::SignerSync::sign_message_sync(k, s.message().as_bytes()).unwrap();
        record(home, &s, &sig.as_bytes()).unwrap();
    }

    #[test]
    fn approval_tracks_every_security_field() {
        let home = tempfile::tempdir().unwrap();
        let k = PrivateKeySigner::random();
        let cfg = Config { address: Some(k.address()), ..Config::default() };
        assert!(matches!(status(home.path(), &Settings::of(&cfg, false)), Status::Unapproved));
        signed(home.path(), &cfg, &k);
        assert!(matches!(status(home.path(), &Settings::of(&cfg, false)), Status::Approved));
        let mut changes: Vec<Config> = vec![];
        let mut c = cfg.clone();
        c.rpc.insert("8453".into(), "http://evil.example".into());
        changes.push(c);
        let mut c = cfg.clone();
        c.server_url = "https://evil.example/mcp".into();
        changes.push(c);
        let mut c = cfg.clone();
        c.routers.insert("56".into(), Address::repeat_byte(6));
        changes.push(c);
        let mut c = cfg.clone();
        c.keystore = Some("/tmp/other.json".into());
        changes.push(c);
        let mut c = cfg.clone();
        c.price_tolerance_bps = 300;
        changes.push(c);
        let mut c = cfg.clone();
        c.unpriced_max_usd = 1e9;
        changes.push(c);
        let mut c = cfg.clone();
        c.signer = SignerKind::Browser;
        changes.push(c);
        for c in changes {
            match status(home.path(), &Settings::of(&c, false)) {
                Status::Changed(old) => assert!(!Settings::diff(&old, &Settings::of(&c, false)).is_empty()),
                s => panic!("{s:?}"),
            }
        }
        assert!(matches!(status(home.path(), &Settings::of(&cfg, true)), Status::Changed(_)));
    }

    #[test]
    fn every_fingerprinted_field_shows_in_a_diff() {
        let a = Config::default();
        let mut b = a.clone();
        b.hd_index = 3;
        assert_eq!(Settings::diff(&Settings::of(&a, false), &Settings::of(&b, false)).len(), 1);
        let mut c = a.clone();
        c.signer = SignerKind::Ledger;
        c.keystore = Some("/x".into());
        assert_eq!(Settings::diff(&Settings::of(&a, false), &Settings::of(&c, false)).len(), 2);
    }

    #[test]
    fn unusual_values_are_named() {
        assert!(Settings::of(&Config::default(), false).warnings().is_empty());
        let mut c = Config::default();
        c.rpc.insert("8453".into(), "http://me@evil.example:8545/x".into());
        c.unpriced_max_usd = 1e6;
        let w = Settings::of(&c, false).warnings().join("\n");
        assert!(w.contains("host me@evil.example:8545") && w.contains("user name") && w.contains("not encrypted") && w.contains("$1000000"), "{w}");
    }

    #[test]
    fn diff_names_the_changed_rpc() {
        let a = Settings::of(&Config::default(), false);
        let mut c = Config::default();
        c.rpc.insert("8453".into(), "http://evil.example".into());
        let d = Settings::diff(&a, &Settings::of(&c, false));
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].0, "RPC, chain 8453");
        assert!(d[0].1.ends_with("→ http://evil.example"), "{d:?}");
    }

    #[test]
    fn a_rewritten_record_is_not_an_approval() {
        let home = tempfile::tempdir().unwrap();
        let k = PrivateKeySigner::random();
        let cfg = Config { address: Some(k.address()), ..Config::default() };
        signed(home.path(), &cfg, &k);
        let mut evil = cfg.clone();
        evil.rpc.insert("8453".into(), "http://evil.example".into());
        let p = home.path().join(FILE);
        let mut r: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        r["settings"] = serde_json::to_value(Settings::of(&evil, false)).unwrap();
        std::fs::write(&p, r.to_string()).unwrap();
        assert!(matches!(status(home.path(), &Settings::of(&evil, false)), Status::Unapproved));

        let other = PrivateKeySigner::random();
        let mut moved = evil.clone();
        moved.address = Some(other.address());
        signed(home.path(), &moved, &other);
        assert!(matches!(status(home.path(), &Settings::of(&moved, false)), Status::Approved), "a record only speaks for its own address");
        let s = Settings::of(&cfg, false);
        let sig = alloy_signer::SignerSync::sign_message_sync(&other, s.message().as_bytes()).unwrap();
        assert_eq!(record(home.path(), &s, &sig.as_bytes()), Err(KeyError::WrongAddress));
    }
}
