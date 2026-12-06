//! Authentication of hot-key state with a key derived from the hot-key password.
//!
//! Any program running as the user can rewrite the files in the uvsign home. The records a hot key
//! signs by (the main address it pays back to, each burner's funder and limits) carry an HMAC under
//! a key only the hot-key password gives, so they cannot be forged without it. The main address
//! is also signed by the main wallet, so a password typed at the wrong prompt cannot bind it alone.

use crate::keys::{self, KeyError};
use alloy_primitives::{Address, Bytes, Signature, B256};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::path::Path;
use zeroize::Zeroizing;

pub const FILE: &str = "hot-auth.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    log_n: u8,
    salt: B256,
    check: B256,
    address: Address,
    address_mac: B256,
    binding: Bytes,
}

/// The scrypt costs accepted from the file; others would be too weak or exhaust memory.
pub const LOG_N: std::ops::RangeInclusive<u8> = 18..=22;

#[derive(Clone)]
pub struct Key(Zeroizing<[u8; 32]>);

impl Key {
    fn derive(password: &str, salt: &B256, log_n: u8) -> Result<Key, KeyError> {
        let params = scrypt::Params::new(log_n, 8, 1).map_err(|_| KeyError::Io)?;
        let mut k = Zeroizing::new([0u8; 32]);
        scrypt::scrypt(password.as_bytes(), [b"uvsign hot-auth ".as_slice(), salt.as_slice()].concat().as_slice(), &params, &mut k[..])
            .map_err(|_| KeyError::Io)?;
        Ok(Key(k))
    }

    pub fn mac(&self, domain: &str, data: &[u8]) -> B256 {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&self.0[..]).expect("any key length");
        m.update(domain.as_bytes());
        m.update(&[0]);
        m.update(data);
        B256::from_slice(&m.finalize().into_bytes())
    }

    pub fn verify(&self, domain: &str, data: &[u8], mac: &B256) -> bool {
        let want = self.mac(domain, data);
        want.iter().zip(mac.iter()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0
    }
}

/// The hot-key password once typed, with its authentication key and the bound main address.
#[derive(Clone)]
pub struct Unlocked {
    pub password: Zeroizing<String>,
    pub key: Key,
    pub anchor: Address,
}

pub fn exists(home: &Path) -> bool {
    home.join(FILE).exists()
}

fn read(home: &Path) -> Result<Stored, KeyError> {
    let s = std::fs::read_to_string(home.join(FILE)).map_err(|_| KeyError::Missing)?;
    let st: Stored = serde_json::from_str(&s).map_err(|_| KeyError::Tampered)?;
    if !LOG_N.contains(&st.log_n) {
        return Err(KeyError::Tampered);
    }
    Ok(st)
}

fn write(home: &Path, st: &Stored) -> Result<(), KeyError> {
    keys::write_private(&home.join(FILE), serde_json::to_string_pretty(st).expect("serializable").as_bytes()).map_err(|_| KeyError::Io)
}

/// The salt the main wallet signs with the address: the stored one, or a new one.
pub fn salt(home: &Path) -> B256 {
    read(home).map(|s| s.salt).unwrap_or_else(|_| B256::from_slice(&hex::decode(&*keys::random_hex(32)).expect("hex")))
}

/// The EIP-191 message the main wallet signs to bind the hot keys to it.
pub fn binding_message(salt: &B256, address: Address) -> String {
    format!("uvsign: bind my hot keys to this address\naddress {address}\nsalt {salt:#x}")
}

/// The message the bound wallet signs to move the binding to `new`.
pub fn rebind_message(salt: &B256, old: Address, new: Address) -> String {
    format!("uvsign: move my hot keys to another address\nfrom {old}\nto {new}\nsalt {salt:#x}")
}

fn recovers(msg: &str, sig: &[u8], want: Address) -> bool {
    Signature::try_from(sig).ok().and_then(|s| s.recover_address_from_msg(msg).ok()) == Some(want)
}

fn signed_by(salt: &B256, address: Address, sig: &[u8]) -> bool {
    recovers(&binding_message(salt, address), sig, address)
}

/// A new key bound to `address`; `binding` is the main wallet's signature of `binding_message`.
pub fn create(home: &Path, password: &str, address: Address, log_n: u8, salt: B256, binding: &[u8]) -> Result<Key, KeyError> {
    if exists(home) {
        return Err(KeyError::Io);
    }
    if !LOG_N.contains(&log_n) {
        return Err(KeyError::Io);
    }
    if !signed_by(&salt, address, binding) {
        return Err(KeyError::WrongAddress);
    }
    let k = Key::derive(password, &salt, log_n)?;
    let st = Stored {
        log_n,
        salt,
        check: k.mac("check", b""),
        address,
        address_mac: k.mac("address", address.as_slice()),
        binding: Bytes::copy_from_slice(binding),
    };
    write(home, &st)?;
    Ok(k)
}

/// The key and the main address it is bound to; WrongPassword if `password` is not the one.
pub fn open(home: &Path, password: &str) -> Result<(Key, Address), KeyError> {
    match open_key(home, password)? {
        (k, Some(a)) => Ok((k, a)),
        _ => Err(KeyError::Tampered),
    }
}

/// As `open`, but a binding that does not verify is `None` rather than an error.
pub fn open_key(home: &Path, password: &str) -> Result<(Key, Option<Address>), KeyError> {
    let st = read(home)?;
    let k = Key::derive(password, &st.salt, st.log_n)?;
    if !k.verify("check", b"", &st.check) {
        return Err(KeyError::WrongPassword);
    }
    let ok = k.verify("address", st.address.as_slice(), &st.address_mac) && signed_by(&st.salt, st.address, &st.binding);
    Ok((k, ok.then_some(st.address)))
}

/// Moves the binding: the wallet bound now signs `rebind_message`, the new one `binding_message`.
/// A binding that does not verify cannot be moved; new hot keys are the way out.
pub fn rebind(home: &Path, k: &Key, address: Address, binding: &[u8], from_old: &[u8]) -> Result<(), KeyError> {
    let mut st = read(home)?;
    if !k.verify("check", b"", &st.check) {
        return Err(KeyError::WrongPassword);
    }
    if !k.verify("address", st.address.as_slice(), &st.address_mac) || !signed_by(&st.salt, st.address, &st.binding) {
        return Err(KeyError::Tampered);
    }
    if !recovers(&rebind_message(&st.salt, st.address, address), from_old, st.address) || !signed_by(&st.salt, address, binding) {
        return Err(KeyError::WrongAddress);
    }
    st.address = address;
    st.address_mac = k.mac("address", address.as_slice());
    st.binding = Bytes::copy_from_slice(binding);
    write(home, &st)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_signer::SignerSync;
    use alloy_signer_local::PrivateKeySigner;

    fn sig(k: &PrivateKeySigner, salt: &B256) -> Vec<u8> {
        k.sign_message_sync(binding_message(salt, k.address()).as_bytes()).unwrap().as_bytes().to_vec()
    }

    #[test]
    fn binding_needs_the_password_and_the_main_wallet() {
        let home = tempfile::tempdir().unwrap();
        let (main, other) = (PrivateKeySigner::random(), PrivateKeySigner::random());
        let salt = salt(home.path());
        assert_eq!(create(home.path(), "hot-horse-battery", main.address(), 18, salt, &sig(&other, &salt)).err(), Some(KeyError::WrongAddress));
        let k = create(home.path(), "hot-horse-battery", main.address(), 18, salt, &sig(&main, &salt)).unwrap();
        assert_eq!(open(home.path(), "hot-horse-battery").unwrap().1, main.address());
        assert!(matches!(open(home.path(), "wrong"), Err(KeyError::WrongPassword)));
        let moved = |k: &PrivateKeySigner| k.sign_message_sync(rebind_message(&salt, main.address(), other.address()).as_bytes()).unwrap().as_bytes().to_vec();
        assert_eq!(rebind(home.path(), &k, other.address(), &sig(&main, &salt), &moved(&main)), Err(KeyError::WrongAddress));
        assert_eq!(rebind(home.path(), &k, other.address(), &sig(&other, &salt), &moved(&other)), Err(KeyError::WrongAddress), "the old wallet must agree");
        let p = home.path().join(FILE);
        let good = std::fs::read_to_string(&p).unwrap();
        let mut v: serde_json::Value = serde_json::from_str(&good).unwrap();
        v["address"] = serde_json::json!(other.address());
        std::fs::write(&p, v.to_string()).unwrap();
        assert!(matches!(open(home.path(), "hot-horse-battery"), Err(KeyError::Tampered)), "a rewritten address does not verify");
        for n in [1u8, 17, 23, 40] {
            let mut v: serde_json::Value = serde_json::from_str(&good).unwrap();
            v["log_n"] = serde_json::json!(n);
            std::fs::write(&p, v.to_string()).unwrap();
            assert!(matches!(open(home.path(), "hot-horse-battery"), Err(KeyError::Tampered)), "log_n {n}");
        }
        let mut v: serde_json::Value = serde_json::from_str(&good).unwrap();
        v["address"] = serde_json::json!(other.address());
        std::fs::write(&p, v.to_string()).unwrap();
        assert_eq!(rebind(home.path(), &k, other.address(), &sig(&other, &salt), &moved(&main)), Err(KeyError::Tampered));
        std::fs::write(&p, good).unwrap();
        rebind(home.path(), &k, other.address(), &sig(&other, &salt), &moved(&main)).unwrap();
        assert_eq!(open(home.path(), "hot-horse-battery").unwrap().1, other.address());
        assert!(!k.verify("burner", b"x", &k.mac("burner", b"y")));
        assert!(!k.verify("burner", b"x", &k.mac("agent", b"x")));
    }
}
