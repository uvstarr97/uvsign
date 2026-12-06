//! A decrypted key lives only in a `PrivateKeySigner` (wiped on drop) and is never logged.

use alloy_consensus::{SignableTransaction, TxEip1559, TxEip7702, TxEnvelope};
use alloy_eips::{
    eip2718::Encodable2718,
    eip7702::{Authorization, SignedAuthorization},
};
#[cfg(any(feature = "ledger", feature = "trezor"))]
use alloy_network::TxSigner;
use alloy_network::TxSignerSync;
use alloy_primitives::{Address, Signature, B256};
#[cfg(feature = "ledger")]
use alloy_signer::Signer as _;
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::{Eip712Domain, SolStruct};
use rand::RngCore;
#[cfg_attr(windows, allow(unused_imports))]
use std::{
    io::Write,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    WrongPassword,
    Missing,
    Device,
    Unsupported,
    Io,
    WrongAddress,
}

impl KeyError {
    pub fn code(&self) -> &'static str {
        match self {
            KeyError::WrongPassword => "WRONG_PASSWORD",
            KeyError::Missing => "NO_KEY",
            KeyError::Device => "DEVICE",
            KeyError::Unsupported => "SIGNER_UNSUPPORTED",
            KeyError::Io => "KEY_FILE",
            KeyError::WrongAddress => "KEY_ADDRESS",
        }
    }
    pub fn reason(&self) -> &'static str {
        match self {
            KeyError::WrongPassword => "the password did not open the keystore",
            KeyError::Missing => "the key file does not exist",
            KeyError::Device => "the hardware wallet did not sign (locked, wrong app, or rejected on the device)",
            KeyError::Unsupported => "this signer cannot sign this kind of message",
            KeyError::Io => "a key file could not be read or written",
            KeyError::WrongAddress => "the key does not belong to the configured address",
        }
    }
}

pub fn random_hex(bytes: usize) -> Zeroizing<String> {
    let mut b = Zeroizing::new(vec![0u8; bytes]);
    rand::rngs::OsRng.fill_bytes(&mut b);
    Zeroizing::new(b.iter().map(|x| format!("{x:02x}")).collect())
}

#[cfg(not(windows))]
pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        private_dir(dir)?;
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    restrict(path);
    f.write_all(data)?;
    f.sync_all()
}

/// Fails rather than write a file it cannot protect.
#[cfg(windows)]
pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    crate::win::write_private(path, data)
}

#[cfg(not(windows))]
pub fn private_dir(dir: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)?;
    // The mode above only applies to directories created now.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(windows)]
pub fn private_dir(dir: &Path) -> std::io::Result<()> {
    crate::win::private_dir(dir)
}

#[cfg(windows)]
pub fn new_keystore(path: &Path, password: &str) -> Result<Address, KeyError> {
    let dir = path.parent().ok_or(KeyError::Io)?;
    private_dir(dir).map_err(|_| KeyError::Io)?;
    if path.exists() {
        return Err(KeyError::Io);
    }
    crate::win::new_keystore_via_staging(path, |stage, name| {
        let (signer, _) = PrivateKeySigner::new_keystore(stage, &mut rand::rngs::OsRng, password, Some(name)).map_err(|_| KeyError::Io)?;
        Ok(signer.address())
    })
}

#[cfg(windows)]
pub fn import_keystore(path: &Path, key: &Zeroizing<String>, password: &str) -> Result<Address, KeyError> {
    let dir = path.parent().ok_or(KeyError::Io)?;
    private_dir(dir).map_err(|_| KeyError::Io)?;
    if path.exists() {
        return Err(KeyError::Io);
    }
    let bytes = key_bytes(key)?;
    let signer = PrivateKeySigner::from_bytes(&B256::from(*bytes)).map_err(|_| KeyError::WrongAddress)?;
    crate::win::new_keystore_via_staging(path, |stage, name| {
        PrivateKeySigner::encrypt_keystore(stage, &mut rand::rngs::OsRng, &bytes[..], password, Some(name)).map_err(|_| KeyError::Io)?;
        Ok(signer.address())
    })
}

#[cfg(windows)]
fn key_bytes(key: &Zeroizing<String>) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    let hex = key.trim().trim_start_matches("0x");
    let mut bytes = Zeroizing::new([0u8; 32]);
    if hex.len() != 64 || !hex.is_ascii() {
        return Err(KeyError::WrongAddress);
    }
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| KeyError::WrongAddress)?;
    }
    Ok(bytes)
}

#[cfg(not(windows))]
pub fn new_keystore(path: &Path, password: &str) -> Result<Address, KeyError> {
    let dir = path.parent().ok_or(KeyError::Io)?;
    private_dir(dir).map_err(|_| KeyError::Io)?;
    let name = path.file_name().and_then(|n| n.to_str()).ok_or(KeyError::Io)?;
    if path.exists() {
        return Err(KeyError::Io);
    }
    let (signer, _) = PrivateKeySigner::new_keystore(dir, &mut rand::rngs::OsRng, password, Some(name)).map_err(|_| KeyError::Io)?;
    restrict(path);
    Ok(signer.address())
}

#[cfg(not(windows))]
pub fn import_keystore(path: &Path, key: &Zeroizing<String>, password: &str) -> Result<Address, KeyError> {
    let dir = path.parent().ok_or(KeyError::Io)?;
    private_dir(dir).map_err(|_| KeyError::Io)?;
    let name = path.file_name().and_then(|n| n.to_str()).ok_or(KeyError::Io)?;
    if path.exists() {
        return Err(KeyError::Io);
    }
    let hex = key.trim().trim_start_matches("0x");
    let mut bytes = Zeroizing::new([0u8; 32]);
    if hex.len() != 64 || !hex.is_ascii() {
        return Err(KeyError::WrongAddress);
    }
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| KeyError::WrongAddress)?;
    }
    let signer = PrivateKeySigner::from_bytes(&B256::from(*bytes)).map_err(|_| KeyError::WrongAddress)?;
    PrivateKeySigner::encrypt_keystore(dir, &mut rand::rngs::OsRng, &bytes[..], password, Some(name)).map_err(|_| KeyError::Io)?;
    restrict(path);
    Ok(signer.address())
}

#[cfg_attr(windows, allow(dead_code))]
fn restrict(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

pub fn open_keystore(path: &Path, password: &str) -> Result<PrivateKeySigner, KeyError> {
    if !path.exists() {
        return Err(KeyError::Missing);
    }
    PrivateKeySigner::decrypt_keystore(path, password).map_err(|_| KeyError::WrongPassword)
}

pub struct HotKey {
    pub key: PathBuf,
    pub pass: PathBuf,
}

impl HotKey {
    pub fn at(dir: &Path, name: &str) -> HotKey {
        HotKey { key: dir.join(format!("{name}.key.json")), pass: dir.join(format!("{name}.pass")) }
    }

    pub fn create(&self) -> Result<Address, KeyError> {
        let pw = random_hex(32);
        write_private(&self.pass, pw.as_bytes()).map_err(|_| KeyError::Io)?;
        new_keystore(&self.key, &pw)
    }

    pub fn open(&self) -> Result<PrivateKeySigner, KeyError> {
        let pw = Zeroizing::new(std::fs::read_to_string(&self.pass).map_err(|_| KeyError::Missing)?);
        open_keystore(&self.key, pw.trim())
    }

    pub fn exists(&self) -> bool {
        self.key.exists()
    }

    pub fn remove(&self) {
        let _ = std::fs::remove_file(&self.key);
        let _ = std::fs::remove_file(&self.pass);
    }
}

pub enum Signer {
    Local(PrivateKeySigner),
    #[cfg(feature = "ledger")]
    Ledger(alloy_signer_ledger::LedgerSigner),
    #[cfg(feature = "trezor")]
    Trezor(alloy_signer_trezor::TrezorSigner),
}

#[derive(Debug, Clone)]
pub enum Unsigned {
    Eip1559(TxEip1559),
    Eip7702(TxEip7702),
}

impl Signer {
    pub fn address(&self) -> Address {
        match self {
            Signer::Local(s) => s.address(),
            #[cfg(feature = "ledger")]
            Signer::Ledger(s) => alloy_signer::Signer::address(s),
            #[cfg(feature = "trezor")]
            Signer::Trezor(s) => alloy_signer::Signer::address(s),
        }
    }

    #[cfg(feature = "ledger")]
    pub async fn ledger(index: usize, chain_id: u64) -> Result<Signer, KeyError> {
        alloy_signer_ledger::LedgerSigner::new(alloy_signer_ledger::HDPath::LedgerLive(index), Some(chain_id))
            .await
            .map(Signer::Ledger)
            .map_err(|_| KeyError::Device)
    }

    #[cfg(feature = "trezor")]
    pub async fn trezor(index: usize, chain_id: u64) -> Result<Signer, KeyError> {
        alloy_signer_trezor::TrezorSigner::new(alloy_signer_trezor::HDPath::TrezorLive(index), Some(chain_id))
            .await
            .map(Signer::Trezor)
            .map_err(|_| KeyError::Device)
    }

    async fn sign_tx(&self, tx: &mut dyn SignableTransaction<Signature>) -> Result<Signature, KeyError> {
        match self {
            Signer::Local(s) => s.sign_transaction_sync(tx).map_err(|_| KeyError::Unsupported),
            #[cfg(feature = "ledger")]
            Signer::Ledger(s) => s.sign_transaction(tx).await.map_err(|_| KeyError::Device),
            #[cfg(feature = "trezor")]
            Signer::Trezor(s) => s.sign_transaction(tx).await.map_err(|_| KeyError::Device),
        }
    }

    pub async fn sign(&self, tx: Unsigned) -> Result<(Vec<u8>, B256), KeyError> {
        let env: TxEnvelope = match tx {
            Unsigned::Eip1559(mut t) => {
                let sig = self.sign_tx(&mut t).await?;
                t.into_signed(sig).into()
            }
            Unsigned::Eip7702(mut t) => {
                let sig = self.sign_tx(&mut t).await?;
                t.into_signed(sig).into()
            }
        };
        Ok((env.encoded_2718(), *env.tx_hash()))
    }

    pub async fn sign_typed<T: SolStruct + Send + Sync>(&self, v: &T, domain: &Eip712Domain) -> Result<Signature, KeyError> {
        match self {
            Signer::Local(s) => s.sign_hash_sync(&v.eip712_signing_hash(domain)).map_err(|_| KeyError::Unsupported),
            #[cfg(feature = "ledger")]
            Signer::Ledger(s) => s.sign_typed_data(v, domain).await.map_err(|_| KeyError::Device),
            #[cfg(feature = "trezor")]
            Signer::Trezor(_) => Err(KeyError::Unsupported),
        }
    }

    pub async fn sign_authorization(&self, a: Authorization) -> Result<SignedAuthorization, KeyError> {
        let sig = match self {
            Signer::Local(s) => s.sign_hash_sync(&a.signature_hash()).map_err(|_| KeyError::Unsupported)?,
            #[cfg(feature = "ledger")]
            Signer::Ledger(s) => s.sign_auth(&a).await.map_err(|_| KeyError::Device)?,
            #[cfg(feature = "trezor")]
            Signer::Trezor(_) => return Err(KeyError::Unsupported),
        };
        Ok(a.into_signed(sig))
    }
}
