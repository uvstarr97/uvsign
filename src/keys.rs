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
    Locked,
    Tampered,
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
            KeyError::Locked => "HOT_KEY_LOCKED",
            KeyError::Tampered => "HOT_STATE_TAMPERED",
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
            KeyError::Locked => "the hot keys are locked; type the hot-key password on the confirm page or in the terminal to unlock them until uvsign stops",
            KeyError::Tampered => "a hot-key record is not sealed by your hot-key password (another program may have changed it), or the hot keys are bound to another main address; nothing was signed. Run uvsign hot-keys lock in a terminal",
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

/// A new user-only file; unlike `write_private` it does not touch the folder it is in.
#[cfg(not(windows))]
pub fn write_private_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

#[cfg(windows)]
pub fn write_private_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    crate::win::write_private_file(path, data)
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

/// scrypt cost of hot keystores: the password is typed by a person and the file is readable by
/// any program running as the user.
pub const HOT_LOG_N: u8 = 18;
/// scrypt cost of keystores uvsign writes for the main wallet.
pub const STRONG_LOG_N: u8 = 18;

/// Web3 Secret Storage v3 (scrypt, aes-128-ctr), as eth-keystore reads it, with a chosen cost.
pub fn keystore_json(key: &[u8; 32], password: &str, log_n: u8) -> Result<Zeroizing<String>, KeyError> {
    use ctr::cipher::{KeyIvInit, StreamCipher};
    let mut rng = rand::rngs::OsRng;
    let (mut salt, mut iv, mut id) = ([0u8; 32], [0u8; 16], [0u8; 16]);
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut iv);
    rng.fill_bytes(&mut id);
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    let mut dk = Zeroizing::new([0u8; 32]);
    let params = scrypt::Params::new(log_n, 8, 1).map_err(|_| KeyError::Io)?;
    scrypt::scrypt(password.as_bytes(), &salt, &params, &mut dk[..]).map_err(|_| KeyError::Io)?;
    let mut ct = Zeroizing::new(key.to_vec());
    ctr::Ctr128BE::<aes::Aes128>::new(dk[..16].into(), (&iv).into()).apply_keystream(&mut ct);
    let mac = alloy_primitives::keccak256([&dk[16..], &ct[..]].concat());
    let h = hex::encode(id);
    let id = format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]);
    let v = serde_json::json!({
        "crypto": {
            "cipher": "aes-128-ctr",
            "cipherparams": {"iv": hex::encode(iv)},
            "ciphertext": hex::encode(&ct[..]),
            "kdf": "scrypt",
            "kdfparams": {"dklen": 32, "n": 1u32 << log_n, "p": 1, "r": 8, "salt": hex::encode(salt)},
            "mac": hex::encode(mac),
        },
        "id": id,
        "version": 3,
    });
    Ok(Zeroizing::new(v.to_string()))
}

/// Writes a new keystore for `key`; never replaces an existing file.
pub fn store_keystore(path: &Path, key: &[u8; 32], password: &str, log_n: u8) -> Result<Address, KeyError> {
    let address = PrivateKeySigner::from_bytes(&B256::from(*key)).map_err(|_| KeyError::WrongAddress)?.address();
    let json = keystore_json(key, password, log_n)?;
    let dir = path.parent().ok_or(KeyError::Io)?;
    private_dir(dir).map_err(|_| KeyError::Io)?;
    if path.exists() {
        return Err(KeyError::Io);
    }
    #[cfg(windows)]
    crate::win::new_keystore_via_staging(path, |stage, name| std::fs::write(stage.join(name), json.as_bytes()).map_err(|_| KeyError::Io))?;
    #[cfg(not(windows))]
    write_private(path, json.as_bytes()).map_err(|_| KeyError::Io)?;
    Ok(address)
}

/// The scrypt cost recorded in a keystore file.
pub fn keystore_log_n(path: &Path) -> Option<u8> {
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    let n = v["crypto"]["kdfparams"]["n"].as_u64()?;
    n.is_power_of_two().then(|| n.trailing_zeros() as u8)
}

/// Replaces the keystore at `path` with one for `key` under `password` at `log_n`, checking the new
/// file opens before it takes the old one's place.
pub fn replace_keystore(path: &Path, key: &[u8; 32], password: &str, log_n: u8) -> Result<Address, KeyError> {
    let staged = PathBuf::from(format!("{}.uvsign-{}.new", path.display(), &random_hex(4)[..]));
    let a = PrivateKeySigner::from_bytes(&B256::from(*key)).map_err(|_| KeyError::WrongAddress)?.address();
    let json = keystore_json(key, password, log_n)?;
    write_private_file(&staged, json.as_bytes()).map_err(|_| KeyError::Io)?;
    if open_keystore(&staged, password).map(|s| s.address()) != Ok(a) {
        let _ = std::fs::remove_file(&staged);
        return Err(KeyError::Io);
    }
    std::fs::rename(&staged, path).map_err(|_| KeyError::Io)?;
    if let Some(d) = path.parent() {
        sync_dir(d);
    }
    Ok(a)
}

/// Re-encrypts an existing keystore at `STRONG_LOG_N` with the same password.
pub fn strengthen_keystore(path: &Path, password: &str) -> Result<Address, KeyError> {
    let s = open_keystore(path, password)?;
    let key = Zeroizing::new(s.to_bytes().0);
    replace_keystore(path, &key, password, STRONG_LOG_N)
}

pub fn parse_private_key(key: &Zeroizing<String>) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    let hex = key.trim().trim_start_matches("0x");
    let mut bytes = Zeroizing::new([0u8; 32]);
    if hex.len() != 64 || !hex.is_ascii() {
        return Err(KeyError::WrongAddress);
    }
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| KeyError::WrongAddress)?;
    }
    PrivateKeySigner::from_bytes(&B256::from(*bytes)).map_err(|_| KeyError::WrongAddress)?;
    Ok(bytes)
}

pub fn random_key() -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    loop {
        rand::rngs::OsRng.fill_bytes(&mut key[..]);
        if PrivateKeySigner::from_bytes(&B256::from(*key)).is_ok() {
            return key;
        }
    }
}

/// Makes the rename or removal of a file in `dir` durable.
pub fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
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

/// A key the agent may use without a person. Its password is the user's hot-key password, held
/// only in memory; a `.pass` file next to it is the opt-in for unattended use.
pub struct HotKey {
    pub key: PathBuf,
    pub pass: PathBuf,
}

impl HotKey {
    pub fn at(dir: &Path, name: &str) -> HotKey {
        HotKey { key: dir.join(format!("{name}.key.json")), pass: dir.join(format!("{name}.pass")) }
    }

    /// `None` writes a random password to the `.pass` file.
    pub fn create(&self, password: Option<&str>) -> Result<Address, KeyError> {
        self.create_with(password, HOT_LOG_N)
    }

    pub fn create_with(&self, password: Option<&str>, log_n: u8) -> Result<Address, KeyError> {
        let key = random_key();
        match password {
            Some(pw) => store_keystore(&self.key, &key, pw, log_n),
            None => {
                let pw = random_hex(32);
                write_private(&self.pass, pw.as_bytes()).map_err(|_| KeyError::Io)?;
                store_keystore(&self.key, &key, &pw, 13)
            }
        }
    }

    /// With a `.pass` file only that file's password is used.
    pub fn open(&self, password: Option<&str>) -> Result<PrivateKeySigner, KeyError> {
        if self.has_pass_file() {
            let pw = Zeroizing::new(std::fs::read_to_string(&self.pass).map_err(|_| KeyError::Io)?);
            return open_keystore(&self.key, pw.trim());
        }
        open_keystore(&self.key, password.ok_or(KeyError::Locked)?)
    }

    pub fn exists(&self) -> bool {
        self.key.exists()
    }

    pub fn has_pass_file(&self) -> bool {
        self.pass.exists()
    }

    /// Re-encrypts the key with `password` at the hot-key cost and deletes its `.pass` file.
    pub fn lock(&self, password: &str) -> Result<Address, KeyError> {
        if !self.has_pass_file() {
            return Err(KeyError::Locked);
        }
        if let Ok(done) = open_keystore(&self.key, password) {
            std::fs::remove_file(&self.pass).map_err(|_| KeyError::Io)?;
            return Ok(done.address());
        }
        let old = self.open(None)?;
        let key = Zeroizing::new(old.to_bytes().0);
        let a = replace_keystore(&self.key, &key, password, HOT_LOG_N)?;
        if a != old.address() {
            return Err(KeyError::Io);
        }
        std::fs::remove_file(&self.pass).map_err(|_| KeyError::Io)?;
        Ok(a)
    }

    pub fn rename_to(&self, to: &HotKey) -> Result<(), KeyError> {
        std::fs::rename(&self.key, &to.key).map_err(|_| KeyError::Io)?;
        if self.has_pass_file() {
            std::fs::rename(&self.pass, &to.pass).map_err(|_| KeyError::Io)?;
        }
        Ok(())
    }

    pub fn remove(&self) {
        let _ = std::fs::remove_file(&self.key);
        let _ = std::fs::remove_file(&self.pass);
    }
}

/// Keeps other processes of the same user from reading this one's memory where the OS allows it.
pub fn harden_process() {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    #[cfg(target_os = "macos")]
    unsafe {
        libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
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

    /// EIP-191 personal message.
    pub async fn sign_message(&self, msg: &[u8]) -> Result<Signature, KeyError> {
        match self {
            Signer::Local(s) => s.sign_message_sync(msg).map_err(|_| KeyError::Unsupported),
            #[cfg(feature = "ledger")]
            Signer::Ledger(s) => s.sign_message(msg).await.map_err(|_| KeyError::Device),
            #[cfg(feature = "trezor")]
            Signer::Trezor(s) => alloy_signer::Signer::sign_message(s, msg).await.map_err(|_| KeyError::Device),
        }
    }
}
