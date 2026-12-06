use sha2::{Digest, Sha256, Sha512};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    time::Duration,
};

pub const RELEASE_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID13RU4V3zE8uRQ/y6X+sbyB+76eSkhKSc2r/jttKmVG uvsign-release";

/// sshsig namespace: signatures made for any other namespace must not verify.
pub const NAMESPACE: &str = "uvsign-release";

pub const RELEASES: &str = "https://github.com/uvstarr97/uvsign/releases";

const REDIRECT_HOSTS: [&str; 3] = ["github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"];

pub const CHECK_EVERY_SECS: u64 = 86_400;

const MAX_SUMS: usize = 64 * 1024;
const MAX_SIG: usize = 16 * 1024;
const MAX_CHANGELOG: usize = 2 * 1024 * 1024;
const MAX_BINARY: usize = 128 * 1024 * 1024;

/// Linux always updates from the static musl build.
pub const TARGET: &str = if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
    "x86_64-unknown-linux-musl"
} else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
    "aarch64-unknown-linux-musl"
} else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
    "aarch64-apple-darwin"
} else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
    "x86_64-apple-darwin"
} else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
    "x86_64-pc-windows-msvc"
} else {
    ""
};

pub const CURRENT: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    NoKey,
    Network,
    BadSignature,
    BadSums,
    NotInRelease,
    ChecksumMismatch,
    Downgrade,
    UpToDate,
    UnsupportedPlatform,
    Busy,
    NoPrevious,
    BadBinary,
    Io(String),
}

impl UpdateError {
    pub fn code(&self) -> &'static str {
        match self {
            UpdateError::NoKey => "NO_RELEASE_KEY",
            UpdateError::Network => "UPDATE_UNREACHABLE",
            UpdateError::BadSignature => "BAD_SIGNATURE",
            UpdateError::BadSums => "BAD_SHA256SUMS",
            UpdateError::NotInRelease => "NOT_IN_RELEASE",
            UpdateError::ChecksumMismatch => "CHECKSUM_MISMATCH",
            UpdateError::Downgrade => "DOWNGRADE_REFUSED",
            UpdateError::UpToDate => "UP_TO_DATE",
            UpdateError::UnsupportedPlatform => "UNSUPPORTED_PLATFORM",
            UpdateError::Busy => "BUSY",
            UpdateError::NoPrevious => "NO_PREVIOUS",
            UpdateError::BadBinary => "BAD_BINARY",
            UpdateError::Io(_) => "IO",
        }
    }

    pub fn reason(&self) -> String {
        match self {
            UpdateError::NoKey => "this build has no release key, so it cannot check a release (build from source, or install a release build)".into(),
            UpdateError::Network => "the release could not be downloaded".into(),
            UpdateError::BadSignature => "the release signature does not verify against the key built into uvsign; nothing was installed".into(),
            UpdateError::BadSums => "the release's SHA256SUMS is malformed; nothing was installed".into(),
            UpdateError::NotInRelease => "the release has no build for this system".into(),
            UpdateError::ChecksumMismatch => "the download does not match the signed SHA256SUMS; nothing was installed".into(),
            UpdateError::Downgrade => "the offered release is older than this one; refused".into(),
            UpdateError::UpToDate => "uvsign is up to date".into(),
            UpdateError::UnsupportedPlatform => "there are no release builds for this system; build from source".into(),
            UpdateError::Busy => "uvsign is in the middle of a confirmation or signing; finish it, then update".into(),
            UpdateError::NoPrevious => "there is no previous version to roll back to".into(),
            UpdateError::BadBinary => "the new binary did not start or reported another version; nothing was replaced".into(),
            UpdateError::Io(e) => format!("could not replace the binary: {e}"),
        }
    }
}

impl From<io::Error> for UpdateError {
    fn from(e: io::Error) -> Self {
        UpdateError::Io(e.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u64, pub u64, pub u64);

impl Version {
    pub fn parse(s: &str) -> Option<Version> {
        let mut it = s.split('.');
        let mut n = || -> Option<u64> {
            let p = it.next()?;
            if p.is_empty() || p.len() > 9 || !p.bytes().all(|b| b.is_ascii_digit()) || (p.len() > 1 && p.starts_with('0')) {
                return None;
            }
            p.parse().ok()
        };
        let v = Version(n()?, n()?, n()?);
        it.next().is_none().then_some(v)
    }

    pub fn current() -> Version {
        Version::parse(CURRENT).expect("CARGO_PKG_VERSION is MAJOR.MINOR.PATCH")
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Result<&'a [u8], UpdateError> {
    if b.len() < n {
        return Err(UpdateError::BadSignature);
    }
    let (h, t) = b.split_at(n);
    *b = t;
    Ok(h)
}

fn u32be(b: &mut &[u8]) -> Result<u32, UpdateError> {
    Ok(u32::from_be_bytes(take(b, 4)?.try_into().expect("4 bytes")))
}

fn string<'a>(b: &mut &'a [u8]) -> Result<&'a [u8], UpdateError> {
    let n = u32be(b)? as usize;
    take(b, n)
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

pub fn parse_public_key(line: &str) -> Result<[u8; 32], UpdateError> {
    use base64::Engine;
    let mut parts = line.split_whitespace();
    if parts.next() != Some("ssh-ed25519") {
        return Err(UpdateError::NoKey);
    }
    let blob = base64::engine::general_purpose::STANDARD.decode(parts.next().ok_or(UpdateError::NoKey)?).map_err(|_| UpdateError::NoKey)?;
    key_from_blob(&blob).map_err(|_| UpdateError::NoKey)
}

fn key_from_blob(blob: &[u8]) -> Result<[u8; 32], UpdateError> {
    let mut b = blob;
    if string(&mut b)? != b"ssh-ed25519" {
        return Err(UpdateError::BadSignature);
    }
    let k = string(&mut b)?;
    if !b.is_empty() || k.len() != 32 {
        return Err(UpdateError::BadSignature);
    }
    Ok(k.try_into().expect("32 bytes"))
}

/// PROTOCOL.sshsig, Ed25519 only; the embedded key must equal `key`, no trailing data.
pub fn verify_sshsig(key: &[u8; 32], namespace: &str, message: &[u8], armored: &str) -> Result<(), UpdateError> {
    use base64::Engine;
    let text = armored.trim();
    let body =
        text.strip_prefix("-----BEGIN SSH SIGNATURE-----").and_then(|t| t.strip_suffix("-----END SSH SIGNATURE-----")).ok_or(UpdateError::BadSignature)?;
    let b64: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let raw = base64::engine::general_purpose::STANDARD.decode(b64).map_err(|_| UpdateError::BadSignature)?;
    let mut b = raw.as_slice();
    if take(&mut b, 6)? != b"SSHSIG" || u32be(&mut b)? != 1 {
        return Err(UpdateError::BadSignature);
    }
    let signer = key_from_blob(string(&mut b)?)?;
    let ns = string(&mut b)?;
    let reserved = string(&mut b)?;
    let hash_alg = string(&mut b)?;
    let sig_blob = string(&mut b)?;
    if !b.is_empty() || signer != *key || ns != namespace.as_bytes() || hash_alg != b"sha512" {
        return Err(UpdateError::BadSignature);
    }
    let mut s = sig_blob;
    if string(&mut s)? != b"ssh-ed25519" {
        return Err(UpdateError::BadSignature);
    }
    let sig = string(&mut s)?;
    if !s.is_empty() || sig.len() != 64 {
        return Err(UpdateError::BadSignature);
    }
    let mut signed = b"SSHSIG".to_vec();
    put_string(&mut signed, ns);
    put_string(&mut signed, reserved);
    put_string(&mut signed, hash_alg);
    put_string(&mut signed, &Sha512::digest(message));
    let vk = ed25519_dalek::VerifyingKey::from_bytes(key).map_err(|_| UpdateError::BadSignature)?;
    let sig = ed25519_dalek::Signature::from_bytes(sig.try_into().expect("64 bytes"));
    vk.verify_strict(&signed, &sig).map_err(|_| UpdateError::BadSignature)
}

#[derive(Debug, Clone)]
pub struct Sums {
    pub version: Version,
    pub files: Vec<(String, [u8; 32])>,
}

fn name_ok(n: &str) -> bool {
    !n.is_empty() && n.len() <= 128 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) && !n.starts_with('.')
}

impl Sums {
    /// Every name is `uvsign-<version>-…`, one version, no duplicates.
    pub fn parse(text: &str) -> Result<Sums, UpdateError> {
        let mut files: Vec<(String, [u8; 32])> = vec![];
        let mut version = None;
        for line in text.lines() {
            if line.is_empty() {
                continue;
            }
            let (hash, name) = line.split_at_checked(64).ok_or(UpdateError::BadSums)?;
            let name = name.strip_prefix("  ").or_else(|| name.strip_prefix(" *")).ok_or(UpdateError::BadSums)?;
            let mut h = [0u8; 32];
            if hash.bytes().any(|c| c.is_ascii_uppercase()) {
                return Err(UpdateError::BadSums);
            }
            hex::decode_to_slice(hash, &mut h).map_err(|_| UpdateError::BadSums)?;
            if !name_ok(name) || files.iter().any(|(n, _)| n == name) {
                return Err(UpdateError::BadSums);
            }
            let rest = name.strip_prefix("uvsign-").ok_or(UpdateError::BadSums)?;
            let v = Version::parse(rest.split('-').next().unwrap_or("")).ok_or(UpdateError::BadSums)?;
            if version.is_some_and(|x| x != v) {
                return Err(UpdateError::BadSums);
            }
            version = Some(v);
            files.push((name.to_string(), h));
        }
        Ok(Sums { version: version.ok_or(UpdateError::BadSums)?, files })
    }

    pub fn hash(&self, name: &str) -> Option<[u8; 32]> {
        self.files.iter().find(|(n, _)| n == name).map(|(_, h)| *h)
    }

    pub fn binary_name(&self, target: &str) -> String {
        format!("uvsign-{}-{target}{}", self.version, if target.contains("windows") { ".exe" } else { "" })
    }

    pub fn changelog_name(&self) -> String {
        format!("uvsign-{}-CHANGELOG.md", self.version)
    }
}

/// Nothing in an unsigned or wrongly signed file is parsed.
pub fn verified_sums(key_line: &str, sums: &[u8], sig: &[u8]) -> Result<Sums, UpdateError> {
    let key = parse_public_key(key_line)?;
    let sig = std::str::from_utf8(sig).map_err(|_| UpdateError::BadSignature)?;
    verify_sshsig(&key, NAMESPACE, sums, sig)?;
    Sums::parse(std::str::from_utf8(sums).map_err(|_| UpdateError::BadSums)?)
}

pub fn check_hash(sums: &Sums, name: &str, data: &[u8]) -> Result<(), UpdateError> {
    let want = sums.hash(name).ok_or(UpdateError::NotInRelease)?;
    if Sha256::digest(data).as_slice() != want {
        return Err(UpdateError::ChecksumMismatch);
    }
    Ok(())
}

pub fn changelog_excerpt(changelog: &str, current: Version, max_lines: usize) -> Vec<String> {
    let mut out = vec![];
    let mut keep = false;
    for line in changelog.lines() {
        if let Some(h) = line.strip_prefix("## ") {
            keep = Version::parse(h.split_whitespace().next().unwrap_or("")).is_some_and(|v| v > current);
        }
        if keep {
            out.push(line.chars().filter(|c| !c.is_control()).collect());
        }
    }
    while out.last().is_some_and(|l: &String| l.trim().is_empty()) {
        out.pop();
    }
    if out.len() > max_lines {
        out.truncate(max_lines);
        out.push("… (more in the full changelog)".into());
    }
    out
}

#[derive(Clone)]
pub struct Source {
    pub releases: String,
    pub key: String,
    pub http: reqwest::Client,
    pub strict_hosts: bool,
}

impl Source {
    pub fn official(tor_proxy: Option<&str>) -> Source {
        Source { releases: RELEASES.into(), key: RELEASE_KEY.into(), http: client(tor_proxy), strict_hosts: true }
    }
}

pub fn client(tor_proxy: Option<&str>) -> reqwest::Client {
    let mut b = reqwest::Client::builder()
        .no_proxy()
        .user_agent("uvsign")
        .connect_timeout(Duration::from_secs(if tor_proxy.is_some() { 60 } else { 15 }))
        .timeout(Duration::from_secs(if tor_proxy.is_some() { 600 } else { 300 }))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(p) = tor_proxy {
        b = b.proxy(reqwest::Proxy::all(p).expect("valid proxy url"));
    }
    b.build().expect("http client")
}

async fn fetch(src: &Source, url: &str, max: usize) -> Result<Vec<u8>, UpdateError> {
    let mut url = reqwest::Url::parse(url).map_err(|_| UpdateError::Network)?;
    for _ in 0..6 {
        if src.strict_hosts && (url.scheme() != "https" || !url.host_str().is_some_and(|h| REDIRECT_HOSTS.contains(&h))) {
            return Err(UpdateError::Network);
        }
        let mut r = src.http.get(url.clone()).send().await.map_err(|_| UpdateError::Network)?;
        if r.status().is_redirection() {
            let loc = r.headers().get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok()).ok_or(UpdateError::Network)?;
            url = url.join(loc).map_err(|_| UpdateError::Network)?;
            continue;
        }
        if !r.status().is_success() || r.content_length().is_some_and(|n| n > max as u64) {
            return Err(UpdateError::Network);
        }
        let mut out = vec![];
        while let Some(chunk) = r.chunk().await.map_err(|_| UpdateError::Network)? {
            if out.len() + chunk.len() > max {
                return Err(UpdateError::Network);
            }
            out.extend_from_slice(&chunk);
        }
        return Ok(out);
    }
    Err(UpdateError::Network)
}

pub async fn latest(src: &Source) -> Result<Sums, UpdateError> {
    parse_public_key(&src.key)?;
    let base = format!("{}/latest/download", src.releases);
    let sums = fetch(src, &format!("{base}/SHA256SUMS"), MAX_SUMS).await?;
    let sig = fetch(src, &format!("{base}/SHA256SUMS.sig"), MAX_SIG).await?;
    verified_sums(&src.key, &sums, &sig)
}

pub async fn download(src: &Source, sums: &Sums, name: &str, max: usize) -> Result<Vec<u8>, UpdateError> {
    sums.hash(name).ok_or(UpdateError::NotInRelease)?;
    let data = fetch(src, &format!("{}/download/v{}/{name}", src.releases, sums.version), max).await?;
    check_hash(sums, name, &data)?;
    Ok(data)
}

pub async fn changelog(src: &Source, sums: &Sums) -> Option<String> {
    let name = sums.changelog_name();
    sums.hash(&name)?;
    download(src, sums, &name, MAX_CHANGELOG).await.ok().and_then(|d| String::from_utf8(d).ok())
}

/// Held shared by every signing flow; an update takes it exclusively.
pub fn busy(home: &Path) -> Option<fs::File> {
    let f = lock_file(home).ok()??;
    f.lock_shared().ok()?;
    Some(f)
}

/// None when the home does not exist: the lock file must never create it.
fn lock_file(home: &Path) -> io::Result<Option<fs::File>> {
    if !home.is_dir() {
        return Ok(None);
    }
    fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(home.join("update.lock")).map(Some)
}

pub fn idle(home: &Path) -> Result<Option<fs::File>, UpdateError> {
    let Some(f) = lock_file(home).map_err(|_| UpdateError::Busy)? else { return Ok(None) };
    match f.try_lock() {
        Ok(()) => Ok(Some(f)),
        Err(_) => Err(UpdateError::Busy),
    }
}

pub trait Fs {
    fn exists(&self, p: &Path) -> bool;
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;
    fn remove(&self, p: &Path) -> io::Result<()>;
    fn link_or_copy(&self, from: &Path, to: &Path) -> io::Result<()>;
    fn list(&self, dir: &Path) -> Vec<PathBuf>;
}

pub struct RealFs;

impl Fs for RealFs {
    fn exists(&self, p: &Path) -> bool {
        fs::symlink_metadata(p).is_ok()
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }
    fn remove(&self, p: &Path) -> io::Result<()> {
        fs::remove_file(p)
    }
    fn link_or_copy(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::hard_link(from, to).or_else(|_| fs::copy(from, to).map(|_| ()))
    }
    fn list(&self, dir: &Path) -> Vec<PathBuf> {
        fs::read_dir(dir).map(|r| r.filter_map(|e| e.ok().map(|e| e.path())).collect()).unwrap_or_default()
    }
}

pub fn prev_path(exe: &Path) -> PathBuf {
    let stem = exe.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "uvsign".into());
    match exe.extension() {
        Some(e) => exe.with_file_name(format!("{stem}.prev.{}", e.to_string_lossy())),
        None => exe.with_file_name(format!("{stem}.prev")),
    }
}

fn scratch_name(exe: &Path, what: &str) -> PathBuf {
    let ext = exe.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    exe.with_file_name(format!(".uvsign-{what}-{}{ext}", *crate::keys::random_hex(6)))
}

/// Unix: renaming over the running binary is atomic; `prev` is linked or copied first.
pub fn swap_unix(fs: &dyn Fs, exe: &Path, new: &Path) -> io::Result<()> {
    let prev = prev_path(exe);
    if fs.exists(&prev) {
        fs.remove(&prev)?;
    }
    fs.link_or_copy(exe, &prev)?;
    fs.rename(new, exe)
}

/// Windows: a running .exe can be renamed but not overwritten or deleted.
pub fn swap_windows(fs: &dyn Fs, exe: &Path, new: &Path) -> io::Result<()> {
    let prev = prev_path(exe);
    clean_leftovers(fs, exe);
    if fs.exists(&prev) {
        let aside = scratch_name(exe, "old");
        fs.rename(&prev, &aside)?;
        let _ = fs.remove(&aside);
    }
    fs.rename(exe, &prev)?;
    if let Err(e) = fs.rename(new, exe) {
        fs.rename(&prev, exe)?;
        return Err(e);
    }
    Ok(())
}

fn clean_leftovers(fs: &dyn Fs, exe: &Path) {
    if let Some(dir) = exe.parent() {
        for p in fs.list(dir) {
            if p.file_name().is_some_and(|n| n.to_string_lossy().starts_with(".uvsign-old-")) {
                let _ = fs.remove(&p);
            }
        }
    }
}

pub fn rollback_with(fs: &dyn Fs, exe: &Path, windows: bool) -> Result<(), UpdateError> {
    let prev = prev_path(exe);
    if !fs.exists(&prev) {
        return Err(UpdateError::NoPrevious);
    }
    if windows {
        clean_leftovers(fs, exe);
        let aside = scratch_name(exe, "old");
        fs.rename(exe, &aside)?;
        if let Err(e) = fs.rename(&prev, exe) {
            fs.rename(&aside, exe)?;
            return Err(e.into());
        }
        let _ = fs.remove(&aside);
    } else {
        fs.rename(&prev, exe)?;
    }
    Ok(())
}

/// A first run can be slow under XProtect or antivirus scans.
pub const SELF_TEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub fn self_test(bin: &Path, expect: Version, timeout: std::time::Duration) -> Result<(), UpdateError> {
    use std::io::Read;
    let mut child = std::process::Command::new(bin)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|_| UpdateError::BadBinary)?;
    let start = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if start.elapsed() < timeout => std::thread::sleep(std::time::Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(UpdateError::BadBinary);
            }
        }
    };
    let mut out = String::new();
    if let Some(o) = child.stdout.take() {
        let _ = o.take(4096).read_to_string(&mut out);
    }
    if !status.success() || out.trim() != format!("uvsign {expect}") {
        return Err(UpdateError::BadBinary);
    }
    Ok(())
}

pub fn prepare_binary(exe: &Path, binary: &[u8], expect: Version, self_test_on: bool) -> Result<PathBuf, UpdateError> {
    let tmp = scratch_name(exe, "new");
    let r = (|| {
        let mut o = fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o755);
        }
        let mut f = o.open(&tmp)?;
        f.write_all(binary)?;
        f.sync_all()?;
        drop(f);
        if fs::read(&tmp)? != binary {
            return Err(UpdateError::ChecksumMismatch);
        }
        if self_test_on {
            self_test(&tmp, expect, SELF_TEST_TIMEOUT)?;
        }
        Ok(())
    })();
    match r {
        Ok(()) => Ok(tmp),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

pub fn swap_in(exe: &Path, new: &Path) -> Result<(), UpdateError> {
    let r = if cfg!(windows) { swap_windows(&RealFs, exe, new) } else { swap_unix(&RealFs, exe, new) };
    if r.is_err() {
        let _ = fs::remove_file(new);
    }
    Ok(r?)
}

pub fn install_binary(exe: &Path, binary: &[u8], expect: Version, self_test: bool) -> Result<(), UpdateError> {
    let new = prepare_binary(exe, binary, expect, self_test)?;
    swap_in(exe, &new)
}

pub fn rollback(exe: &Path) -> Result<(), UpdateError> {
    rollback_with(&RealFs, exe, cfg!(windows))
}

pub fn current_exe() -> Result<PathBuf, UpdateError> {
    let p = std::env::current_exe()?;
    // Not canonicalized on Windows: it would add a \\?\ prefix.
    if cfg!(windows) {
        return Ok(p);
    }
    Ok(fs::canonicalize(&p).unwrap_or(p))
}

pub async fn update_to(src: &Source, sums: &Sums, home: &Path, exe: &Path, self_test: bool) -> Result<(), UpdateError> {
    if TARGET.is_empty() {
        return Err(UpdateError::UnsupportedPlatform);
    }
    refuse_old(sums.version, Version::current())?;
    let name = sums.binary_name(TARGET);
    let binary = download(src, sums, &name, MAX_BINARY).await?;
    drop(idle(home)?);
    let (exe2, version) = (exe.to_path_buf(), sums.version);
    let new = tokio::task::spawn_blocking(move || prepare_binary(&exe2, &binary, version, self_test)).await.map_err(|_| UpdateError::BadBinary)??;
    let _idle = match idle(home) {
        Ok(l) => l,
        Err(e) => {
            let _ = fs::remove_file(&new);
            return Err(e);
        }
    };
    swap_in(exe, &new)
}

pub fn refuse_old(offered: Version, current: Version) -> Result<(), UpdateError> {
    match offered.cmp(&current) {
        std::cmp::Ordering::Greater => Ok(()),
        std::cmp::Ordering::Equal => Err(UpdateError::UpToDate),
        std::cmp::Ordering::Less => Err(UpdateError::Downgrade),
    }
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct Seen {
    checked: u64,
    latest: Option<String>,
}

fn seen_path(home: &Path) -> PathBuf {
    home.join("update-check.json")
}

pub async fn daily(src: &Source, home: &Path, now: u64) -> Option<Version> {
    if !home.join("config.toml").exists() {
        return None;
    }
    let mut seen: Seen = fs::read(seen_path(home)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    if now.saturating_sub(seen.checked) >= CHECK_EVERY_SECS || seen.checked > now {
        if let Ok(s) = latest(src).await {
            seen.latest = Some(s.version.to_string());
        }
        seen.checked = now;
        let _ = crate::keys::write_private(&seen_path(home), &serde_json::to_vec(&seen).unwrap_or_default());
    }
    seen.latest.as_deref().and_then(Version::parse).filter(|v| *v > Version::current())
}

pub fn notice(v: Version) -> String {
    format!("uvsign {v} is available (you have {CURRENT}). Run `uvsign update` in a terminal to see what changed and install it.")
}
