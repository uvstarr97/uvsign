//! `uvsign update` against a local release server; every key here is a test key.

use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256, Sha512};
use std::{
    collections::HashMap,
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use uvsign::update::{self, Fs, Source, Sums, UpdateError, Version};

fn put(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn key_blob(sk: &SigningKey) -> Vec<u8> {
    let mut b = vec![];
    put(&mut b, b"ssh-ed25519");
    put(&mut b, sk.verifying_key().as_bytes());
    b
}

fn pub_line(sk: &SigningKey) -> String {
    format!("ssh-ed25519 {} uvsign-TEST-key", base64::engine::general_purpose::STANDARD.encode(key_blob(sk)))
}

fn sign(sk: &SigningKey, ns: &str, msg: &[u8]) -> String {
    let mut signed = b"SSHSIG".to_vec();
    put(&mut signed, ns.as_bytes());
    put(&mut signed, b"");
    put(&mut signed, b"sha512");
    put(&mut signed, &Sha512::digest(msg));
    let sig = sk.sign(&signed);
    let mut sb = vec![];
    put(&mut sb, b"ssh-ed25519");
    put(&mut sb, &sig.to_bytes());
    let mut raw = b"SSHSIG".to_vec();
    raw.extend_from_slice(&1u32.to_be_bytes());
    put(&mut raw, &key_blob(sk));
    put(&mut raw, ns.as_bytes());
    put(&mut raw, b"");
    put(&mut raw, b"sha512");
    put(&mut raw, &sb);
    let b64 = base64::engine::general_purpose::STANDARD.encode(raw);
    let lines: Vec<&str> = b64.as_bytes().chunks(70).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!("-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----\n", lines.join("\n"))
}

fn test_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn other_key() -> SigningKey {
    SigningKey::from_bytes(&[9u8; 32])
}

fn hex256(d: &[u8]) -> String {
    hex::encode(Sha256::digest(d))
}

#[cfg(unix)]
fn ssh_keygen() -> bool {
    std::process::Command::new("ssh-keygen").arg("-?").stdin(std::process::Stdio::null()).output().is_ok()
}

#[cfg(unix)]
#[test]
fn ssh_keygen_signature_verifies_and_tampering_fails() {
    if !ssh_keygen() {
        eprintln!("skipped: no ssh-keygen");
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let key = d.path().join("k");
    let st = std::process::Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-C", "uvsign-TEST", "-f"]).arg(&key).status().unwrap();
    assert!(st.success());
    let msg = d.path().join("SHA256SUMS");
    std::fs::write(&msg, b"hello release\n").unwrap();
    let st = std::process::Command::new("ssh-keygen").args(["-q", "-Y", "sign", "-n", update::NAMESPACE, "-f"]).arg(&key).arg(&msg).status().unwrap();
    assert!(st.success());
    let sig = std::fs::read_to_string(d.path().join("SHA256SUMS.sig")).unwrap();
    let pubk = update::parse_public_key(&std::fs::read_to_string(key.with_extension("pub")).unwrap()).unwrap();
    update::verify_sshsig(&pubk, update::NAMESPACE, b"hello release\n", &sig).unwrap();
    assert_eq!(update::verify_sshsig(&pubk, update::NAMESPACE, b"hello release!\n", &sig), Err(UpdateError::BadSignature));
    assert_eq!(update::verify_sshsig(&pubk, "file", b"hello release\n", &sig), Err(UpdateError::BadSignature));
    let other = update::parse_public_key(&pub_line(&other_key())).unwrap();
    assert_eq!(update::verify_sshsig(&other, update::NAMESPACE, b"hello release\n", &sig), Err(UpdateError::BadSignature));
    std::fs::remove_file(d.path().join("SHA256SUMS.sig")).unwrap();
    let st = std::process::Command::new("ssh-keygen").args(["-q", "-Y", "sign", "-n", "git", "-f"]).arg(&key).arg(&msg).status().unwrap();
    assert!(st.success());
    let git_sig = std::fs::read_to_string(d.path().join("SHA256SUMS.sig")).unwrap();
    assert_eq!(update::verify_sshsig(&pubk, update::NAMESPACE, b"hello release\n", &git_sig), Err(UpdateError::BadSignature));
}

#[cfg(unix)]
#[test]
fn rust_signature_verifies_with_ssh_keygen() {
    if !ssh_keygen() {
        eprintln!("skipped: no ssh-keygen");
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let sk = test_key();
    std::fs::write(d.path().join("allowed"), format!("uvsign-release namespaces=\"{}\" {}\n", update::NAMESPACE, pub_line(&sk))).unwrap();
    std::fs::write(d.path().join("sig"), sign(&sk, update::NAMESPACE, b"abc")).unwrap();
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("printf abc | ssh-keygen -Y verify -f {0}/allowed -I uvsign-release -n {1} -s {0}/sig", d.path().display(), update::NAMESPACE))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn signature_edge_cases() {
    let sk = test_key();
    let k = update::parse_public_key(&pub_line(&sk)).unwrap();
    let good = sign(&sk, update::NAMESPACE, b"m");
    update::verify_sshsig(&k, update::NAMESPACE, b"m", &good).unwrap();
    for bad in ["", "-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----", "garbage", &good.replace("BEGIN SSH SIGNATURE", "BEGIN PGP SIGNATURE")] {
        assert_eq!(update::verify_sshsig(&k, update::NAMESPACE, b"m", bad), Err(UpdateError::BadSignature));
    }
    let body: String = good.lines().filter(|l| !l.starts_with("-----")).collect();
    let mut raw = base64::engine::general_purpose::STANDARD.decode(&body).unwrap();
    for i in [10, raw.len() / 2, raw.len() - 1] {
        raw[i] ^= 1;
        let armored = format!("-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----", base64::engine::general_purpose::STANDARD.encode(&raw));
        assert_eq!(update::verify_sshsig(&k, update::NAMESPACE, b"m", &armored), Err(UpdateError::BadSignature), "bit {i}");
        raw[i] ^= 1;
    }
    assert_eq!(
        update::parse_public_key(update::RELEASE_KEY).err(),
        if update::RELEASE_KEY.starts_with("ssh-ed25519 ") { None } else { Some(UpdateError::NoKey) }
    );
    assert_eq!(update::parse_public_key("ssh-rsa AAAAB3NzaC1yc2E= x"), Err(UpdateError::NoKey));
}

#[test]
fn sums_parsing() {
    let h = "a".repeat(64);
    let s = Sums::parse(&format!("{h}  uvsign-0.3.0-x86_64-unknown-linux-musl\n{h} *uvsign-0.3.0-CHANGELOG.md\n")).unwrap();
    assert_eq!(s.version, Version(0, 3, 0));
    assert_eq!(s.binary_name("x86_64-pc-windows-msvc"), "uvsign-0.3.0-x86_64-pc-windows-msvc.exe");
    for bad in [
        format!("{h}  uvsign-0.3.0-a\n{h}  uvsign-0.3.1-b\n"), // two versions
        format!("{h}  uvsign-0.3.0-a\n{h}  uvsign-0.3.0-a\n"), // a name twice
        format!("{h}  ../uvsign-0.3.0-a\n"),                   // a path
        format!("{h}  other-0.3.0-a\n"),                       // not ours
        format!("{}  uvsign-0.3.0-a\n", "A".repeat(64)),       // uppercase hex
        format!("{}  uvsign-0.3.0-a\n", "g".repeat(64)),       // not hex
        format!("{h} uvsign-0.3.0-a\n"),                       // one space
        format!("{h}  uvsign-0.3-a\n"),                        // short version
        format!("{h}  uvsign-00.3.0-a\n"),                     // leading zero
        String::new(),
    ] {
        assert_eq!(Sums::parse(&bad).err(), Some(UpdateError::BadSums), "{bad}");
    }
}

#[test]
fn versions_and_downgrade() {
    assert!(Version(0, 10, 0) > Version(0, 9, 9));
    assert!(Version(1, 0, 0) > Version(0, 99, 99));
    assert_eq!(update::refuse_old(Version(0, 2, 2), Version(0, 2, 3)), Err(UpdateError::Downgrade));
    assert_eq!(update::refuse_old(Version(0, 2, 3), Version(0, 2, 3)), Err(UpdateError::UpToDate));
    assert_eq!(update::refuse_old(Version(0, 2, 4), Version(0, 2, 3)), Ok(()));
    assert_eq!(Version::parse("0.2.3-rc1"), None);
    assert_eq!(Version::parse("0.2.3.4"), None);
}

#[test]
fn changelog_excerpt_shows_only_newer() {
    let cl = "# Changelog\n\n## 0.3.0 (2027-01-01)\n\n- new\n\n## 0.2.4 (2026-12-20)\n\n- fix\n\n## 0.2.3\n\n- old\n";
    let ex = update::changelog_excerpt(cl, Version(0, 2, 3), 30);
    assert_eq!(ex.first().unwrap(), "## 0.3.0 (2027-01-01)");
    assert!(ex.iter().any(|l| l == "- fix"));
    assert!(!ex.iter().any(|l| l.contains("old")));
    assert_eq!(update::changelog_excerpt(cl, Version(0, 2, 3), 2).len(), 3);
}

struct Release {
    files: HashMap<String, Vec<u8>>,
    hits: Arc<Mutex<Vec<String>>>,
}

async fn serve(files: HashMap<String, Vec<u8>>, version: &str) -> (String, Arc<Mutex<Vec<String>>>) {
    let hits = Arc::new(Mutex::new(vec![]));
    let rel = Arc::new(Release { files, hits: hits.clone() });
    let tag = format!("v{version}");
    let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
        let rel = rel.clone();
        let tag = tag.clone();
        async move {
            use axum::response::IntoResponse;
            let p = uri.path().to_string();
            rel.hits.lock().unwrap().push(p.clone());
            if let Some(f) = p.strip_prefix("/releases/latest/download/") {
                return axum::response::Redirect::temporary(&format!("/releases/download/{tag}/{f}")).into_response();
            }
            let f = p.strip_prefix(&format!("/releases/download/{tag}/")).unwrap_or("");
            match rel.files.get(f) {
                Some(b) => b.clone().into_response(),
                None => axum::http::StatusCode::NOT_FOUND.into_response(),
            }
        }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}/releases"), hits)
}

fn fake_binary(version: &str) -> Vec<u8> {
    format!("#!/bin/sh\necho \"uvsign {version}\"\n").into_bytes()
}

struct Fixture {
    files: HashMap<String, Vec<u8>>,
    version: String,
}

fn release(version: &str, signer: &SigningKey, binary: &[u8]) -> Fixture {
    let bin_name = format!("uvsign-{version}-{}{}", update::TARGET, if cfg!(windows) { ".exe" } else { "" });
    let cl = format!("# Changelog\n\n## {version} (2027-01-01)\n\n- something new\n");
    let cl_name = format!("uvsign-{version}-CHANGELOG.md");
    let sums = format!("{}  {bin_name}\n{}  {cl_name}\n", hex256(binary), hex256(cl.as_bytes()));
    let mut files = HashMap::new();
    files.insert("SHA256SUMS.sig".to_string(), sign(signer, update::NAMESPACE, sums.as_bytes()).into_bytes());
    files.insert("SHA256SUMS".to_string(), sums.into_bytes());
    files.insert(bin_name, binary.to_vec());
    files.insert(cl_name, cl.into_bytes());
    Fixture { files, version: version.into() }
}

fn source(base: String) -> Source {
    Source { releases: base, key: pub_line(&test_key()), http: update::client(None), strict_hosts: false }
}

struct Install {
    _d: tempfile::TempDir,
    exe: PathBuf,
    home: PathBuf,
}

fn installed() -> Install {
    let d = tempfile::tempdir().unwrap();
    let exe = d.path().join(if cfg!(windows) { "uvsign.exe" } else { "uvsign" });
    std::fs::write(&exe, fake_binary(update::CURRENT)).unwrap();
    let home = d.path().join("home");
    std::fs::create_dir(&home).unwrap();
    Install { _d: d, exe, home }
}

fn dir_names(p: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(p.parent().unwrap()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    v.sort();
    v
}

#[cfg(unix)]
#[tokio::test]
async fn update_then_rollback() {
    let f = release("0.9.0", &test_key(), &fake_binary("0.9.0"));
    let (base, _) = serve(f.files, &f.version).await;
    let src = source(base);
    let i = installed();
    let sums = update::latest(&src).await.unwrap();
    assert_eq!(sums.version, Version(0, 9, 0));
    let cl = update::changelog(&src, &sums).await.unwrap();
    assert!(update::changelog_excerpt(&cl, Version::current(), 30).iter().any(|l| l.contains("something new")));
    update::update_to(&src, &sums, &i.home, &i.exe, true).await.unwrap();
    assert_eq!(std::fs::read(&i.exe).unwrap(), fake_binary("0.9.0"));
    assert_eq!(std::fs::read(update::prev_path(&i.exe)).unwrap(), fake_binary(update::CURRENT));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&i.exe).unwrap().permissions().mode() & 0o777, 0o755);
    assert_eq!(dir_names(&i.exe), vec!["home", "uvsign", "uvsign.prev"]);
    update::rollback(&i.exe).unwrap();
    assert_eq!(std::fs::read(&i.exe).unwrap(), fake_binary(update::CURRENT));
    assert!(!update::prev_path(&i.exe).exists());
    assert_eq!(update::rollback(&i.exe), Err(UpdateError::NoPrevious));
}

async fn refused(f: Fixture, want: UpdateError) {
    let (base, _) = serve(f.files, &f.version).await;
    let src = source(base);
    let i = installed();
    let before = dir_names(&i.exe);
    let r = async {
        let sums = update::latest(&src).await?;
        update::update_to(&src, &sums, &i.home, &i.exe, true).await
    }
    .await;
    assert_eq!(r, Err(want));
    assert_eq!(std::fs::read(&i.exe).unwrap(), fake_binary(update::CURRENT), "the binary was not touched");
    assert_eq!(dir_names(&i.exe), before, "nothing left behind");
}

#[tokio::test]
async fn signature_by_another_key_is_refused() {
    refused(release("0.9.0", &other_key(), &fake_binary("0.9.0")), UpdateError::BadSignature).await;
}

#[tokio::test]
async fn tampered_sums_are_refused() {
    let mut f = release("0.9.0", &test_key(), &fake_binary("0.9.0"));
    let s = f.files.get_mut("SHA256SUMS").unwrap();
    s[0] = if s[0] == b'0' { b'1' } else { b'0' };
    refused(f, UpdateError::BadSignature).await;
}

#[tokio::test]
async fn missing_signature_is_refused() {
    let mut f = release("0.9.0", &test_key(), &fake_binary("0.9.0"));
    f.files.remove("SHA256SUMS.sig");
    refused(f, UpdateError::Network).await;
}

#[tokio::test]
async fn checksum_mismatch_is_refused() {
    let mut f = release("0.9.0", &test_key(), &fake_binary("0.9.0"));
    let name = f.files.keys().find(|k| k.contains(update::TARGET)).unwrap().clone();
    f.files.insert(name, fake_binary("0.9.0-evil"));
    refused(f, UpdateError::ChecksumMismatch).await;
}

#[tokio::test]
async fn older_signed_release_is_refused() {
    refused(release("0.1.0", &test_key(), &fake_binary("0.1.0")), UpdateError::Downgrade).await;
    refused(release(update::CURRENT, &test_key(), &fake_binary(update::CURRENT)), UpdateError::UpToDate).await;
}

#[cfg(unix)]
#[tokio::test]
async fn binary_that_reports_another_version_is_refused() {
    refused(release("0.9.0", &test_key(), &fake_binary("0.8.0")), UpdateError::BadBinary).await;
}

#[tokio::test]
async fn no_update_during_a_confirmation() {
    let f = release("0.9.0", &test_key(), &fake_binary("0.9.0"));
    let (base, _) = serve(f.files, &f.version).await;
    let src = source(base);
    let i = installed();
    let sums = update::latest(&src).await.unwrap();
    let busy = update::busy(&i.home).expect("lock");
    assert_eq!(update::update_to(&src, &sums, &i.home, &i.exe, true).await, Err(UpdateError::Busy));
    assert_eq!(std::fs::read(&i.exe).unwrap(), fake_binary(update::CURRENT));
    drop(busy);
    assert!(update::idle(&i.home).is_ok());
}

#[tokio::test]
async fn release_without_this_platform_is_refused() {
    let mut f = release("0.9.0", &test_key(), &fake_binary("0.9.0"));
    let sums = format!("{}  uvsign-0.9.0-riscv64-unknown-none\n", hex256(b"x"));
    f.files.insert("SHA256SUMS".into(), sums.clone().into_bytes());
    f.files.insert("SHA256SUMS.sig".into(), sign(&test_key(), update::NAMESPACE, sums.as_bytes()).into_bytes());
    refused(f, UpdateError::NotInRelease).await;
}

#[tokio::test]
async fn official_source_refuses_non_github_hosts() {
    let f = release("0.9.0", &test_key(), &fake_binary("0.9.0"));
    let (base, hits) = serve(f.files, &f.version).await;
    let mut src = source(base);
    src.strict_hosts = true;
    assert_eq!(update::latest(&src).await.err(), Some(UpdateError::Network));
    assert!(hits.lock().unwrap().is_empty(), "not even one request");
}

#[tokio::test]
async fn tor_mode_never_falls_back_to_a_direct_connection() {
    let f = release("0.9.0", &test_key(), &fake_binary("0.9.0"));
    let (base, hits) = serve(f.files, &f.version).await;
    let mut src = source(base);
    src.http = update::client(Some("socks5h://127.0.0.1:9"));
    assert_eq!(update::latest(&src).await.err(), Some(UpdateError::Network));
    assert!(hits.lock().unwrap().is_empty());
}

#[tokio::test]
async fn daily_check_once_a_day_and_only_the_files() {
    let f = release("0.9.0", &test_key(), &fake_binary("0.9.0"));
    let (base, hits) = serve(f.files, &f.version).await;
    let src = source(base);
    let i = installed();
    assert_eq!(update::daily(&src, &i.home, 1_000_000).await, None);
    assert!(hits.lock().unwrap().is_empty());
    std::fs::write(i.home.join("config.toml"), "").unwrap();
    assert_eq!(update::daily(&src, &i.home, 1_000_000).await, Some(Version(0, 9, 0)));
    let n = hits.lock().unwrap().len();
    assert!(hits.lock().unwrap().iter().all(|p| p.ends_with("/SHA256SUMS") || p.ends_with("/SHA256SUMS.sig")), "{:?}", hits.lock().unwrap());
    assert_eq!(update::daily(&src, &i.home, 1_000_000 + 3600).await, Some(Version(0, 9, 0)));
    assert_eq!(hits.lock().unwrap().len(), n);
    update::daily(&src, &i.home, 1_000_000 + update::CHECK_EVERY_SECS).await;
    assert!(hits.lock().unwrap().len() > n);
}

#[tokio::test]
async fn daily_check_ignores_a_bad_signature() {
    let f = release("0.9.0", &test_key(), &fake_binary("0.9.0"));
    let (base, _) = serve(f.files, &f.version).await;
    let mut src = source(base);
    src.key = pub_line(&other_key());
    let i = installed();
    std::fs::write(i.home.join("config.toml"), "").unwrap();
    assert_eq!(update::daily(&src, &i.home, 5).await, None, "an unsigned 'new version' is never announced");
}

/// A model of Windows: a running .exe can be renamed, but not deleted or replaced.
#[derive(Default)]
struct WinFs {
    files: Mutex<HashMap<PathBuf, (Vec<u8>, bool)>>,
}

impl WinFs {
    fn put(&self, p: &Path, data: &[u8], running: bool) {
        self.files.lock().unwrap().insert(p.to_path_buf(), (data.to_vec(), running));
    }
    fn get(&self, p: &Path) -> Option<(Vec<u8>, bool)> {
        self.files.lock().unwrap().get(p).cloned()
    }
    fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = self.files.lock().unwrap().keys().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    }
}

fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "in use")
}

impl Fs for WinFs {
    fn exists(&self, p: &Path) -> bool {
        self.files.lock().unwrap().contains_key(p)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        let mut f = self.files.lock().unwrap();
        if f.get(to).is_some_and(|x| x.1) {
            return Err(denied());
        }
        let v = f.remove(from).ok_or(io::ErrorKind::NotFound)?;
        f.insert(to.to_path_buf(), v);
        Ok(())
    }
    fn remove(&self, p: &Path) -> io::Result<()> {
        let mut f = self.files.lock().unwrap();
        match f.get(p) {
            Some((_, true)) => Err(denied()),
            Some(_) => {
                f.remove(p);
                Ok(())
            }
            None => Err(io::ErrorKind::NotFound.into()),
        }
    }
    fn link_or_copy(&self, _: &Path, _: &Path) -> io::Result<()> {
        panic!("the Windows swap never links or copies");
    }
    fn list(&self, dir: &Path) -> Vec<PathBuf> {
        self.files.lock().unwrap().keys().filter(|p| p.parent() == Some(dir)).cloned().collect()
    }
}

#[test]
fn windows_swap_replaces_a_running_exe() {
    let dir = PathBuf::from("C:/Users/u/AppData/Local/uvsign/bin");
    let exe = dir.join("uvsign.exe");
    let prev = update::prev_path(&exe);
    assert_eq!(prev.file_name().unwrap(), "uvsign.prev.exe");
    let fs = WinFs::default();
    fs.put(&exe, b"v1", true);
    fs.put(&dir.join("new1"), b"v2", false);
    assert!(fs.rename(&dir.join("new1"), &exe).is_err());
    assert!(fs.remove(&exe).is_err());
    update::swap_windows(&fs, &exe, &dir.join("new1")).unwrap();
    assert_eq!(fs.get(&exe).unwrap(), (b"v2".to_vec(), false));
    assert_eq!(fs.get(&prev).unwrap(), (b"v1".to_vec(), true), "the old one keeps running as prev");
    assert_eq!(fs.names(), vec!["uvsign.exe", "uvsign.prev.exe"]);

    fs.put(&exe, b"v2", true);
    fs.put(&dir.join("new2"), b"v3", false);
    update::swap_windows(&fs, &exe, &dir.join("new2")).unwrap();
    assert_eq!(fs.get(&exe).unwrap().0, b"v3");
    assert_eq!(fs.get(&prev).unwrap().0, b"v2");
    let left: Vec<String> = fs.names().into_iter().filter(|n| n.starts_with(".uvsign-old-")).collect();
    assert_eq!(left.len(), 1, "the still-running v1 is left aside: {:?}", fs.names());
    assert!(left[0].ends_with(".exe"));

    let leftover = dir.join(&left[0]);
    fs.put(&leftover, b"v1", false);
    fs.put(&prev, b"v2", false);
    fs.put(&dir.join("new3"), b"v4", false);
    update::swap_windows(&fs, &exe, &dir.join("new3")).unwrap();
    assert_eq!(fs.names(), vec!["uvsign.exe", "uvsign.prev.exe"]);
}

#[test]
fn windows_swap_puts_the_old_exe_back_if_the_last_step_fails() {
    let dir = PathBuf::from("C:/x");
    let exe = dir.join("uvsign.exe");
    let fs = WinFs::default();
    fs.put(&exe, b"v1", true);
    fs.put(&dir.join("new"), b"v2", false);
    let fs2 = FailOnce { inner: &fs, fail_from: dir.join("new") };
    assert!(update::swap_windows(&fs2, &exe, &dir.join("new")).is_err());
    assert_eq!(fs.get(&exe).unwrap(), (b"v1".to_vec(), true));
    assert!(!fs.exists(&update::prev_path(&exe)));
}

struct FailOnce<'a> {
    inner: &'a WinFs,
    fail_from: PathBuf,
}

impl Fs for FailOnce<'_> {
    fn exists(&self, p: &Path) -> bool {
        self.inner.exists(p)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        if from == self.fail_from {
            return Err(denied());
        }
        self.inner.rename(from, to)
    }
    fn remove(&self, p: &Path) -> io::Result<()> {
        self.inner.remove(p)
    }
    fn link_or_copy(&self, a: &Path, b: &Path) -> io::Result<()> {
        self.inner.link_or_copy(a, b)
    }
    fn list(&self, dir: &Path) -> Vec<PathBuf> {
        self.inner.list(dir)
    }
}

#[test]
fn windows_rollback_while_running() {
    let dir = PathBuf::from("C:/x");
    let exe = dir.join("uvsign.exe");
    let fs = WinFs::default();
    assert_eq!(update::rollback_with(&fs, &exe, true), Err(UpdateError::NoPrevious));
    fs.put(&exe, b"v2", true);
    fs.put(&update::prev_path(&exe), b"v1", false);
    update::rollback_with(&fs, &exe, true).unwrap();
    assert_eq!(fs.get(&exe).unwrap().0, b"v1");
    assert_eq!(fs.names().iter().filter(|n| n.starts_with(".uvsign-old-")).count(), 1);
    assert!(!fs.exists(&update::prev_path(&exe)));
}

#[test]
fn windows_swap_on_a_real_directory() {
    let d = tempfile::tempdir().unwrap();
    let exe = d.path().join("uvsign.exe");
    std::fs::write(&exe, b"v1").unwrap();
    std::fs::write(d.path().join("n"), b"v2").unwrap();
    update::swap_windows(&update::RealFs, &exe, &d.path().join("n")).unwrap();
    assert_eq!(std::fs::read(&exe).unwrap(), b"v2");
    assert_eq!(std::fs::read(update::prev_path(&exe)).unwrap(), b"v1");
    update::rollback_with(&update::RealFs, &exe, true).unwrap();
    assert_eq!(std::fs::read(&exe).unwrap(), b"v1");
    assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 1);
}

#[test]
fn unix_swap_keeps_a_whole_binary_at_every_step() {
    let d = tempfile::tempdir().unwrap();
    let exe = d.path().join("uvsign");
    std::fs::write(&exe, b"v1").unwrap();
    std::fs::write(update::prev_path(&exe), b"v0").unwrap();
    std::fs::write(d.path().join("n"), b"v2").unwrap();
    update::swap_unix(&update::RealFs, &exe, &d.path().join("n")).unwrap();
    assert_eq!(std::fs::read(&exe).unwrap(), b"v2");
    assert_eq!(std::fs::read(update::prev_path(&exe)).unwrap(), b"v1");
}

#[cfg(windows)]
#[test]
fn windows_swap_while_the_exe_runs() {
    let d = tempfile::tempdir().unwrap();
    let exe = d.path().join("uvsign.exe");
    let sys = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    std::fs::copy(Path::new(&sys).join("System32").join("PING.EXE"), &exe).unwrap();
    let mut child = std::process::Command::new(&exe).args(["-n", "30", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(500));
    std::fs::write(d.path().join("n"), b"v2").unwrap();
    assert!(std::fs::remove_file(&exe).is_err());
    assert!(std::fs::rename(d.path().join("n"), &exe).is_err());
    update::swap_windows(&update::RealFs, &exe, &d.path().join("n")).unwrap();
    assert_eq!(std::fs::read(&exe).unwrap(), b"v2");
    update::rollback_with(&update::RealFs, &exe, true).unwrap();
    assert_ne!(std::fs::read(&exe).unwrap(), b"v2");
    std::fs::write(d.path().join("n2"), b"v3").unwrap();
    update::swap_windows(&update::RealFs, &exe, &d.path().join("n2")).unwrap();
    assert_eq!(std::fs::read(&exe).unwrap(), b"v3");
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn the_lock_never_creates_uvsigns_home() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("not-yet");
    assert!(update::busy(&home).is_none());
    assert!(update::idle(&home).unwrap().is_none());
    assert!(!home.exists());
}
