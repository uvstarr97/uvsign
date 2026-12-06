//! Release signature, SHA256SUMS, self-test and config home checks; every key here is a test key from a fixed seed.

use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256, Sha512};
use uvsign::update::{self, Sums, UpdateError, Version};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

fn put(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn key_blob(pk: &[u8; 32]) -> Vec<u8> {
    let mut b = vec![];
    put(&mut b, b"ssh-ed25519");
    put(&mut b, pk);
    b
}

fn armor(raw: &[u8]) -> String {
    format!("-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----\n", B64.encode(raw))
}

struct Parts<'a> {
    magic: &'a [u8],
    version: u32,
    embedded_key: [u8; 32],
    ns_outer: &'a str,
    ns_signed: &'a str,
    reserved: &'a [u8],
    hash_alg: &'a [u8],
    sig_type: &'a [u8],
    trailing: &'a [u8],
}

fn parts(sk: &SigningKey) -> Parts<'static> {
    Parts {
        magic: b"SSHSIG",
        version: 1,
        embedded_key: sk.verifying_key().to_bytes(),
        ns_outer: update::NAMESPACE,
        ns_signed: update::NAMESPACE,
        reserved: b"",
        hash_alg: b"sha512",
        sig_type: b"ssh-ed25519",
        trailing: b"",
    }
}

fn build(sk: &SigningKey, p: &Parts, msg: &[u8], tweak_sig: impl Fn([u8; 64]) -> [u8; 64]) -> String {
    let digest: Vec<u8> = if p.hash_alg == b"sha256" { Sha256::digest(msg).to_vec() } else { Sha512::digest(msg).to_vec() };
    let mut signed = b"SSHSIG".to_vec();
    put(&mut signed, p.ns_signed.as_bytes());
    put(&mut signed, p.reserved);
    put(&mut signed, p.hash_alg);
    put(&mut signed, &digest);
    let sig = tweak_sig(sk.sign(&signed).to_bytes());
    let mut sb = vec![];
    put(&mut sb, p.sig_type);
    put(&mut sb, &sig);
    let mut raw = p.magic.to_vec();
    raw.extend_from_slice(&p.version.to_be_bytes());
    put(&mut raw, &key_blob(&p.embedded_key));
    put(&mut raw, p.ns_outer.as_bytes());
    put(&mut raw, p.reserved);
    put(&mut raw, p.hash_alg);
    put(&mut raw, &sb);
    raw.extend_from_slice(p.trailing);
    armor(&raw)
}

fn release_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}
fn attacker_key() -> SigningKey {
    SigningKey::from_bytes(&[0x42u8; 32])
}

fn vk(sk: &SigningKey) -> [u8; 32] {
    sk.verifying_key().to_bytes()
}

const MSG: &[u8] = b"aaaa  uvsign-9.9.9-x86_64-unknown-linux-musl\n";

#[test]
fn baseline_signature_verifies() {
    let sk = release_key();
    update::verify_sshsig(&vk(&sk), update::NAMESPACE, MSG, &build(&sk, &parts(&sk), MSG, |s| s)).unwrap();
}

#[test]
fn namespace_binding() {
    let sk = release_key();
    for ns in ["git", "file", "uvsign-release ", "uvsign-releasE", ""] {
        let mut p = parts(&sk);
        p.ns_outer = ns;
        p.ns_signed = ns;
        assert_eq!(update::verify_sshsig(&vk(&sk), update::NAMESPACE, MSG, &build(&sk, &p, MSG, |s| s)), Err(UpdateError::BadSignature), "{ns:?}");
    }
    let mut p = parts(&sk);
    p.ns_signed = "git";
    assert_eq!(update::verify_sshsig(&vk(&sk), update::NAMESPACE, MSG, &build(&sk, &p, MSG, |s| s)), Err(UpdateError::BadSignature));
}

#[test]
fn other_key_signature_refused_even_if_self_consistent() {
    let atk = attacker_key();
    let forged = build(&atk, &parts(&atk), MSG, |s| s);
    assert_eq!(update::verify_sshsig(&vk(&release_key()), update::NAMESPACE, MSG, &forged), Err(UpdateError::BadSignature));
    let mut p = parts(&atk);
    p.embedded_key = vk(&release_key());
    let spliced = build(&atk, &p, MSG, |s| s);
    assert_eq!(update::verify_sshsig(&vk(&release_key()), update::NAMESPACE, MSG, &spliced), Err(UpdateError::BadSignature));
    let sk = release_key();
    let mut p = parts(&sk);
    p.embedded_key = vk(&atk);
    assert_eq!(update::verify_sshsig(&vk(&sk), update::NAMESPACE, MSG, &build(&sk, &p, MSG, |s| s)), Err(UpdateError::BadSignature));
}

#[test]
#[allow(clippy::type_complexity)]
fn no_hash_or_version_or_type_games() {
    let sk = release_key();
    let k = vk(&sk);
    let bent: Vec<Box<dyn Fn(&mut Parts)>> = vec![
        Box::new(|p| p.hash_alg = b"sha256"), // a real ssh-keygen -O hashalg=sha256 signature (see below)
        Box::new(|p| p.hash_alg = b"SHA512"),
        Box::new(|p| p.hash_alg = b"none"),
        Box::new(|p| p.version = 2),
        Box::new(|p| p.version = 0),
        Box::new(|p| p.magic = b"SSHSIH"),
        Box::new(|p| p.sig_type = b"sk-ssh-ed25519@openssh.com"),
        Box::new(|p| p.sig_type = b"ssh-rsa"),
        Box::new(|p| p.trailing = b"\0"),
    ];
    for (i, f) in bent.iter().enumerate() {
        let mut p = parts(&sk);
        f(&mut p);
        assert_eq!(update::verify_sshsig(&k, update::NAMESPACE, MSG, &build(&sk, &p, MSG, |s| s)), Err(UpdateError::BadSignature), "case {i}");
    }
    let mut p = parts(&sk);
    p.reserved = b"anything";
    update::verify_sshsig(&k, update::NAMESPACE, MSG, &build(&sk, &p, MSG, |s| s)).unwrap();
}

#[test]
fn non_canonical_s_refused() {
    // s + L: accepted by non-strict verifiers.
    const L: [u8; 32] =
        [0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
    let sk = release_key();
    let p = parts(&sk);
    let malleated = build(&sk, &p, MSG, |mut s| {
        let mut carry = 0u16;
        for i in 0..32 {
            let v = s[32 + i] as u16 + L[i] as u16 + carry;
            s[32 + i] = v as u8;
            carry = v >> 8;
        }
        s
    });
    assert_eq!(update::verify_sshsig(&vk(&sk), update::NAMESPACE, MSG, &malleated), Err(UpdateError::BadSignature));
}

#[test]
fn small_order_key_and_identity_signature_refused() {
    // Identity key, R = identity, s = 0: verifies any message under non-strict checks.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut sig = [0u8; 64];
    sig[0] = 1;
    let mut signed = vec![];
    put(&mut signed, b"ssh-ed25519");
    put(&mut signed, &sig);
    let mut raw = b"SSHSIG".to_vec();
    raw.extend_from_slice(&1u32.to_be_bytes());
    put(&mut raw, &key_blob(&identity));
    put(&mut raw, update::NAMESPACE.as_bytes());
    put(&mut raw, b"");
    put(&mut raw, b"sha512");
    put(&mut raw, &signed);
    assert_eq!(update::verify_sshsig(&identity, update::NAMESPACE, MSG, &armor(&raw)), Err(UpdateError::BadSignature));
}

#[test]
fn length_fields_never_panic() {
    let k = vk(&release_key());
    let mut cases: Vec<Vec<u8>> = vec![];
    for n in [u32::MAX, 0x8000_0000, 0xffff_fff0, 33, 1_000_000] {
        let mut raw = b"SSHSIG".to_vec();
        raw.extend_from_slice(&1u32.to_be_bytes());
        raw.extend_from_slice(&n.to_be_bytes());
        raw.extend_from_slice(&[0u8; 40]);
        cases.push(raw);
    }
    cases.push(b"SSHSIG".to_vec());
    cases.push(b"SSHSIG\0\0\0".to_vec());
    for raw in cases {
        assert_eq!(update::verify_sshsig(&k, update::NAMESPACE, MSG, &armor(&raw)), Err(UpdateError::BadSignature));
    }
    let good = build(&release_key(), &parts(&release_key()), MSG, |s| s);
    let body: String = good.lines().filter(|l| !l.starts_with("-----")).collect();
    let bent = format!("-----BEGIN SSH SIGNATURE-----\n{}{}\n-----END SSH SIGNATURE-----", &body[..body.len() - 1], "B");
    let _ = update::verify_sshsig(&k, update::NAMESPACE, MSG, &bent); // must not panic
}

#[cfg(unix)]
#[test]
fn known_sha256_sshsig_installs_but_never_updates() {
    use std::process::Command;
    if Command::new("ssh-keygen").arg("-?").output().is_err() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let key = d.path().join("TEST-not-the-release-key");
    assert!(Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-C", "TEST", "-f"]).arg(&key).status().unwrap().success());
    let msg = d.path().join("SHA256SUMS");
    std::fs::write(&msg, MSG).unwrap();
    assert!(Command::new("ssh-keygen")
        .args(["-q", "-Y", "sign", "-n", update::NAMESPACE, "-O", "hashalg=sha256", "-f"])
        .arg(&key)
        .arg(&msg)
        .status()
        .unwrap()
        .success());
    let pubk = std::fs::read_to_string(key.with_extension("pub")).unwrap();
    let sig = std::fs::read_to_string(d.path().join("SHA256SUMS.sig")).unwrap();
    let allowed = d.path().join("allowed");
    std::fs::write(&allowed, format!("{0} namespaces=\"{0}\" {1}", update::NAMESPACE, pubk)).unwrap();
    let ok = Command::new("ssh-keygen")
        .args(["-Y", "verify", "-I", update::NAMESPACE, "-n", update::NAMESPACE, "-f"])
        .arg(&allowed)
        .arg("-s")
        .arg(d.path().join("SHA256SUMS.sig"))
        .stdin(std::fs::File::open(&msg).unwrap())
        .output()
        .unwrap();
    assert!(ok.status.success(), "the installers' check accepts it");
    let k = update::parse_public_key(pubk.trim()).unwrap();
    assert_eq!(update::verify_sshsig(&k, update::NAMESPACE, MSG, &sig), Err(UpdateError::BadSignature), "uvsign update refuses it");
}

#[test]
fn sums_edge_cases() {
    let h = "a".repeat(64);
    assert!(Sums::parse(&format!("{h}  uvsign-0.3.0-a\r\n")).is_ok());
    for bad in [
        format!("{h}  uvsign-0.3.0-a/b\n"),
        format!("{h}  uvsign-0.3.0-a\\b\n"),
        format!("\\{h}  uvsign-0.3.0-a\n"), // sha256sum's escaped-name form
        format!("{h}  uvsign-0.3.0-a \n"),
        format!("{h}  uvsign-0.3.0-\u{202e}a\n"),
        format!("{h}  uvsign-999999999.0.0-a\n{h}  uvsign-1000000000.0.0-b\n"),
        format!("\u{feff}{h}  uvsign-0.3.0-a\n"),
        format!("{h}é uvsign-0.3.0-a\n"), // multi-byte char at the split point must not panic
    ] {
        assert_eq!(Sums::parse(&bad).err(), Some(UpdateError::BadSums), "{bad:?}");
    }
    let old = Sums::parse(&format!("{h}  uvsign-0.2.2-x\n")).unwrap();
    assert_eq!(update::refuse_old(old.version, Version::current()), Err(UpdateError::Downgrade));
}

#[cfg(unix)]
#[test]
fn self_test_times_out_and_holds_no_lock() {
    use std::time::{Duration, Instant};
    let d = tempfile::tempdir().unwrap();
    let exe = d.path().join("uvsign");
    std::fs::write(&exe, b"#!/bin/sh\necho uvsign 0.0.1\n").unwrap();
    let home = d.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let hang = b"#!/bin/sh\nsleep 60\necho uvsign 9.9.9\n".to_vec();
    let e2 = exe.clone();
    let t0 = Instant::now();
    let th = std::thread::spawn(move || update::install_binary(&e2, &hang, Version(9, 9, 9), true));
    std::thread::sleep(Duration::from_millis(800));
    let busy = update::busy(&home);
    assert!(busy.is_some(), "signing must not wait for the self-test");
    drop(busy);
    assert_eq!(th.join().unwrap(), Err(UpdateError::BadBinary));
    let took = t0.elapsed();
    assert!(took >= update::SELF_TEST_TIMEOUT && took < update::SELF_TEST_TIMEOUT + Duration::from_secs(5), "{took:?}");
    assert_eq!(std::fs::read(&exe).unwrap(), b"#!/bin/sh\necho uvsign 0.0.1\n", "the old binary stays");
    assert!(std::fs::read_dir(d.path()).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().contains("new")), "no new file left behind");
}

#[cfg(unix)]
#[test]
fn self_test_refuses_another_version() {
    let d = tempfile::tempdir().unwrap();
    let bin = d.path().join("b");
    std::fs::write(&bin, b"#!/bin/sh\necho uvsign 9.9.8\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(update::self_test(&bin, Version(9, 9, 9), std::time::Duration::from_secs(5)), Err(UpdateError::BadBinary));
    assert_eq!(update::self_test(&bin, Version(9, 9, 8), std::time::Duration::from_secs(5)), Ok(()));
}

#[cfg(unix)]
#[test]
fn check_home_refuses_loose_or_linked_config() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("uvsign");
    uvsign::config::Config::default().save(&home).unwrap();
    assert!(uvsign::config::check_home(&home).is_ok());
    assert!(uvsign::config::Config::load(&home).is_ok());

    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cfg = home.join("config.toml");
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o666)).unwrap();
    let e = uvsign::config::check_home(&home).unwrap_err();
    assert!(e.contains("config.toml writable by other accounts"), "{e}");
    assert!(uvsign::config::Config::load(&home).is_err());
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(uvsign::config::check_home(&home).is_ok());

    let shared = d.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
    std::fs::write(shared.join("c.toml"), "").unwrap();
    std::fs::remove_file(&cfg).unwrap();
    std::os::unix::fs::symlink(shared.join("c.toml"), &cfg).unwrap();
    let e = uvsign::config::check_home(&home).unwrap_err();
    assert!(e.contains("not a regular file"), "{e}");

    std::fs::remove_file(&cfg).unwrap();
    let link = d.path().join("link-home");
    std::os::unix::fs::symlink(&home, &link).unwrap();
    assert!(uvsign::config::check_home(&link).is_ok());
}
