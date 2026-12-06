//! Runs `dist/install.sh` against a local HTTPS release server and a test key (Linux x86_64; skipped without its tools).

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn install_sh_end_to_end() {
    use std::process::Command;
    for tool in ["bash", "python3", "openssl", "ssh-keygen", "curl", "sha256sum"] {
        if Command::new("sh").args(["-c", &format!("command -v {tool}")]).output().map(|o| !o.status.success()).unwrap_or(true) {
            eprintln!("{tool} not found; install.sh test skipped");
            return;
        }
    }
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/installer/install_sh.sh");
    let out = Command::new("bash").arg(&script).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}\n{}", String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("fail=0"), "{text}");
}
