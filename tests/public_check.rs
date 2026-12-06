//! The tree passes `dist/public-check.sh` (no private paths, hosts or development notes).

#[cfg(unix)]
#[test]
fn tree_has_no_private_markers() {
    let root = env!("CARGO_MANIFEST_DIR");
    let out = std::process::Command::new("bash").arg(format!("{root}/dist/public-check.sh")).arg(root).output().expect("bash");
    assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}
