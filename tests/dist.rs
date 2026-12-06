//! The release key matches everywhere it is written, and the installers keep their checks.

use uvsign::update::RELEASE_KEY;

fn read(p: &str) -> String {
    std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(p)).unwrap()
}

#[test]
fn one_release_key_everywhere() {
    assert!(read("dist/install.sh").contains(&format!("RELEASE_KEY='{RELEASE_KEY}'")));
    assert!(read("dist/install.ps1").contains(&format!("$ReleaseKey = '{RELEASE_KEY}'")));
    assert!(read("dist/release-key.pub").trim() == RELEASE_KEY);
    assert!(read("README.md").contains(RELEASE_KEY));
    if RELEASE_KEY.starts_with("ssh-ed25519 ") {
        uvsign::update::parse_public_key(RELEASE_KEY).expect("a valid ssh-ed25519 key");
    }
}

#[test]
fn installers_check_the_signature_and_the_hash() {
    let sh = read("dist/install.sh");
    for must in ["ssh-keygen -Y verify", "-n \"$NAMESPACE\"", "[ \"$got\" = \"$want\" ]", "main \"$@\"", "set -eu"] {
        assert!(sh.contains(must), "install.sh lost: {must}");
    }
    assert!(!sh.lines().filter(|l| !l.trim_start().starts_with('#')).any(|l| l.contains("sudo")), "install.sh must not use sudo");
    let ps = read("dist/install.ps1");
    for must in ["'-Y', 'verify'", "-RedirectStandardInput $sums", "if ($got -ne $want)", "$ErrorActionPreference = 'Stop'", "\nInstall-Uvsign\n"] {
        assert!(ps.contains(must), "install.ps1 lost: {must}");
    }
    assert!(sh.contains(&format!("NAMESPACE='{}'", uvsign::update::NAMESPACE)));
    assert!(ps.contains(&format!("$Namespace = '{}'", uvsign::update::NAMESPACE)));
}

#[test]
fn site_installers_are_the_dist_installers() {
    let site = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../uvstack/site");
    for f in ["install.sh", "install.ps1"] {
        let served = site.join(f);
        if served.exists() {
            assert!(
                std::fs::read(&served).unwrap() == std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("dist").join(f)).unwrap(),
                "{} differs from dist/{f}",
                served.display()
            );
        }
    }
}

#[test]
fn installers_refuse_downgrades_and_test_before_swapping() {
    let sh = read("dist/install.sh");
    for must in [
        "newer \"$have\" \"$version\"",
        "ran=$(\"$new\" --version",
        "[ \"$ran\" != \"uvsign $version\" ]",
        "--proto-redir '=https'",
        "is_version \"$UVSIGN_VERSION\"",
    ] {
        assert!(sh.contains(must), "install.sh lost: {must}");
    }
    assert!(
        !sh.lines().filter(|l| !l.trim_start().starts_with('#')).any(|l| l.contains("wget")),
        "install.sh must not fall back to wget (it follows https->http redirects)"
    );
    assert!(sh.find("ran=$(\"$new\" --version").unwrap() < sh.find("mv -f \"$new\" \"$dir/uvsign\"").unwrap());
    let ps = read("dist/install.ps1");
    for must in ["[Version]$Matches[1] -gt [Version]$version", "& $new --version", "IsPathRooted", "Contains(';')", "GetValueKind('Path')", "\\z"] {
        assert!(ps.contains(must), "install.ps1 lost: {must}");
    }
    assert!(ps.find("& $new --version").unwrap() < ps.find("Move-Item -LiteralPath $new -Destination $exe").unwrap());
}
