//! Private files, client config paths and quoting; Windows owner tests need an elevated administrator, the FAT test `UVSIGN_TEST_FAT_DIR`.

use std::path::Path;
use uvsign::{config::Config, keys::HotKey, setup};

fn assert_private(p: &Path, dir: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, if dir { 0o700 } else { 0o600 }, "{}", p.display());
    }
    #[cfg(windows)]
    {
        let sddl = win_sddl(p);
        let owner = &sddl[2..sddl.find("G:").unwrap_or_else(|| panic!("no group: {sddl}"))];
        let dacl = &sddl[sddl.find("D:").unwrap_or_else(|| panic!("no DACL: {sddl}"))..];
        let sid = uvsign::win::user_sid().unwrap();
        assert!(uvsign::win::sddl_matches(&format!("O:{owner}{dacl}"), &sid, dir), "{} is not private to {sid}: {sddl}", p.display());
    }
}

#[cfg(windows)]
fn win_sddl(p: &Path) -> String {
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", "(Get-Acl -LiteralPath $env:UVSIGN_ACL_PATH).Sddl"])
        .env("UVSIGN_ACL_PATH", p)
        // PowerShell 7's module path breaks Get-Acl in Windows PowerShell 5.1.
        .env_remove("PSModulePath")
        .output()
        .unwrap();
    assert!(out.status.success(), "Get-Acl failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[cfg(windows)]
fn cmd(args: &[&str]) -> bool {
    std::process::Command::new("cmd").arg("/c").args(args).output().is_ok_and(|o| o.status.success())
}

fn loosen(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(windows)]
    {
        // S-1-1-0: Everyone, by SID so it works in any locale.
        let ok = std::process::Command::new("icacls").arg(dir).args(["/grant", "*S-1-1-0:(OI)(CI)F"]).output().unwrap().status.success();
        assert!(ok, "icacls failed");
    }
}

#[test]
fn config_and_home_are_private_even_in_a_loose_directory() {
    let home = tempfile::tempdir().unwrap().keep().join("uvsign");
    std::fs::create_dir_all(&home).unwrap();
    loosen(&home);
    std::fs::write(home.join("config.toml"), "").unwrap();
    Config::default().save(&home).unwrap();
    assert_private(&home, true);
    assert_private(&home.join("config.toml"), false);
}

#[test]
fn hot_key_files_are_private() {
    let home = tempfile::tempdir().unwrap().keep();
    loosen(&home);
    let dir = home.join("burners");
    let k = HotKey::at(&dir, "test");
    k.create(None).unwrap();
    k.open(None).unwrap();
    assert_private(&dir, true);
    assert_private(&k.key, false);
    assert_private(&k.pass, false);
}

#[test]
fn locked_hot_key_stays_private() {
    let home = tempfile::tempdir().unwrap().keep();
    let dir = home.join("burners");
    let k = HotKey::at(&dir, "test");
    let a = k.create(None).unwrap();
    assert_eq!(k.lock("hot-horse").unwrap(), a);
    assert!(!k.pass.exists());
    assert_private(&k.key, false);
    assert_eq!(k.open(Some("hot-horse")).unwrap().address(), a);
}

#[test]
fn launcher_file_is_private() {
    let home = tempfile::tempdir().unwrap().keep();
    loosen(&home);
    uvsign::confirm::open_in_browser("http://127.0.0.1:1/c/0123456789abcdef", &home, false);
    let files: Vec<_> = std::fs::read_dir(home.join("launch")).unwrap().map(|e| e.unwrap().path()).collect();
    assert_eq!(files.len(), 1);
    assert_private(&home.join("launch"), true);
    assert_private(&files[0], false);
}

#[test]
fn quoting_for_the_claude_code_command() {
    assert_eq!(setup::shell_quote("/usr/local/bin/uvsign"), "/usr/local/bin/uvsign");
    #[cfg(unix)]
    assert_eq!(setup::shell_quote("/home/a b/it's/uvsign"), r"'/home/a b/it'\''s/uvsign'");
    #[cfg(windows)]
    assert_eq!(setup::shell_quote(r"C:\Users\John Doe\.cargo\bin\uvsign.exe"), r#""C:\Users\John Doe\.cargo\bin\uvsign.exe""#);
}

#[test]
fn verbatim_windows_paths_are_made_plain() {
    assert_eq!(setup::plain_path(r"\\?\C:\Users\x\uvsign.exe"), r"C:\Users\x\uvsign.exe");
    assert_eq!(setup::plain_path(r"\\?\UNC\srv\share\uvsign.exe"), r"\\srv\share\uvsign.exe");
    assert_eq!(setup::plain_path("/usr/bin/uvsign"), "/usr/bin/uvsign");
    let exe = setup::exe();
    assert!(!exe.starts_with(r"\\?\"), "{exe}");
}

#[cfg(windows)]
#[test]
fn windows_paths() {
    let local = uvsign::win::local_app_data().unwrap();
    if std::env::var_os("UVSIGN_HOME").is_none() {
        assert_eq!(uvsign::config::home(), local.join("uvsign"));
    }
    let profile = std::path::PathBuf::from(std::env::var_os("USERPROFILE").unwrap());
    assert_eq!(setup::Client::Cursor.config_path().unwrap(), profile.join(".cursor").join("mcp.json"));
    let desktop = setup::Client::ClaudeDesktop.config_path().unwrap();
    assert!(desktop.ends_with(r"Claude\claude_desktop_config.json"), "{}", desktop.display());
}

#[cfg(windows)]
#[test]
fn sddl_check_is_strict() {
    let sid = "S-1-5-21-1-2-3-1001";
    assert!(uvsign::win::sddl_matches(&format!("O:{sid}D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;{sid})"), sid, true));
    assert!(uvsign::win::sddl_matches(&format!("O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)"), sid, false));
    assert!(!uvsign::win::sddl_matches(&format!("O:S-1-5-21-9D:P(A;;FA;;;{sid})(A;;FA;;;SY)"), sid, false));
    assert!(!uvsign::win::sddl_matches(&format!("O:{sid}D:AI(A;;FA;;;{sid})(A;;FA;;;SY)"), sid, false));
    assert!(!uvsign::win::sddl_matches(&format!("O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)(A;;FR;;;WD)"), sid, false));
    assert!(!uvsign::win::sddl_matches(&format!("O:{sid}D:P(A;;FA;;;{sid})"), sid, false));
    assert!(!uvsign::win::sddl_matches(&format!("O:{sid}D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)"), sid, false));
}

#[cfg(windows)]
#[test]
fn home_owned_by_another_account_is_refused() {
    let home = tempfile::tempdir().unwrap().keep().join("uvsign");
    std::fs::create_dir_all(&home).unwrap();
    loosen(&home);
    // S-1-5-19: LOCAL SERVICE.
    let h = home.to_str().unwrap();
    if !cmd(&["icacls", h, "/setowner", "*S-1-5-19"]) {
        eprintln!("not elevated; cannot hand the folder to another account; skipped");
        return;
    }
    assert!(win_sddl(&home).starts_with("O:LS"), "{}", win_sddl(&home));
    let e = Config::default().save(&home).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
    assert!(!home.join("config.toml").exists());
    assert!(HotKey::at(&home.join("burners"), "x").create(None).is_err());
    assert!(!home.join("burners").join("x.pass").exists());
    let mine = tempfile::tempdir().unwrap().keep().join("uvsign");
    std::fs::create_dir_all(mine.join("burners")).unwrap();
    loosen(&mine);
    assert!(cmd(&["icacls", mine.join("burners").to_str().unwrap(), "/setowner", "*S-1-5-19"]));
    assert!(HotKey::at(&mine.join("burners"), "x").create(None).is_err());
    assert!(!mine.join("burners").join("x.pass").exists());
    assert_eq!(Config::default().save(&mine).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
}

#[cfg(windows)]
#[test]
fn planted_file_and_held_handle_never_see_the_secret() {
    use std::io::Read;
    use std::os::windows::fs::OpenOptionsExt;
    let home = tempfile::tempdir().unwrap().keep();
    let dir = home.join("burners");
    std::fs::create_dir_all(&dir).unwrap();
    loosen(&dir);
    let target = dir.join("x.pass");
    std::fs::write(&target, "").unwrap();
    let mut held = std::fs::OpenOptions::new().read(true).share_mode(7).open(&target).unwrap();
    uvsign::keys::write_private(&target, b"secret").unwrap();
    let mut old = String::new();
    held.read_to_string(&mut old).unwrap();
    assert_eq!(old, "", "the held handle saw the secret");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "secret");
    assert_private(&dir, true);
    assert_private(&target, false);
    assert!(std::fs::read_dir(&dir).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".tmp")), "temp file left behind");
}

#[cfg(windows)]
#[test]
fn junction_home_protects_the_target() {
    let base = tempfile::tempdir().unwrap().keep();
    let target = base.join("target");
    std::fs::create_dir_all(&target).unwrap();
    loosen(&target);
    let link = base.join("home");
    assert!(cmd(&["mklink", "/J", link.to_str().unwrap(), target.to_str().unwrap()]), "mklink /J failed");
    Config::default().save(&link).unwrap();
    let k = HotKey::at(&link.join("burners"), "x");
    k.create(None).unwrap();
    assert_private(&target, true);
    assert_private(&target.join("config.toml"), false);
    assert_private(&target.join("burners"), true);
    assert_private(&target.join("burners").join("x.pass"), false);
    assert_private(&target.join("burners").join("x.key.json"), false);
}

#[cfg(windows)]
#[test]
fn fat_volume_is_refused() {
    let Some(d) = std::env::var_os("UVSIGN_TEST_FAT_DIR") else { return };
    let home = std::path::PathBuf::from(d);
    let e = Config::default().save(&home).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
    assert!(e.to_string().contains("without access control"), "{e}");
    assert!(HotKey::at(&home.join("burners"), "x").create(None).is_err());
    assert!(!home.join("config.toml").exists() && !home.join("burners").join("x.pass").exists());
}

#[cfg(windows)]
#[test]
fn junction_owned_by_another_account_is_refused() {
    let base = tempfile::tempdir().unwrap().keep();
    let target = base.join("target");
    std::fs::create_dir_all(&target).unwrap();
    let link = base.join("home");
    assert!(cmd(&["mklink", "/J", link.to_str().unwrap(), target.to_str().unwrap()]));
    if !cmd(&["icacls", link.to_str().unwrap(), "/setowner", "*S-1-5-19", "/L"]) {
        eprintln!("not elevated; cannot hand the junction to another account; skipped");
        return;
    }
    let e = Config::default().save(&link.join("uvsign")).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
    assert!(!target.join("uvsign").exists());
    assert!(uvsign::keys::new_keystore(&link.join("ks.json"), "password1").is_err());
    assert!(!target.join("ks.json").exists());
}

#[cfg(windows)]
#[test]
fn keystore_is_private_and_staging_is_gone() {
    let home = tempfile::tempdir().unwrap().keep();
    loosen(&home);
    let ks = home.join("keystore.json");
    let a = uvsign::keys::new_keystore(&ks, "password1").unwrap();
    assert_private(&ks, false);
    assert_eq!(uvsign::keys::open_keystore(&ks, "password1").unwrap().address(), a);
    assert!(uvsign::keys::new_keystore(&ks, "password1").is_err());
    let key = zeroize::Zeroizing::new("0x".to_string() + &"11".repeat(32));
    let imported = home.join("imported.json");
    uvsign::keys::import_keystore(&imported, &key, "password1").unwrap();
    assert_private(&imported, false);
    let temp = uvsign::win::local_app_data().unwrap().join("Temp");
    let young: Vec<_> = std::fs::read_dir(temp)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("uvsign-ks-"))
        .filter(|e| e.metadata().unwrap().modified().unwrap().elapsed().unwrap().as_secs() < 60)
        .collect();
    assert!(young.is_empty(), "staging folders left: {:?}", young.iter().map(|e| e.path()).collect::<Vec<_>>());
}

#[cfg(windows)]
#[test]
fn stale_temp_files_are_removed() {
    let home = tempfile::tempdir().unwrap().keep();
    Config::default().save(&home).unwrap();
    let stale = home.join(".config.toml.0123456789abcdef.tmp");
    let fresh = home.join(".config.toml.fedcba9876543210.tmp");
    for p in [&stale, &fresh] {
        uvsign::keys::write_private(p, b"secret").unwrap();
    }
    let f = std::fs::OpenOptions::new().write(true).open(&stale).unwrap();
    f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600)).unwrap();
    drop(f);
    Config::default().save(&home).unwrap();
    assert!(!stale.exists());
    assert!(fresh.exists());
}

#[test]
fn config_load_checks_the_home_first() {
    let base = tempfile::tempdir().unwrap().keep();
    let missing = base.join("none");
    assert!(Config::load(&missing).is_ok());
    assert!(!missing.exists(), "load must not create the home");

    let home = base.join("uvsign");
    Config { ref_code: Some("mine".into()), ..Config::default() }.save(&home).unwrap();
    assert_eq!(Config::load(&home).unwrap().ref_code.as_deref(), Some("mine"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = Config::load(&home).unwrap_err();
        assert!(e.contains("writable by other accounts"), "{e}");
        assert_eq!(std::fs::metadata(&home).unwrap().permissions().mode() & 0o777, 0o777);
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(Config::load(&home).is_ok());
    }
    #[cfg(windows)]
    {
        if cmd(&["icacls", home.to_str().unwrap(), "/setowner", "*S-1-5-19"]) {
            let e = Config::load(&home).unwrap_err();
            assert!(e.contains("not private to you"), "{e}");
        } else {
            eprintln!("not elevated; foreign-owner part skipped");
        }
    }
}
