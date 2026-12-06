//! MCP client setup: config merges, `mcp add` lines and snippets.

use serde_json::{json, Value};
use uvsign::setup::{self, Client, How};

fn ours() -> Value {
    setup::entry(false)
}

#[test]
fn merge_keeps_other_servers_and_settings() {
    let existing = r#"{"theme": "GitHub", "mcpServers": {"other": {"command": "npx", "args": ["-y", "x"]}}, "general": {"vimMode": true}}"#;
    let (text, old) = setup::merge_client(Some(existing), &ours()).unwrap();
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(old, None);
    assert_eq!(doc["theme"], "GitHub");
    assert_eq!(doc["general"]["vimMode"], true);
    assert_eq!(doc["mcpServers"]["other"], json!({"command": "npx", "args": ["-y", "x"]}));
    assert_eq!(doc["mcpServers"]["uvsign"], ours());
}

#[test]
fn merge_replaces_only_our_entry() {
    let existing = r#"{"mcpServers": {"uvsign": {"command": "/old/uvsign", "args": ["serve", "--tor"]}, "b": {"command": "b"}}}"#;
    let (text, old) = setup::merge_client(Some(existing), &ours()).unwrap();
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(old.unwrap()["command"], "/old/uvsign");
    assert_eq!(doc["mcpServers"]["uvsign"], ours());
    assert_eq!(doc["mcpServers"]["b"]["command"], "b");
    assert_eq!(doc["mcpServers"].as_object().unwrap().len(), 2);
}

#[test]
fn merge_into_missing_or_empty_file() {
    for e in [None, Some(""), Some("  \n")] {
        let (text, old) = setup::merge_client(e, &ours()).unwrap();
        let doc: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(old, None);
        assert_eq!(doc, json!({"mcpServers": {"uvsign": ours()}}));
    }
}

#[test]
fn merge_refuses_files_it_would_damage() {
    for bad in [
        "{\n  // a comment (JSONC)\n  \"mcpServers\": {}\n}",
        "{\"mcpServers\": {},}",
        "[1, 2]",
        "\"text\"",
        "{\"mcpServers\": [\"x\"]}",
        "{\"mcpServers\": \"x\"}",
    ] {
        assert!(setup::merge_client(Some(bad), &ours()).is_err(), "{bad}");
    }
}

#[test]
fn client_paths_and_methods() {
    assert_eq!(Client::ALL.len(), 7);
    let gemini = Client::GeminiCli.config_path().unwrap();
    assert!(gemini.ends_with(std::path::Path::new(".gemini").join("settings.json")), "{}", gemini.display());
    assert_eq!(Client::GeminiCli.how(), How::JsonFile);
    for c in [Client::ClaudeCode, Client::Codex, Client::OpenCode] {
        assert_eq!(c.how(), How::Command);
        assert!(c.config_path().is_none());
    }
    assert_eq!(Client::Hermes.how(), How::Print);
}

#[test]
fn mcp_add_arguments() {
    let exe = r"C:\Users\John Doe\.cargo\bin\uvsign.exe";
    assert_eq!(Client::ClaudeCode.add_args(exe, false), ["mcp", "add", "--scope", "user", "uvsign", "--", exe, "serve"]);
    assert_eq!(Client::Codex.add_args(exe, true), ["mcp", "add", "uvsign", "--", exe, "serve", "--tor"]);
    assert_eq!(Client::OpenCode.add_args(exe, false), ["mcp", "add", "--global", "uvsign", "--", exe, "serve"]);
    assert_eq!(Client::Hermes.add_args(exe, false), ["mcp", "add", "uvsign", "--command", exe, "--args", "serve"]);
    assert!(Client::Cursor.add_args(exe, false).is_empty());
    let line = Client::Codex.add_command(false).unwrap();
    assert!(line.starts_with("codex mcp add uvsign -- ") && line.ends_with(" serve"), "{line}");
    assert!(line.contains(&setup::shell_quote(&setup::exe())), "{line}");
}

#[test]
fn codex_snippet_is_valid_toml() {
    for tor in [false, true] {
        let v: toml::Value = toml::from_str(&Client::Codex.snippet(tor)).unwrap();
        let s = &v["mcp_servers"]["uvsign"];
        assert_eq!(s["command"].as_str().unwrap(), setup::exe());
        let args: Vec<&str> = s["args"].as_array().unwrap().iter().map(|a| a.as_str().unwrap()).collect();
        assert_eq!(args, if tor { vec!["serve", "--tor"] } else { vec!["serve"] });
    }
}

#[test]
fn opencode_snippet_is_local_server() {
    let v: Value = serde_json::from_str(&Client::OpenCode.snippet(true)).unwrap();
    assert_eq!(v["mcp"]["servers"]["uvsign"], json!({"type": "local", "command": [setup::exe(), "serve", "--tor"]}));
}

#[test]
fn hermes_snippet_quotes_the_path() {
    let s = Client::Hermes.snippet(false);
    let exe = setup::exe();
    assert!(s.starts_with("mcp_servers:\n  uvsign:\n"), "{s}");
    assert!(s.contains(&format!("    command: '{}'\n", exe.replace('\'', "''"))), "{s}");
    assert!(s.contains("    args: ['serve']\n"), "{s}");
}

#[test]
fn merge_keeps_key_order() {
    let existing = r#"{"zeta": 1, "mcpServers": {"z": {"command": "z"}, "a": {"command": "a"}}, "alpha": 2}"#;
    let (out, _) = setup::merge_client(Some(existing), &ours()).unwrap();
    let pos = |k: &str| out.find(k).unwrap();
    assert!(pos("\"zeta\"") < pos("\"mcpServers\"") && pos("\"mcpServers\"") < pos("\"alpha\""), "{out}");
    assert!(pos("\"z\"") < pos("\"a\"") && pos("\"a\"") < pos("\"uvsign\""), "{out}");
}

#[test]
fn replace_file_is_whole_and_keeps_permissions_and_links() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("settings.json");
    std::fs::write(&f, "{}").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    setup::replace_file(&f, b"{\"a\": 1}\n").unwrap();
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "{\"a\": 1}\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        let link = d.path().join("link.json");
        std::os::unix::fs::symlink(&f, &link).unwrap();
        setup::replace_file(&link, b"{\"b\": 2}\n").unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "{\"b\": 2}\n");
    }
    let left: Vec<_> =
        std::fs::read_dir(d.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).filter(|n| n.ends_with(".tmp")).collect();
    assert!(left.is_empty(), "{left:?}");
}
