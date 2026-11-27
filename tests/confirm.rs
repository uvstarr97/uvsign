//! The confirm page refuses everything without its one-time token and session.

use alloy_primitives::address;
use std::time::Duration;
use tokio::sync::oneshot;
use uvsign::confirm::{confirm, Mode, Outcome, Prompt};

fn prompt(mode: Mode) -> Prompt {
    Prompt {
        title: "Review transaction".into(),
        headline: Some("<script>alert(1)</script> moves 5 USDC".into()),
        rows: vec![("You send".into(), "5 USDC".into())],
        checks: vec!["calls the pinned UvRouter".into()],
        warnings: vec![],
        notice: None,
        mode,
    }
}

trait FormBody {
    fn form(self, pairs: &[(&str, &str)]) -> Self;
}

impl FormBody for reqwest::RequestBuilder {
    fn form(self, pairs: &[(&str, &str)]) -> Self {
        // Test values are plain hex and letters: no escaping needed.
        let body = pairs.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&");
        self.header("content-type", "application/x-www-form-urlencoded").body(body)
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().unwrap()
}

/// Starts a page; returns its launch URL and the eventual outcome.
async fn start(mode: Mode, timeout: Duration) -> (String, tokio::task::JoinHandle<Outcome>) {
    let (tx, rx) = oneshot::channel();
    let h = tokio::spawn(async move {
        confirm(prompt(mode), timeout, move |u| {
            let _ = tx.send(u);
        })
        .await
    });
    (rx.await.unwrap(), h)
}

fn base(url: &str) -> String {
    url.split("/c/").next().unwrap().to_string()
}

fn csrf(html: &str) -> String {
    let i = html.find("name=csrf value=\"").unwrap() + "name=csrf value=\"".len();
    html[i..i + 64].to_string()
}

#[tokio::test]
async fn refuses_without_token_then_approves_with_password() {
    let (url, out) = start(Mode::Password, Duration::from_secs(20)).await;
    let b = base(&url);
    let c = client();
    // No or a wrong launch token.
    assert_eq!(c.get(format!("{b}/")).send().await.unwrap().status(), 404);
    assert_eq!(c.get(format!("{b}/c/{}", "0".repeat(64))).send().await.unwrap().status(), 404);
    // Approving before the page was opened, without cookie or form token.
    let r = c.post(format!("{b}/approve")).form(&[("csrf", "x"), ("password", "hunter22")]).send().await.unwrap();
    assert_eq!(r.status(), 403);
    let r = c.get(&url).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let csp = r.headers()["content-security-policy"].to_str().unwrap().to_string();
    assert!(csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"));
    let cookie = r.headers()["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_string();
    let html = r.text().await.unwrap();
    assert!(!html.contains("<script>alert(1)"), "summary is escaped");
    assert!(html.contains("&lt;script&gt;"));
    let token = csrf(&html);
    // Cookie but wrong form token; form token but no cookie; a foreign Origin.
    let r = c.post(format!("{b}/approve")).header("cookie", &cookie).form(&[("csrf", "0".repeat(64).as_str()), ("password", "hunter22")]).send().await.unwrap();
    assert_eq!(r.status(), 403);
    let r = c.post(format!("{b}/approve")).form(&[("csrf", token.as_str()), ("password", "hunter22")]).send().await.unwrap();
    assert_eq!(r.status(), 403);
    let r = c.post(format!("{b}/approve")).header("cookie", &cookie).header("origin", "http://evil.example").form(&[("csrf", token.as_str()), ("password", "hunter22")]).send().await.unwrap();
    assert_eq!(r.status(), 403);
    // Wrong Host (DNS rebinding).
    let r = c.post(format!("{b}/approve")).header("cookie", &cookie).header("host", "evil.example").form(&[("csrf", token.as_str()), ("password", "hunter22")]).send().await.unwrap();
    assert_eq!(r.status(), 403);
    // Password mode needs a password.
    let r = c.post(format!("{b}/approve")).header("cookie", &cookie).form(&[("csrf", token.as_str())]).send().await.unwrap();
    assert_eq!(r.status(), 400);
    let r = c.post(format!("{b}/approve")).header("cookie", &cookie).header("origin", b.as_str()).form(&[("csrf", token.as_str()), ("password", "hunter22")]).send().await.unwrap();
    assert_eq!(r.status(), 200);
    match out.await.unwrap() {
        Outcome::Approved { password: Some(p) } => assert_eq!(p.as_str(), "hunter22"),
        o => panic!("{o:?}"),
    }
}

#[tokio::test]
async fn second_open_is_warned_and_gets_nothing() {
    let (url, out) = start(Mode::Device, Duration::from_secs(20)).await;
    let b = base(&url);
    let first = client();
    let r = first.get(&url).send().await.unwrap();
    let cookie = r.headers()["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_string();
    let token = csrf(&r.text().await.unwrap());
    let second = client().get(&url).send().await.unwrap();
    assert!(second.headers().get("set-cookie").is_none(), "no session for the second opener");
    let html = second.text().await.unwrap();
    assert!(html.contains("Already opened elsewhere") && html.contains("reject on your hardware wallet"), "{html}");
    assert!(!html.contains("csrf"), "nothing to act with");
    // The request is still alive for the first opener.
    let r = first.post(format!("{b}/approve")).header("cookie", &cookie).form(&[("csrf", token.as_str())]).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(matches!(out.await.unwrap(), Outcome::Approved { password: None }));
}

#[tokio::test]
async fn never_approves_on_its_own() {
    let (_url, out) = start(Mode::Device, Duration::from_millis(500)).await;
    assert!(matches!(out.await.unwrap(), Outcome::TimedOut));
}

#[tokio::test]
async fn wallet_result_needs_token_and_origin() {
    let from = address!("2222222222222222222222222222222222222222");
    let steps = vec![serde_json::json!({"kind": "tx", "tx": {"from": "0x2222222222222222222222222222222222222222", "to": "0x1111111111111111111111111111111111111111", "data": "0x", "value": "0x0", "chainId": "0x2105"}})];
    let (url, out) = start(Mode::Wallet { from, chain_id: 8453, steps }, Duration::from_secs(20)).await;
    let b = base(&url);
    let c = client();
    let r = c.get(&url).send().await.unwrap();
    let cookie = r.headers()["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_string();
    let html = r.text().await.unwrap();
    assert!(!html.contains("src=\"http"), "no external scripts");
    let i = html.find("\"csrf\":\"").unwrap() + 8;
    let token = html[i..i + 64].to_string();
    let hash = format!("0x{}", "ab".repeat(32));
    let body = serde_json::json!({"csrf": token, "results": [hash]});
    // No Origin header.
    let r = c.post(format!("{b}/result")).header("cookie", &cookie).json(&body).send().await.unwrap();
    assert_eq!(r.status(), 403);
    // No cookie.
    let r = c.post(format!("{b}/result")).header("origin", b.as_str()).json(&body).send().await.unwrap();
    assert_eq!(r.status(), 403);
    // Junk results.
    let bad = serde_json::json!({"csrf": token, "results": ["<img>"]});
    let r = c.post(format!("{b}/result")).header("cookie", &cookie).header("origin", b.as_str()).json(&bad).send().await.unwrap();
    assert_eq!(r.status(), 400);
    // The approve form is not a way around the wallet.
    let r = c.post(format!("{b}/approve")).header("cookie", &cookie).form(&[("csrf", token.as_str())]).send().await.unwrap();
    assert_eq!(r.status(), 400);
    let r = c.post(format!("{b}/result")).header("cookie", &cookie).header("origin", b.as_str()).json(&body).send().await.unwrap();
    assert_eq!(r.status(), 204);
    match out.await.unwrap() {
        Outcome::Wallet { results } => assert_eq!(results, vec![hash]),
        o => panic!("{o:?}"),
    }
}
