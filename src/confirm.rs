use crate::keys::random_hex;
use alloy_primitives::Address;
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Form, Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub enum Mode {
    Password,
    /// The hot-key password, for the agent key and burners.
    Unlock,
    Device,
    Wallet {
        from: Address,
        chain_id: u64,
        steps: Vec<Value>,
    },
}

#[derive(Debug, Clone)]
pub struct Prompt {
    pub title: String,
    pub headline: Option<String>,
    pub rows: Vec<(String, String)>,
    pub checks: Vec<String>,
    pub warnings: Vec<String>,
    pub notice: Option<&'static str>,
    pub mode: Mode,
}

#[derive(Debug)]
pub enum Outcome {
    Approved { password: Option<Zeroizing<String>> },
    Wallet { results: Vec<String> },
    Rejected,
    TimedOut,
}

struct St {
    prompt: Prompt,
    launch: Zeroizing<String>,
    launched: bool,
    session: Zeroizing<String>,
    csrf: Zeroizing<String>,
    nonce: String,
    host: String,
    done: Option<oneshot::Sender<Outcome>>,
    launcher: Option<std::path::PathBuf>,
}

type Shared = Arc<Mutex<St>>;

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c if c.is_control() => {}
            c => o.push(c),
        }
    }
    o
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn cookie_name(st: &St) -> String {
    format!("uvsign_{}", st.host.rsplit(':').next().unwrap_or("0"))
}

fn headers_ok(st: &St, h: &HeaderMap, need_origin: bool) -> bool {
    let host_ok = h.get(header::HOST).and_then(|v| v.to_str().ok()) == Some(st.host.as_str());
    let origin = h.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let origin_ok = match origin {
        Some(o) => o == format!("http://{}", st.host),
        None => !need_origin,
    };
    let want = format!("{}=", cookie_name(st));
    let cookie_ok = h
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .map(str::trim)
        .filter_map(|c| c.strip_prefix(want.as_str()))
        .any(|v| st.launched && ct_eq(v, &st.session));
    host_ok && origin_ok && cookie_ok
}

fn page(st: &St, body: String, script: Option<String>) -> Response {
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{n}'; style-src 'nonce-{n}'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        n = st.nonce
    );
    let html = format!(
        "<!doctype html><html><head><meta charset=utf-8><meta name=viewport content=\"width=device-width\"><title>uvsign: confirm</title><style nonce=\"{n}\">{CSS}</style></head><body><main>{body}</main>{s}</body></html>",
        n = st.nonce,
        s = script.map(|s| format!("<script nonce=\"{}\">{s}</script>", st.nonce)).unwrap_or_default()
    );
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
            (header::CONTENT_SECURITY_POLICY, csp),
            (header::X_FRAME_OPTIONS, "DENY".into()),
            // same-origin, not no-referrer: no-referrer makes browsers send Origin: null on the approve POST.
            (header::REFERRER_POLICY, "same-origin".into()),
            (header::CACHE_CONTROL, "no-store".into()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".into()),
        ],
        html,
    )
        .into_response()
}

const CSS: &str = "body{font:16px/1.45 system-ui,sans-serif;background:#f6f6f4;color:#1a1a1a;margin:0}main{max-width:720px;margin:24px auto;padding:0 16px}h1{font-size:22px}table{border-collapse:collapse;width:100%;background:#fff}td{border-top:1px solid #ddd;padding:8px;vertical-align:top;word-break:break-all}td:first-child{color:#555;width:30%;word-break:normal}.head{background:#fff3cd;border:1px solid #e0c060;padding:12px;margin:12px 0;font-weight:600}.warn{color:#8a1c1c;font-weight:600}.note{color:#555}button{font-size:16px;padding:10px 20px;margin:12px 8px 0 0;border-radius:6px;border:1px solid #888;cursor:pointer}.ok{background:#14532d;color:#fff}.no{background:#fff}ul.checks{list-style:none;padding:0}.tick{color:#c99700;font-weight:700}h1 b{color:#c99700}input[type=password]{font-size:16px;padding:8px;width:100%;box-sizing:border-box}#w label{display:block;padding:6px 0}@media(prefers-color-scheme:dark){body{background:#151515;color:#eee}table{background:#202020}td{border-color:#333}td:first-child{color:#aaa}.head{background:#3a3010;border-color:#7a6520}.note{color:#aaa}.no{background:#2a2a2a;color:#eee}}";

fn summary_html(p: &Prompt) -> String {
    let mut s = format!("<h1>{}</h1>", esc(&p.title));
    if let Some(n) = p.notice {
        s.push_str(&format!("<p class=warn>{}</p>", esc(n)));
    }
    if let Some(h) = &p.headline {
        s.push_str(&format!("<div class=head>{}</div>", esc(h)));
    }
    s.push_str("<table>");
    for (k, v) in &p.rows {
        s.push_str(&format!("<tr><td>{}</td><td>{}</td></tr>", esc(k), esc(v)));
    }
    s.push_str("</table><ul class=checks>");
    for c in &p.checks {
        s.push_str(&format!("<li><span class=tick>✓</span> {}</li>", esc(c)));
    }
    s.push_str("</ul>");
    for w in &p.warnings {
        s.push_str(&format!("<p class=warn>! {}</p>", esc(w)));
    }
    s.push_str("<p class=note>uvsign decoded and checked this itself. Nothing on this page comes from the server or the agent.</p>");
    s
}

const WALLET_JS: &str = r#"
const D=JSON.parse(document.getElementById('d').textContent);
const ps=[];const st=document.getElementById('s');const w=document.getElementById('w');
function say(t){st.textContent=t}
function draw(){w.textContent='';ps.forEach((p,i)=>{const l=document.createElement('label');const r=document.createElement('input');r.type='radio';r.name='p';r.value=i;if(i===0)r.checked=true;l.appendChild(r);l.appendChild(document.createTextNode(' '+String(p.info&&p.info.name||'Wallet').slice(0,60)));w.appendChild(l)});if(!ps.length)say('No browser wallet found. Unlock your wallet extension and reload this page.');else say('')}
window.addEventListener('eip6963:announceProvider',e=>{if(e.detail&&e.detail.provider&&!ps.some(p=>p.provider===e.detail.provider)){ps.push(e.detail);draw()}});
window.dispatchEvent(new Event('eip6963:requestProvider'));
setTimeout(()=>{if(!ps.length&&window.ethereum){ps.push({info:{name:'Browser wallet'},provider:window.ethereum})}draw()},600);
async function post(results){await fetch('/result',{method:'POST',credentials:'same-origin',headers:{'content-type':'application/json'},body:JSON.stringify({csrf:D.csrf,results})})}
document.getElementById('a').addEventListener('click',async ev=>{
 ev.target.disabled=true;
 const sel=document.querySelector('input[name=p]:checked');if(!sel){say('Choose a wallet first.');ev.target.disabled=false;return}
 const p=ps[Number(sel.value)].provider;const out=[];
 try{
  say('Connecting to the wallet...');
  const acc=await p.request({method:'eth_requestAccounts'});
  if(!acc||!acc.length||String(acc[0]).toLowerCase()!==D.from){say('Refused: the connected account is not '+D.from+'. Switch account in the wallet and reload.');ev.target.disabled=false;return}
  let c=String(await p.request({method:'eth_chainId'})).toLowerCase();
  if(c!==D.chain){await p.request({method:'wallet_switchEthereumChain',params:[{chainId:D.chain}]});c=String(await p.request({method:'eth_chainId'})).toLowerCase()}
  if(c!==D.chain){say('Refused: the wallet is not on the right chain.');ev.target.disabled=false;return}
  for(let i=0;i<D.steps.length;i++){const s=D.steps[i];say('Step '+(i+1)+' of '+D.steps.length+': confirm in your wallet.');
   if(s.kind==='tx'){out.push(String(await p.request({method:'eth_sendTransaction',params:[s.tx]})))}
   else if(s.kind==='msg'){out.push(String(await p.request({method:'personal_sign',params:[s.data,D.from]})))}
   else{out.push(String(await p.request({method:'eth_signTypedData_v4',params:[D.from,JSON.stringify(s.data)]})))}}
  await post(out);say('Done. uvsign is checking the result; you can close this page.');
 }catch(e){if(out.length){await post(out)}say('Stopped: the wallet did not complete the request.'+(out.length?' Steps already done were reported to uvsign.':''));}
});
document.getElementById('r').addEventListener('click',async()=>{await fetch('/reject',{method:'POST',credentials:'same-origin',headers:{'content-type':'application/x-www-form-urlencoded'},body:'csrf='+encodeURIComponent(D.csrf)});say('Rejected. You can close this page.')});
"#;

fn approve_html(st: &St) -> (String, Option<String>) {
    let p = &st.prompt;
    let mut s = summary_html(p);
    let csrf = esc(&st.csrf);
    match &p.mode {
        Mode::Password => s.push_str(&format!(
            "<form method=post action=/approve><input type=hidden name=csrf value=\"{csrf}\"><p><label>Keystore password<br><input type=password name=password autocomplete=off required autofocus></label></p><button class=ok type=submit>Approve and sign</button></form><form method=post action=/reject><input type=hidden name=csrf value=\"{csrf}\"><button class=no type=submit>Reject</button></form>"
        )),
        Mode::Unlock => s.push_str(&format!(
            "<form method=post action=/approve><input type=hidden name=csrf value=\"{csrf}\"><p><label>Hot-key password<br><input type=password name=password autocomplete=off required autofocus></label></p><button class=ok type=submit>Unlock and sign</button></form><form method=post action=/reject><input type=hidden name=csrf value=\"{csrf}\"><button class=no type=submit>Reject</button></form>"
        )),
        Mode::Device => s.push_str(&format!(
            "<p>After Approve, check and confirm the same transaction on your hardware wallet's screen.</p><form method=post action=/approve><input type=hidden name=csrf value=\"{csrf}\"><button class=ok type=submit>Approve, then confirm on the device</button></form><form method=post action=/reject><input type=hidden name=csrf value=\"{csrf}\"><button class=no type=submit>Reject</button></form>"
        )),
        Mode::Wallet { from, chain_id, steps } => {
            let data = json!({"csrf": &*st.csrf, "from": format!("{from:#x}"), "chain": format!("{chain_id:#x}"), "steps": steps});
            let data = data.to_string().replace('<', "\\u003c").replace('>', "\\u003e").replace('&', "\\u0026");
            s.push_str(&format!(
                "<p>Sign with your browser wallet. The connected account must be <b>{}</b>. uvsign checks the mined transaction afterwards.</p><div id=w></div><p id=s class=note></p><button class=ok id=a>Approve in wallet</button><button class=no id=r>Reject</button><script type=application/json id=d>{data}</script>",
                esc(&from.to_string())
            ));
            return (s, Some(WALLET_JS.to_string()));
        }
    }
    (s, None)
}

fn finish(st: &mut St, o: Outcome) {
    if let Some(tx) = st.done.take() {
        let _ = tx.send(o);
    }
}

async fn launch(State(s): State<Shared>, Path(token): Path<String>, h: HeaderMap) -> Response {
    let mut st = s.lock().unwrap();
    if h.get(header::HOST).and_then(|v| v.to_str().ok()) != Some(st.host.as_str()) || !ct_eq(&token, &st.launch) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if st.launched {
        let body = "<h1>Already opened elsewhere</h1><p class=warn>This confirm page was already opened in another tab or by another program, and only that one can approve. If that was not you, do not approve anything: reject on your hardware wallet or in your wallet's popup, or let the request expire.</p>".to_string();
        return page(&st, body, None);
    }
    if st.done.is_none() {
        return page(&st, "<h1>This request is over.</h1>".into(), None);
    }
    st.launched = true;
    if let Some(f) = st.launcher.take() {
        let _ = std::fs::remove_file(f);
    }
    let (body, script) = approve_html(&st);
    let mut r = page(&st, body, script);
    let cookie = format!("{}={}; HttpOnly; SameSite=Strict; Path=/", cookie_name(&st), *st.session);
    r.headers_mut().insert(header::SET_COOKIE, cookie.parse().unwrap());
    r
}

#[derive(Deserialize)]
struct ApproveForm {
    csrf: String,
    password: Option<String>,
}

async fn approve(State(s): State<Shared>, h: HeaderMap, Form(f): Form<ApproveForm>) -> Response {
    let password = f.password.map(Zeroizing::new);
    let mut st = s.lock().unwrap();
    if !headers_ok(&st, &h, false) || !ct_eq(&f.csrf, &st.csrf) || st.done.is_none() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let outcome = match (&st.prompt.mode, password) {
        (Mode::Password | Mode::Unlock, Some(p)) if !p.is_empty() => Outcome::Approved { password: Some(p) },
        (Mode::Device, _) => Outcome::Approved { password: None },
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    finish(&mut st, outcome);
    page(&st, "<h1>Approved</h1><p>uvsign is signing. You can close this page.</p>".into(), None)
}

#[derive(Deserialize)]
struct RejectForm {
    csrf: String,
}

async fn reject(State(s): State<Shared>, h: HeaderMap, Form(f): Form<RejectForm>) -> Response {
    let mut st = s.lock().unwrap();
    if !headers_ok(&st, &h, false) || !ct_eq(&f.csrf, &st.csrf) {
        return StatusCode::FORBIDDEN.into_response();
    }
    finish(&mut st, Outcome::Rejected);
    page(&st, "<h1>Rejected</h1><p>Nothing was signed. You can close this page.</p>".into(), None)
}

#[derive(Deserialize)]
struct WalletResult {
    csrf: String,
    results: Vec<String>,
}

async fn result(State(s): State<Shared>, h: HeaderMap, Json(r): Json<WalletResult>) -> Response {
    let mut st = s.lock().unwrap();
    if !headers_ok(&st, &h, true) || !ct_eq(&r.csrf, &st.csrf) || st.done.is_none() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Mode::Wallet { steps, .. } = &st.prompt.mode else { return StatusCode::BAD_REQUEST.into_response() };
    let valid = |x: &String| x.len() <= 300 && x.starts_with("0x") && x[2..].bytes().all(|b| b.is_ascii_hexdigit());
    if r.results.len() > steps.len() || !r.results.iter().all(valid) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    finish(&mut st, Outcome::Wallet { results: r.results });
    StatusCode::NO_CONTENT.into_response()
}

/// `home`: where `open_in_browser` puts the launcher file, deleted once the page is loaded.
pub async fn confirm(prompt: Prompt, timeout: Duration, home: Option<std::path::PathBuf>, show: impl FnOnce(String)) -> Outcome {
    let listener = match tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await {
        Ok(l) => l,
        Err(_) => return Outcome::Rejected,
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let (tx, rx) = oneshot::channel();
    let st = St {
        prompt,
        launch: random_hex(32),
        launched: false,
        session: random_hex(32),
        csrf: random_hex(32),
        nonce: random_hex(16).to_string(),
        host: format!("127.0.0.1:{port}"),
        done: Some(tx),
        launcher: None,
    };
    let url = format!("http://{}/c/{}", st.host, *st.launch);
    let mut st = st;
    st.launcher = home.map(|h| launcher_path(&h, &url));
    let shared: Shared = Arc::new(Mutex::new(st));
    let app = Router::new()
        .route("/c/{token}", get(launch))
        .route("/approve", post(approve))
        .route("/reject", post(reject))
        .route("/result", post(result))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .with_state(shared.clone());
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = stop_rx.await;
            })
            .await;
    });
    show(url);
    let out = match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(o)) => o,
        Ok(Err(_)) => Outcome::Rejected,
        Err(_) => Outcome::TimedOut,
    };
    shared.lock().unwrap().done = None;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    out
}

pub fn launcher_path(home: &std::path::Path, url: &str) -> std::path::PathBuf {
    use sha2::Digest;
    home.join("launch").join(format!("{}.html", &hex::encode(sha2::Sha256::digest(url.as_bytes()))[..32]))
}

/// Command lines are readable by other users: the browser gets a user-only redirect file, never
/// the URL. Programs running as the same user can still read it; it is deleted once loaded.
pub fn open_in_browser(url: &str, home: &std::path::Path, enabled: bool) {
    let path = launcher_path(home, url);
    let html = format!("<!doctype html><meta charset=utf-8><meta http-equiv=refresh content=\"0;url={url}\"><title>uvsign</title><a href=\"{url}\">Open the uvsign confirm page</a>");
    if crate::keys::write_private(&path, html.as_bytes()).is_err() {
        eprintln!("uvsign: could not write the confirm page launcher in {}", home.display());
        return;
    }
    let ok = enabled && {
        #[cfg(target_os = "macos")]
        let mut c = std::process::Command::new("open");
        // By full path, so no rundll32 on PATH or in the working directory is used.
        #[cfg(target_os = "windows")]
        let mut c = {
            let root = std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
            let mut c = std::process::Command::new(root.join("System32").join("rundll32.exe"));
            c.arg("url.dll,FileProtocolHandler");
            c
        };
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        let mut c = std::process::Command::new("xdg-open");
        // Under `serve` stdin/stdout are the MCP channel.
        c.arg(&path).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        c.spawn().is_ok()
    };
    if !ok {
        eprintln!("uvsign: open this file in your browser to confirm: {}", path.display());
    }
    let keep = if ok { 20 } else { 3600 };
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(keep));
        let _ = std::fs::remove_file(&path);
    });
}
