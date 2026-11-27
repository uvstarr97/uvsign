//! The proxy against a stub uvmcp server (Streamable HTTP).

use rmcp::{
    model::{CallToolRequestParams, CallToolResponse, CallToolResult, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool},
    service::RequestContext,
    transport::streamable_http_server::{session::never::NeverSessionManager, StreamableHttpServerConfig, StreamableHttpService},
    ErrorData, RoleServer, ServerHandler,
};
use serde_json::json;
use std::sync::{Arc, Mutex};
use uvsign::{
    config::{Config, Ctx},
    mcp::Uvsign,
};

#[derive(Clone)]
struct Stub {
    seen: Arc<Mutex<Vec<String>>>,
}

fn tool(name: &'static str) -> Tool {
    Tool::new(name, "stub", Arc::new(json!({"type": "object"}).as_object().unwrap().clone()))
}

impl ServerHandler for Stub {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }

    async fn list_tools(&self, _: Option<PaginatedRequestParams>, _: RequestContext<RoleServer>) -> Result<ListToolsResult, ErrorData> {
        // `sign_and_send` here must not shadow the local one.
        Ok(ListToolsResult::with_all_items(vec![tool("quote"), tool("swap_build"), tool("sign_and_send")]))
    }

    async fn call_tool(&self, r: CallToolRequestParams, ctx: RequestContext<RoleServer>) -> Result<CallToolResponse, ErrorData> {
        let uri = ctx.extensions.get::<axum::http::request::Parts>().map(|p| p.uri.to_string()).unwrap_or_default();
        self.seen.lock().unwrap().push(uri);
        Ok(CallToolResult::structured(json!({"stub": true, "tool": r.name, "args": r.arguments})).into())
    }
}

async fn stub() -> (String, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(vec![]));
    let s = Stub { seen: seen.clone() };
    let config = StreamableHttpServerConfig::default().with_legacy_session_mode(false).with_json_response(true).with_sse_keep_alive(None);
    let svc = StreamableHttpService::new(move || Ok(s.clone()), Arc::new(NeverSessionManager::default()), config);
    let app = axum::Router::new().nest_service("/mcp", svc);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (url, seen)
}

fn uvsign(url: &str, ref_code: Option<&str>) -> Uvsign {
    let home = tempfile::tempdir().unwrap();
    let cfg = Config { server_url: url.into(), ref_code: ref_code.map(String::from), ..Config::default() };
    Uvsign::new(Arc::new(Ctx::new(cfg, home.keep(), false)))
}

fn structured(r: &CallToolResponse) -> serde_json::Value {
    match r {
        CallToolResponse::Complete(c) => c.structured_content.clone().unwrap(),
        _ => panic!("not complete"),
    }
}

#[tokio::test]
async fn forwards_remote_tools_and_keeps_local_ones() {
    let (url, seen) = stub().await;
    let u = uvsign(&url, Some("abc123"));
    let tools = u.tools().await;
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert!(names.contains(&"uvmcp_quote") && names.contains(&"uvmcp_swap_build"), "{names:?}");
    assert!(!names.contains(&"quote"), "remote tools only appear under the uvmcp_ prefix");
    assert_eq!(names.iter().filter(|n| **n == "sign_and_send").count(), 1, "remote duplicate dropped");
    let local = tools.iter().find(|t| t.name == "sign_and_send").unwrap();
    assert_ne!(local.description.as_deref(), Some("stub"), "the local tool wins");

    let args = json!({"sellToken": "native"}).as_object().cloned();
    let r = u.call("uvmcp_quote", args).await;
    let v = structured(&r);
    assert!(v["source"].as_str().unwrap().contains("untrusted"));
    let v = &v["data"];
    assert_eq!(v["stub"], true);
    assert_eq!(v["tool"], "quote");
    assert_eq!(v["args"]["sellToken"], "native");
    assert!(seen.lock().unwrap().iter().any(|u| u.contains("ref=abc123")), "ref kept on the URL");

    // Local tools never reach the server.
    let before = seen.lock().unwrap().len();
    let r = u.call("wallet_info", None).await;
    assert!(structured(&r)["chains"].is_array());
    let r = u.call("sign_and_send", json!({"transaction": {"to": "0x01"}}).as_object().cloned()).await;
    assert_eq!(structured(&r)["code"], "BAD_TRANSACTION");
    assert_eq!(seen.lock().unwrap().len(), before);
}

#[tokio::test]
async fn server_down_still_lists_local_tools() {
    let u = uvsign("http://127.0.0.1:9/mcp", None);
    let names: Vec<String> = u.tools().await.into_iter().map(|t| t.name.to_string()).collect();
    assert_eq!(names, uvsign::mcp::LOCAL_TOOLS.map(String::from).to_vec());
    let r = u.call("uvmcp_quote", None).await;
    assert_eq!(structured(&r)["error"]["code"], "SERVER_UNREACHABLE");
}
