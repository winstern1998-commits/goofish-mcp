use crate::mtop::{MtopClient, MtopError};
use crate::qr;
use crate::resolver;
use crate::schema::{self, NormalizedItem};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Json};
use axum::routing::{get, post};
use axum::Router;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tracing::info;

#[derive(Clone)]
pub struct AppState {
    pub mtop: Arc<MtopClient>,
    pub bearer_token: String,
    pub public_url: String,
}

fn check_auth(
    headers: &HeaderMap,
    query: Option<&HashMap<String, String>>,
    expected: &str,
) -> bool {
    if expected.is_empty() {
        return true;
    }
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(tok) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) {
            if tok.trim() == expected {
                return true;
            }
        }
    }
    if let Some(q) = query {
        if let Some(tok) = q.get("token") {
            if tok.trim() == expected {
                return true;
            }
        }
    }
    false
}

fn unauthorized() -> (StatusCode, Json<Value>) {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "UNAUTHORIZED", "message": "缺少或无效的 Bearer Token" })),
    )
}

async fn health(State(state): State<AppState>) -> Json<Value> {
    let snap = state.mtop.cookies().snapshot().await;
    Json(json!({
        "status": "ok",
        "service": "goofish-mcp",
        "version": env!("CARGO_PKG_VERSION"),
        "has_cookie": state.mtop.cookies().has_login_cookies().await,
        "has_m_h5_tk": state.mtop.cookies().m_h5_tk_token().await.is_some(),
        "updated_at": snap.updated_at,
        "last_active_at": snap.last_active_at,
        "last_keepalive_at": snap.last_keepalive_at,
        "last_keepalive_ok": snap.last_keepalive_ok,
    }))
}

#[derive(Deserialize)]
struct ParseRequest {
    input: String,
    #[serde(default)]
    include_raw: bool,
}

pub async fn parse_item_core(
    mtop: &MtopClient,
    input: &str,
    include_raw: bool,
) -> Result<NormalizedItem, (String, String)> {
    let resolved = resolver::resolve_input(mtop.http(), input)
        .await
        .map_err(|e| ("RESOLVE_ERROR".to_string(), e.to_string()))?;

    let raw = mtop
        .get_item_detail(&resolved.item_id)
        .await
        .map_err(|e| match e {
            MtopError::AuthRequired(m) => ("AUTH_REQUIRED".to_string(), m),
            MtopError::RiskControl(m) => ("RISK_CONTROL".to_string(), m),
            MtopError::Upstream(m) => ("UPSTREAM_ERROR".to_string(), m),
            MtopError::Network(m) => ("NETWORK_ERROR".to_string(), m),
        })?;

    Ok(schema::normalize_detail(
        &resolved.item_id,
        &resolved.canonical_url,
        input,
        resolved.share_title.as_deref(),
        &raw,
        include_raw,
    ))
}

async fn api_parse(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ParseRequest>,
) -> impl IntoResponse {
    if !check_auth(&headers, None, &state.bearer_token) {
        return unauthorized();
    }
    match parse_item_core(&state.mtop, &req.input, req.include_raw).await {
        Ok(item) => (StatusCode::OK, Json(serde_json::to_value(item).unwrap())),
        Err((code, msg)) => {
            let status = if code == "AUTH_REQUIRED" {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::BAD_GATEWAY
            };
            let qr_url = format!("{}/auth/qr?token={}", state.public_url.trim_end_matches('/'), state.bearer_token);
            (
                status,
                Json(json!({
                    "error": code,
                    "message": msg,
                    "auth_qr_url": if code == "AUTH_REQUIRED" || code == "RISK_CONTROL" { Some(qr_url) } else { None }
                })),
            )
        }
    }
}

async fn auth_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if !check_auth(&headers, Some(&q), &state.bearer_token) {
        return unauthorized();
    }
    let snap = state.mtop.cookies().snapshot().await;
    let live_ok = state.mtop.check_has_login().await.unwrap_or(false);
    (
        StatusCode::OK,
        Json(json!({
            "logged_in": live_ok,
            "cookie_count": snap.cookies.len(),
            "has_m_h5_tk": state.mtop.cookies().m_h5_tk_token().await.is_some(),
            "updated_at": snap.updated_at,
            "last_active_at": snap.last_active_at,
            "last_keepalive_at": snap.last_keepalive_at,
            "last_keepalive_ok": snap.last_keepalive_ok,
            "last_error": snap.last_error,
            "auth_qr_url": format!("{}/auth/qr", state.public_url.trim_end_matches('/'))
        })),
    )
}

#[derive(Deserialize)]
struct SetCookieRequest {
    cookie: String,
}

async fn auth_set_cookie(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    Json(req): Json<SetCookieRequest>,
) -> impl IntoResponse {
    if !check_auth(&headers, Some(&q), &state.bearer_token) {
        return unauthorized();
    }
    match state.mtop.cookies().replace_from_string(&req.cookie).await {
        Ok(count) => {
            let _ = state.mtop.refresh_mtop_token().await;
            let live_ok = state.mtop.check_has_login().await.unwrap_or(false);
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "cookie_count": count,
                    "logged_in": live_ok,
                    "has_m_h5_tk": state.mtop.cookies().m_h5_tk_token().await.is_some()
                })),
            )
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn auth_qr_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if !check_auth(&headers, Some(&q), &state.bearer_token) {
        return unauthorized();
    }
    match qr::generate_qr(&state.mtop).await {
        Ok(session) => (StatusCode::OK, Json(serde_json::to_value(session).unwrap())),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": "QR_GENERATE_FAILED", "message": e.to_string() })),
        ),
    }
}

#[derive(Deserialize)]
struct QrPollRequest {
    t: String,
    ck: String,
}

async fn auth_qr_poll(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    Json(req): Json<QrPollRequest>,
) -> impl IntoResponse {
    if !check_auth(&headers, Some(&q), &state.bearer_token) {
        return unauthorized();
    }
    match qr::poll_qr(&state.mtop, &req.t, &req.ck).await {
        Ok(res) => (StatusCode::OK, Json(serde_json::to_value(res).unwrap())),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": "QR_POLL_FAILED", "message": e.to_string() })),
        ),
    }
}

async fn auth_qr_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if !check_auth(&headers, Some(&q), &state.bearer_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Html("<h3>401 Unauthorized</h3><p>请在 URL 附上 <code>?token=...</code> 或携带 Bearer Token。</p>".to_string()),
        );
    }
    let token_js = serde_json::to_string(&state.bearer_token).unwrap_or_else(|_| "\"\"".to_string());
    let html = format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Goofish 扫码登录 / Cookie 更新</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#f8fafc; color:#0f172a; margin:0; padding:24px; display:flex; justify-content:center; }}
  .card {{ background:#fff; border-radius:16px; box-shadow:0 6px 24px rgba(15,23,42,.08); max-width:440px; width:100%; padding:24px; text-align:center; }}
  h1 {{ font-size:20px; margin:0 0 8px; }}
  p.sub {{ font-size:13px; color:#64748b; margin:0 0 18px; }}
  #qrbox {{ display:inline-flex; align-items:center; justify-content:center; width:256px; height:256px; border:1px solid #e2e8f0; border-radius:12px; background:#fff; margin-bottom:14px; }}
  #status {{ font-size:14px; padding:10px 12px; border-radius:10px; background:#f1f5f9; margin-bottom:14px; }}
  button {{ background:#0f172a; color:#fff; border:none; border-radius:10px; padding:10px 16px; cursor:pointer; font-size:14px; }}
  button:hover {{ opacity:.9; }}
  details {{ text-align:left; margin-top:18px; border-top:1px solid #e2e8f0; padding-top:14px; }}
  textarea {{ width:100%; box-sizing:border-box; min-height:84px; margin:8px 0; padding:8px; border:1px solid #cbd5e1; border-radius:8px; font-family:monospace; font-size:12px; }}
</style>
</head>
<body>
<div class="card">
  <h1>闲鱼扫码登录</h1>
  <p class="sub">打开手机闲鱼 App 扫一扫，确认后 Cookie 自动保存</p>
  <div id="qrbox">加载中...</div>
  <div id="status">正在生成二维码...</div>
  <button onclick="startQr()">刷新二维码</button>
  <details>
    <summary style="cursor:pointer;font-size:13px;color:#475569;">兜底：手动粘贴浏览器 Cookie（遇到滑块时使用）</summary>
    <textarea id="cookieInput" placeholder="粘贴 goofish.com 的完整 Cookie 字符串..."></textarea>
    <button onclick="submitCookie()">保存 Cookie</button>
    <div id="cookieMsg" style="font-size:12px;margin-top:8px;color:#475569;"></div>
  </details>
</div>
<script>
const TOKEN = {token_js};
const AUTH_HDR = {{ "Authorization": "Bearer " + TOKEN, "Content-Type": "application/json" }};
let timer = null;

async function startQr() {{
  if (timer) {{ clearInterval(timer); timer = null; }}
  document.getElementById("status").textContent = "正在生成二维码...";
  const r = await fetch("/auth/qr/start", {{ method: "POST", headers: AUTH_HDR }});
  const d = await r.json();
  if (!r.ok) {{
    document.getElementById("status").textContent = "生成失败: " + (d.message || r.status);
    return;
  }}
  document.getElementById("qrbox").innerHTML = d.svg;
  document.getElementById("status").textContent = "请用手机闲鱼 App 扫码...";
  timer = setInterval(async () => {{
    const pr = await fetch("/auth/qr/poll", {{
      method: "POST",
      headers: AUTH_HDR,
      body: JSON.stringify({{ t: d.t, ck: d.ck }})
    }});
    const pd = await pr.json();
    document.getElementById("status").textContent = pd.message || pd.status;
    if (pd.logged_in || pd.status === "EXPIRED" || pd.status === "CANCELED") {{
      clearInterval(timer);
      timer = null;
    }}
  }}, 2000);
}}

async function submitCookie() {{
  const c = document.getElementById("cookieInput").value.trim();
  if (!c) return;
  const r = await fetch("/auth/cookie", {{
    method: "POST",
    headers: AUTH_HDR,
    body: JSON.stringify({{ cookie: c }})
  }});
  const d = await r.json();
  document.getElementById("cookieMsg").textContent = d.ok
    ? ("已保存 " + d.cookie_count + " 项 Cookie，登录校验: " + (d.logged_in ? "有效" : "未通过"))
    : ("保存失败: " + d.error);
}}

startQr();
</script>
</body>
</html>"#,
        token_js = token_js
    );
    (StatusCode::OK, Html(html))
}

#[derive(Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Value>,
}

async fn mcp_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> impl IntoResponse {
    if !check_auth(&headers, None, &state.bearer_token) {
        return unauthorized();
    }

    // Notifications have no id
    if req.id.is_none() {
        return (StatusCode::ACCEPTED, Json(json!({})));
    }
    let id = req.id.unwrap_or(Value::Null);

    let result = match req.method.as_str() {
        "initialize" => Ok(json!({
            "protocolVersion": "2025-03-26",
            "capabilities": {
                "tools": {}
            },
            "serverInfo": {
                "name": "goofish-mcp",
                "version": env!("CARGO_PKG_VERSION")
            }
        })),
        "ping" => Ok(json!({})),
        "tools/list" => {
            let output_schema = schema::json_schema_value();
            Ok(json!({
                "tools": [
                    {
                        "name": "parse_xianyu_item",
                        "description": "解析闲鱼分享文案、短链(m.tb.cn)、商品URL或商品ID，返回结构化商品信息（标题、描述、价格/SKU、高清图片URL、热度、卖家信用与活跃度等）。",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "input": {
                                    "type": "string",
                                    "description": "闲鱼分享口令、m.tb.cn 短链、goofish.com 商品链接或纯数字 itemId"
                                },
                                "include_raw": {
                                    "type": "boolean",
                                    "description": "是否附带上游原始 MTOP data 字段（默认 false）",
                                    "default": false
                                }
                            },
                            "required": ["input"]
                        },
                        "outputSchema": output_schema
                    },
                    {
                        "name": "goofish_auth_status",
                        "description": "检查闲鱼登录态与 Cookie 保活状态，若需重新登录则返回扫码页面地址。",
                        "inputSchema": {
                            "type": "object",
                            "properties": {}
                        }
                    }
                ]
            }))
        }
        "tools/call" => {
            let tool_name = req
                .params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            match tool_name {
                "parse_xianyu_item" => {
                    let input = args.get("input").and_then(|v| v.as_str()).unwrap_or("");
                    let include_raw = args
                        .get("include_raw")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    match parse_item_core(&state.mtop, input, include_raw).await {
                        Ok(item) => {
                            let val = serde_json::to_value(&item).unwrap();
                            let pretty = serde_json::to_string_pretty(&val).unwrap();
                            Ok(json!({
                                "content": [{ "type": "text", "text": pretty }],
                                "structuredContent": val,
                                "isError": false
                            }))
                        }
                        Err((code, msg)) => {
                            let qr_hint = if code == "AUTH_REQUIRED" || code == "RISK_CONTROL" {
                                format!(
                                    "\n请打开扫码/更新页面重新登录: {}/auth/qr",
                                    state.public_url.trim_end_matches('/')
                                )
                            } else {
                                String::new()
                            };
                            Ok(json!({
                                "content": [{
                                    "type": "text",
                                    "text": format!("[{}] {}{}", code, msg, qr_hint)
                                }],
                                "isError": true
                            }))
                        }
                    }
                }
                "goofish_auth_status" => {
                    let snap = state.mtop.cookies().snapshot().await;
                    let live_ok = state.mtop.check_has_login().await.unwrap_or(false);
                    let payload = json!({
                        "logged_in": live_ok,
                        "has_m_h5_tk": state.mtop.cookies().m_h5_tk_token().await.is_some(),
                        "updated_at": snap.updated_at,
                        "last_active_at": snap.last_active_at,
                        "last_keepalive_at": snap.last_keepalive_at,
                        "last_keepalive_ok": snap.last_keepalive_ok,
                        "auth_qr_url": format!("{}/auth/qr", state.public_url.trim_end_matches('/'))
                    });
                    Ok(json!({
                        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&payload).unwrap() }],
                        "structuredContent": payload,
                        "isError": false
                    }))
                }
                _ => Err(json!({
                    "code": -32601,
                    "message": format!("Unknown tool: {}", tool_name)
                })),
            }
        }
        other => Err(json!({
            "code": -32601,
            "message": format!("Method not found: {}", other)
        })),
    };

    let resp = match result {
        Ok(r) => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(r),
            error: None,
        },
        Err(e) => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(e),
        },
    };
    (StatusCode::OK, Json(serde_json::to_value(resp).unwrap()))
}

pub async fn run_server(
    host: &str,
    port: u16,
    state: AppState,
) -> anyhow::Result<()> {
    let app = Router::new()
        .route("/health", get(health))
        .route("/mcp", post(mcp_handler))
        .route("/api/parse", post(api_parse))
        .route("/auth/status", get(auth_status))
        .route("/auth/cookie", post(auth_set_cookie))
        .route("/auth/qr", get(auth_qr_page))
        .route("/auth/qr/start", post(auth_qr_start))
        .route("/auth/qr/poll", post(auth_qr_poll))
        .with_state(state);

    let addr = format!("{}:{}", host, port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    info!("Goofish MCP & Auth server listening on http://{}", addr);
    axum::serve(listener, app).await?;
    Ok(())
}
