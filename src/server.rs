use crate::mtop::{MtopClient, MtopError, SearchQuery, SearchSort, SEARCH_LIMIT_DEFAULT};
use crate::oauth::{self, OAuthStore};
use crate::qr;
use crate::resolver;
use crate::schema::{self, NormalizedItem, NormalizedSearchResponse};
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Json, Redirect, Response};
use axum::routing::{get, options, post};
use axum::Router;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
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
    pub oauth: Arc<OAuthStore>,
}

fn check_auth(
    headers: &HeaderMap,
    query: Option<&HashMap<String, String>>,
    state: &AppState,
) -> bool {
    if state.bearer_token.is_empty() {
        return true;
    }
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(tok) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            let trimmed = tok.trim();
            if oauth::safe_equal(trimmed, &state.bearer_token)
                || state.oauth.is_access_token_valid(trimmed)
            {
                return true;
            }
        }
    }
    if let Some(q) = query {
        if let Some(tok) = q.get("token") {
            let trimmed = tok.trim();
            if oauth::safe_equal(trimmed, &state.bearer_token)
                || state.oauth.is_access_token_valid(trimmed)
            {
                return true;
            }
        }
    }
    false
}

fn unauthorized_response(state: &AppState) -> Response {
    let origin = state.public_url.trim_end_matches('/');
    let challenge = format!(
        r#"Bearer resource_metadata="{}/.well-known/oauth-protected-resource""#,
        origin
    );
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "UNAUTHORIZED",
            "message": "缺少或无效的 Bearer Token / OAuth Access Token"
        })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&challenge) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
    }
    resp
}

async fn cors_middleware(req: axum::http::Request<axum::body::Body>, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version",
        ),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("Mcp-Session-Id, WWW-Authenticate"),
    );
    resp
}

async fn cors_preflight() -> StatusCode {
    StatusCode::NO_CONTENT
}

fn map_mtop_err(e: MtopError) -> (String, String) {
    let code = e.code().to_string();
    let msg = match e {
        MtopError::AuthRequired(m)
        | MtopError::CaptchaRequired(m)
        | MtopError::RateLimited(m)
        | MtopError::Upstream(m)
        | MtopError::Network(m) => m,
    };
    (code, msg)
}

fn error_http_status(code: &str) -> StatusCode {
    match code {
        "INVALID_ARGUMENT" => StatusCode::BAD_REQUEST,
        "AUTH_REQUIRED" => StatusCode::UNAUTHORIZED,
        "RATE_LIMITED" => StatusCode::TOO_MANY_REQUESTS,
        "CAPTCHA_REQUIRED" => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::BAD_GATEWAY,
    }
}

fn parse_form_or_json(headers: &HeaderMap, body: &Bytes) -> Result<HashMap<String, String>, String> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    if ct.contains("application/json") || body.first() == Some(&b'{') {
        let val: Value =
            serde_json::from_slice(body).map_err(|e| format!("Invalid JSON body: {}", e))?;
        let obj = val
            .as_object()
            .ok_or_else(|| "JSON body must be an object".to_string())?;
        let mut map = HashMap::new();
        for (k, v) in obj {
            let s = match v {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                _ => String::new(),
            };
            map.insert(k.clone(), s);
        }
        Ok(map)
    } else {
        let mut map = HashMap::new();
        for (k, v) in url::form_urlencoded::parse(body) {
            map.insert(k.into_owned(), v.into_owned());
        }
        Ok(map)
    }
}

fn extract_oauth_client_creds(headers: &HeaderMap, form: &HashMap<String, String>) -> (String, String) {
    let mut client_id = form.get("client_id").cloned().unwrap_or_default().trim().to_string();
    let mut client_secret = form
        .get("client_secret")
        .cloned()
        .unwrap_or_default()
        .trim()
        .to_string();

    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(b64) = auth.strip_prefix("Basic ") {
            if let Ok(decoded_bytes) = BASE64_STD.decode(b64.trim()) {
                if let Ok(decoded) = String::from_utf8(decoded_bytes) {
                    if let Some((cid, csec)) = decoded.split_once(':') {
                        if client_id.is_empty() {
                            client_id = url::form_urlencoded::parse(cid.as_bytes())
                                .next()
                                .map(|(k, _)| k.into_owned())
                                .unwrap_or_else(|| cid.to_string());
                        }
                        if client_secret.is_empty() {
                            client_secret = url::form_urlencoded::parse(csec.as_bytes())
                                .next()
                                .map(|(k, _)| k.into_owned())
                                .unwrap_or_else(|| csec.to_string());
                        }
                    }
                }
            }
        }
    }
    (client_id, client_secret)
}

// ---------------- OAuth 2.1 Handlers ----------------

async fn oauth_protected_resource(State(state): State<AppState>) -> Json<Value> {
    Json(oauth::build_protected_resource_metadata(&state.public_url))
}

async fn oauth_authorization_server(State(state): State<AppState>) -> Json<Value> {
    Json(oauth::build_authorization_server_metadata(&state.public_url))
}

async fn oauth_register(
    State(state): State<AppState>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    match state.oauth.register_client(&body) {
        Ok(rec) => (StatusCode::CREATED, Json(serde_json::to_value(rec).unwrap())),
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_client_metadata",
                "error_description": msg
            })),
        ),
    }
}

async fn oauth_authorize_get(
    State(state): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let response_type = q.get("response_type").map(|s| s.as_str()).unwrap_or("");
    let client_id = q.get("client_id").map(|s| s.trim()).unwrap_or("");
    let redirect_uri = q.get("redirect_uri").map(|s| s.trim()).unwrap_or("");
    let oauth_state = q.get("state").map(|s| s.as_str()).unwrap_or("");
    let scope = q.get("scope").map(|s| s.as_str()).unwrap_or("mcp:tools");
    let code_challenge = q.get("code_challenge").map(|s| s.as_str()).unwrap_or("");
    let code_challenge_method = q
        .get("code_challenge_method")
        .map(|s| s.as_str())
        .unwrap_or("S256");
    let resource = q.get("resource").map(|s| s.as_str()).unwrap_or("");

    if response_type != "code" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "unsupported_response_type" })),
        )
            .into_response();
    }
    let Some(client) = state.oauth.get_client(client_id) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_client",
                "error_description": format!("Unknown client_id: {}", client_id)
            })),
        )
            .into_response();
    };
    if !state.oauth.is_redirect_uri_allowed(&client, redirect_uri) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_redirect_uri" })),
        )
            .into_response();
    }

    let html = oauth::render_authorize_html(
        &state.public_url,
        &client.client_name,
        client_id,
        redirect_uri,
        oauth_state,
        scope,
        code_challenge,
        code_challenge_method,
        resource,
        None,
    );
    (StatusCode::OK, Html(html)).into_response()
}

async fn oauth_authorize_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let form = match parse_form_or_json(&headers, &body) {
        Ok(f) => f,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_request", "error_description": msg })),
            )
                .into_response();
        }
    };

    let client_id = form.get("client_id").map(|s| s.trim()).unwrap_or("");
    let redirect_uri = form.get("redirect_uri").map(|s| s.trim()).unwrap_or("");
    let oauth_state = form.get("state").map(|s| s.as_str()).unwrap_or("");
    let scope = form.get("scope").map(|s| s.as_str()).unwrap_or("mcp:tools");
    let code_challenge = form.get("code_challenge").map(|s| s.as_str()).unwrap_or("");
    let code_challenge_method = form
        .get("code_challenge_method")
        .map(|s| s.as_str())
        .unwrap_or("S256");
    let resource = form.get("resource").map(|s| s.as_str()).unwrap_or("");
    let decision = form.get("decision").map(|s| s.as_str()).unwrap_or("deny");
    let admin_secret = form.get("admin_secret").map(|s| s.as_str()).unwrap_or("");

    let Some(client) = state.oauth.get_client(client_id) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_request" })),
        )
            .into_response();
    };
    if !state.oauth.is_redirect_uri_allowed(&client, redirect_uri) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_request" })),
        )
            .into_response();
    }

    let sep = if redirect_uri.contains('?') { '&' } else { '?' };
    if decision != "approve" {
        let mut qs = url::form_urlencoded::Serializer::new(String::new());
        qs.append_pair("error", "access_denied");
        if !oauth_state.is_empty() {
            qs.append_pair("state", oauth_state);
        }
        return Redirect::to(&format!("{}{}{}", redirect_uri, sep, qs.finish())).into_response();
    }

    if !state.oauth.verify_admin_secret(admin_secret) {
        let html = oauth::render_authorize_html(
            &state.public_url,
            &client.client_name,
            client_id,
            redirect_uri,
            oauth_state,
            scope,
            code_challenge,
            code_challenge_method,
            resource,
            Some("GOOFISH_TOKEN 不正确，请重新输入 / Invalid Token."),
        );
        return (StatusCode::UNAUTHORIZED, Html(html)).into_response();
    }

    let code = state.oauth.issue_code(
        client_id,
        redirect_uri,
        scope,
        code_challenge,
        code_challenge_method,
        resource,
    );
    let mut qs = url::form_urlencoded::Serializer::new(String::new());
    qs.append_pair("code", &code);
    if !oauth_state.is_empty() {
        qs.append_pair("state", oauth_state);
    }
    Redirect::to(&format!("{}{}{}", redirect_uri, sep, qs.finish())).into_response()
}

async fn oauth_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let form = match parse_form_or_json(&headers, &body) {
        Ok(f) => f,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_request", "error_description": msg })),
            )
                .into_response();
        }
    };

    let grant_type = form.get("grant_type").map(|s| s.trim()).unwrap_or("");
    let (client_id, client_secret) = extract_oauth_client_creds(&headers, &form);

    let result = match grant_type {
        "authorization_code" => state.oauth.exchange_code(
            form.get("code").map(|s| s.trim()).unwrap_or(""),
            &client_id,
            &client_secret,
            form.get("redirect_uri").map(|s| s.trim()).unwrap_or(""),
            form.get("code_verifier").map(|s| s.trim()).unwrap_or(""),
        ),
        "refresh_token" => state.oauth.refresh(
            form.get("refresh_token").map(|s| s.trim()).unwrap_or(""),
            &client_id,
            &client_secret,
        ),
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "unsupported_grant_type" })),
            )
                .into_response();
        }
    };

    match result {
        Ok(tokens) => {
            let mut resp = (StatusCode::OK, Json(serde_json::to_value(tokens).unwrap())).into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp.headers_mut()
                .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
            resp
        }
        Err(err_code) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err_code })),
        )
            .into_response(),
    }
}

// ---------------- Health / REST / Auth ----------------

async fn health(State(state): State<AppState>) -> Json<Value> {
    let snap = state.mtop.cookies().snapshot().await;
    Json(json!({
        "status": "ok",
        "service": "goofish-mcp",
        "version": env!("CARGO_PKG_VERSION"),
        "oauth2_1": true,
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

#[derive(Deserialize)]
struct SearchRequest {
    query: String,
    #[serde(default = "default_page")]
    page: u32,
    #[serde(default = "default_limit")]
    limit: u32,
    #[serde(default)]
    sort: String,
    #[serde(default)]
    min_price: Option<f64>,
    #[serde(default)]
    max_price: Option<f64>,
    #[serde(default)]
    personal_only: bool,
    #[serde(default)]
    free_shipping: bool,
    #[serde(default)]
    publish_days: Option<u8>,
    #[serde(default)]
    quick_filters: Vec<String>,
    #[serde(default)]
    include_raw: bool,
}

fn default_page() -> u32 {
    1
}

fn default_limit() -> u32 {
    SEARCH_LIMIT_DEFAULT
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
        .map_err(map_mtop_err)?;

    Ok(schema::normalize_detail(
        &resolved.item_id,
        &resolved.canonical_url,
        input,
        resolved.share_title.as_deref(),
        &raw,
        include_raw,
    ))
}

pub async fn search_items_core(
    mtop: &MtopClient,
    query: &SearchQuery,
    include_raw: bool,
) -> Result<NormalizedSearchResponse, (String, String)> {
    if query.query.trim().is_empty() {
        return Err(("INVALID_ARGUMENT".to_string(), "query 关键词不能为空".to_string()));
    }
    if let (Some(lo), Some(hi)) = (query.min_price, query.max_price) {
        if lo > hi {
            return Err((
                "INVALID_ARGUMENT".to_string(),
                format!("min_price ({}) 不能大于 max_price ({})", lo, hi),
            ));
        }
    }
    if let Some(days) = query.publish_days {
        if !matches!(days, 1 | 3 | 7 | 14) {
            return Err((
                "INVALID_ARGUMENT".to_string(),
                format!("publish_days 仅支持 1, 3, 7, 14（当前值: {}）", days),
            ));
        }
    }

    let raw = mtop.search_items(query).await.map_err(map_mtop_err)?;
    Ok(schema::normalize_search_results(query, &raw, include_raw))
}

async fn api_parse(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ParseRequest>,
) -> Response {
    if !check_auth(&headers, None, &state) {
        return unauthorized_response(&state);
    }
    match parse_item_core(&state.mtop, &req.input, req.include_raw).await {
        Ok(item) => (StatusCode::OK, Json(serde_json::to_value(item).unwrap())).into_response(),
        Err((code, msg)) => {
            let status = error_http_status(&code);
            let qr_url = format!("{}/auth/qr", state.public_url.trim_end_matches('/'));
            let needs_auth = code == "AUTH_REQUIRED" || code == "CAPTCHA_REQUIRED";
            (
                status,
                Json(json!({
                    "error": code,
                    "message": msg,
                    "auth_qr_url": if needs_auth { Some(qr_url) } else { None }
                })),
            )
                .into_response()
        }
    }
}

async fn api_search(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SearchRequest>,
) -> Response {
    if !check_auth(&headers, None, &state) {
        return unauthorized_response(&state);
    }
    let sort = match SearchSort::parse_str(&req.sort) {
        Ok(s) => s,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "INVALID_ARGUMENT", "message": msg })),
            )
                .into_response();
        }
    };
    let query = SearchQuery {
        query: req.query,
        page: req.page,
        limit: req.limit,
        sort,
        min_price: req.min_price,
        max_price: req.max_price,
        personal_only: req.personal_only,
        free_shipping: req.free_shipping,
        publish_days: req.publish_days,
        quick_filters: req.quick_filters,
    };

    match search_items_core(&state.mtop, &query, req.include_raw).await {
        Ok(res) => (StatusCode::OK, Json(serde_json::to_value(res).unwrap())).into_response(),
        Err((code, msg)) => {
            let status = error_http_status(&code);
            let qr_url = format!("{}/auth/qr", state.public_url.trim_end_matches('/'));
            let needs_auth = code == "AUTH_REQUIRED" || code == "CAPTCHA_REQUIRED";
            (
                status,
                Json(json!({
                    "error": code,
                    "message": msg,
                    "auth_qr_url": if needs_auth { Some(qr_url) } else { None }
                })),
            )
                .into_response()
        }
    }
}

async fn auth_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if !check_auth(&headers, Some(&q), &state) {
        return unauthorized_response(&state);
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
        .into_response()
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
) -> Response {
    if !check_auth(&headers, Some(&q), &state) {
        return unauthorized_response(&state);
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
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn auth_qr_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if !check_auth(&headers, Some(&q), &state) {
        return unauthorized_response(&state);
    }
    match qr::generate_qr(&state.mtop).await {
        Ok(session) => (StatusCode::OK, Json(serde_json::to_value(session).unwrap())).into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": "QR_GENERATE_FAILED", "message": e.to_string() })),
        )
            .into_response(),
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
) -> Response {
    if !check_auth(&headers, Some(&q), &state) {
        return unauthorized_response(&state);
    }
    match qr::poll_qr(&state.mtop, &req.t, &req.ck).await {
        Ok(res) => (StatusCode::OK, Json(serde_json::to_value(res).unwrap())).into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": "QR_POLL_FAILED", "message": e.to_string() })),
        )
            .into_response(),
    }
}

async fn auth_qr_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if !check_auth(&headers, Some(&q), &state) {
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

fn format_mcp_tool_error(code: &str, msg: &str, public_url: &str) -> Value {
    let hint = match code {
        "AUTH_REQUIRED" | "CAPTCHA_REQUIRED" => format!(
            "\n请不要循环重试，请打开扫码/Cookie 更新页面处理后重试: {}/auth/qr",
            public_url.trim_end_matches('/')
        ),
        "RATE_LIMITED" => "\n已触发闲鱼限流熔断，请暂停请求并稍后再试。".to_string(),
        _ => String::new(),
    };
    json!({
        "content": [{
            "type": "text",
            "text": format!("[{}] {}{}", code, msg, hint)
        }],
        "structuredContent": {
            "error": code,
            "message": msg
        },
        "isError": true
    })
}

async fn mcp_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Response {
    if !check_auth(&headers, None, &state) {
        return unauthorized_response(&state);
    }

    // Notifications have no id
    if req.id.is_none() {
        return (StatusCode::ACCEPTED, Json(json!({}))).into_response();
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
            let item_output_schema = schema::json_schema_value();
            let search_output_schema = schema::search_json_schema_value();
            Ok(json!({
                "tools": [
                    {
                        "name": "search_xianyu_items",
                        "description": "按关键词搜索闲鱼在售商品，返回精简候选列表（item_id、title、price、area、want_count、seller_nick、seller_tags、main_image_url、item_url）。单次硬上限 30 条，不做自动无限翻页。推荐配合 parse_xianyu_item 使用两段式选品：先搜 1-2 页初筛 5-8 个候选，再逐一调用 parse_xianyu_item 查看完整描述与卖家画像。",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "query": {
                                    "type": "string",
                                    "description": "搜索关键词（必填），如 'N100 ITX'、'索尼 A7C2'"
                                },
                                "page": {
                                    "type": "integer",
                                    "minimum": 1,
                                    "default": 1,
                                    "description": "页码（从 1 开始，建议只拉 1-2 页）"
                                },
                                "limit": {
                                    "type": "integer",
                                    "minimum": 1,
                                    "maximum": 30,
                                    "default": 20,
                                    "description": "返回候选条数（默认 20，硬上限 30）"
                                },
                                "sort": {
                                    "type": "string",
                                    "enum": ["default", "latest", "price_asc", "price_desc", "credit_desc"],
                                    "default": "default",
                                    "description": "排序方式：default(综合)、latest(最新发布)、price_asc(价格升序)、price_desc(价格降序)、credit_desc(信用降序)"
                                },
                                "min_price": {
                                    "type": "number",
                                    "minimum": 0,
                                    "description": "可选最低价格（人民币元）"
                                },
                                "max_price": {
                                    "type": "number",
                                    "minimum": 0,
                                    "description": "可选最高价格（人民币元）"
                                },
                                "personal_only": {
                                    "type": "boolean",
                                    "default": false,
                                    "description": "是否仅看个人闲置（透传 filterPersonal）"
                                },
                                "free_shipping": {
                                    "type": "boolean",
                                    "default": false,
                                    "description": "是否仅看包邮（透传 filterFreePostage）"
                                },
                                "publish_days": {
                                    "type": "integer",
                                    "enum": [1, 3, 7, 14],
                                    "description": "可选发布时间筛选（最近 1 / 3 / 7 / 14 天）"
                                },
                                "quick_filters": {
                                    "type": "array",
                                    "items": { "type": "string" },
                                    "description": "可选额外 quickFilter 透传（如 filterAppraise 验货宝、filterNew 全新、filterHighLevelYxpSeller 超赞鱼小铺）"
                                },
                                "include_raw": {
                                    "type": "boolean",
                                    "default": false,
                                    "description": "是否附带上游原始 MTOP data JSON（默认 false，不建议开启以免撑爆上下文）"
                                }
                            },
                            "required": ["query"]
                        },
                        "outputSchema": search_output_schema
                    },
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
                        "outputSchema": item_output_schema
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
                "search_xianyu_items" => {
                    let query_str = args
                        .get("query")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let page = args
                        .get("page")
                        .and_then(|v| v.as_u64())
                        .map(|n| n as u32)
                        .unwrap_or(1);
                    let limit = args
                        .get("limit")
                        .and_then(|v| v.as_u64())
                        .map(|n| n as u32)
                        .unwrap_or(SEARCH_LIMIT_DEFAULT);
                    let sort_str = args
                        .get("sort")
                        .and_then(|v| v.as_str())
                        .unwrap_or("default");
                    let min_price = args.get("min_price").and_then(|v| v.as_f64());
                    let max_price = args.get("max_price").and_then(|v| v.as_f64());
                    let personal_only = args
                        .get("personal_only")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let free_shipping = args
                        .get("free_shipping")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let publish_days = args
                        .get("publish_days")
                        .and_then(|v| v.as_u64())
                        .map(|n| n as u8);
                    let quick_filters = args
                        .get("quick_filters")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    let include_raw = args
                        .get("include_raw")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);

                    match SearchSort::parse_str(sort_str) {
                        Err(msg) => Ok(format_mcp_tool_error(
                            "INVALID_ARGUMENT",
                            &msg,
                            &state.public_url,
                        )),
                        Ok(sort) => {
                            let q = SearchQuery {
                                query: query_str,
                                page,
                                limit,
                                sort,
                                min_price,
                                max_price,
                                personal_only,
                                free_shipping,
                                publish_days,
                                quick_filters,
                            };
                            match search_items_core(&state.mtop, &q, include_raw).await {
                                Ok(res) => {
                                    let val = serde_json::to_value(&res).unwrap();
                                    let pretty = serde_json::to_string_pretty(&val).unwrap();
                                    Ok(json!({
                                        "content": [{ "type": "text", "text": pretty }],
                                        "structuredContent": val,
                                        "isError": false
                                    }))
                                }
                                Err((code, msg)) => {
                                    Ok(format_mcp_tool_error(&code, &msg, &state.public_url))
                                }
                            }
                        }
                    }
                }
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
                            Ok(format_mcp_tool_error(&code, &msg, &state.public_url))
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
    (StatusCode::OK, Json(serde_json::to_value(resp).unwrap())).into_response()
}

pub async fn run_server(host: &str, port: u16, state: AppState) -> anyhow::Result<()> {
    let app = Router::new()
        .route("/health", get(health))
        .route("/.well-known/oauth-protected-resource", get(oauth_protected_resource).options(cors_preflight))
        .route("/.well-known/oauth-protected-resource/mcp", get(oauth_protected_resource).options(cors_preflight))
        .route("/.well-known/oauth-authorization-server", get(oauth_authorization_server).options(cors_preflight))
        .route("/.well-known/openid-configuration", get(oauth_authorization_server).options(cors_preflight))
        .route("/oauth/register", post(oauth_register).options(cors_preflight))
        .route("/oauth/authorize", get(oauth_authorize_get).post(oauth_authorize_post).options(cors_preflight))
        .route("/oauth/token", post(oauth_token).options(cors_preflight))
        .route("/mcp", post(mcp_handler).options(cors_preflight))
        .route("/api/parse", post(api_parse).options(cors_preflight))
        .route("/api/search", post(api_search).options(cors_preflight))
        .route("/auth/status", get(auth_status))
        .route("/auth/cookie", post(auth_set_cookie))
        .route("/auth/qr", get(auth_qr_page))
        .route("/auth/qr/start", post(auth_qr_start))
        .route("/auth/qr/poll", post(auth_qr_poll))
        .route("/*path", options(cors_preflight))
        .layer(middleware::from_fn(cors_middleware))
        .with_state(state);

    let addr = format!("{}:{}", host, port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    info!("Goofish MCP & OAuth 2.1 server listening on http://{}", addr);
    axum::serve(listener, app).await?;
    Ok(())
}
