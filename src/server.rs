use crate::auth_history;
use crate::im::{self, ChatListResponse, ChatMessagesResponse};
use crate::mtop::{MtopClient, MtopError, SearchQuery, SearchSort, SEARCH_LIMIT_DEFAULT, SEARCH_LIMIT_MAX};
use crate::oauth::{self, OAuthStore};
use crate::qr;
use crate::resolver;
use crate::schema::{
    self, NormalizedFavoritesResponse, NormalizedItem, NormalizedOrdersResponse,
    NormalizedSearchResponse, NormalizedSellerItemsResponse, NormalizedSellerProfile,
};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Json, Redirect, Response};
use axum::routing::{get, options, post};
use axum::Router;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_URL};
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use tracing::info;

const ADMIN_COOKIE_NAME: &str = "goofish_admin_session";
const ADMIN_COOKIE_TTL_SECS: i64 = 90 * 86400;
const QR_TICKET_TTL_SECS: i64 = 600;

#[derive(Clone)]
pub struct AppState {
    pub mtop: Arc<MtopClient>,
    pub bearer_token: String,
    pub public_url: String,
    pub oauth: Arc<OAuthStore>,
    pub qr_tickets: Arc<std::sync::Mutex<HashMap<String, i64>>>,
}

fn sign_admin_cookie(bearer_token: &str, issued_at: i64, expires_at: i64, nonce: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(
        format!(
            "goofish-admin-session:{}:{}:{}:{}",
            bearer_token, issued_at, expires_at, nonce
        )
        .as_bytes(),
    );
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{:02x}", b)).collect()
}

fn mint_admin_session_cookie(state: &AppState) -> HeaderValue {
    let now = chrono::Utc::now().timestamp();
    let expires_at = now + ADMIN_COOKIE_TTL_SECS;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = BASE64_URL.encode(nonce_bytes);
    let sig = sign_admin_cookie(&state.bearer_token, now, expires_at, &nonce);
    let val = format!("{}.{}.{}.{}", now, expires_at, nonce, sig);
    let secure = if state.public_url.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let cookie_str = format!(
        "{}={}; Path=/auth; Max-Age={}; HttpOnly; SameSite=Lax{}",
        ADMIN_COOKIE_NAME, val, ADMIN_COOKIE_TTL_SECS, secure
    );
    HeaderValue::from_str(&cookie_str)
        .unwrap_or_else(|_| HeaderValue::from_static("goofish_admin_session=; Path=/auth; Max-Age=0"))
}

fn has_valid_admin_cookie(headers: &HeaderMap, state: &AppState) -> bool {
    if state.bearer_token.is_empty() {
        return true;
    }
    let Some(raw_cookie) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let now = chrono::Utc::now().timestamp();
    for part in raw_cookie.split(';') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        if k.trim() != ADMIN_COOKIE_NAME {
            continue;
        }
        let segs: Vec<&str> = v.trim().split('.').collect();
        if segs.len() != 4 {
            continue;
        }
        let (Ok(issued_at), Ok(expires_at)) = (segs[0].parse::<i64>(), segs[1].parse::<i64>()) else {
            continue;
        };
        if expires_at <= now || issued_at > now + 300 {
            continue;
        }
        let expected = sign_admin_cookie(&state.bearer_token, issued_at, expires_at, segs[2]);
        if oauth::safe_equal(segs[3], &expected) {
            return true;
        }
    }
    false
}

pub fn issue_qr_magic_url(state: &AppState) -> String {
    let origin = state.public_url.trim_end_matches('/');
    let now = chrono::Utc::now().timestamp();
    let mut bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut bytes);
    let ticket = BASE64_URL.encode(bytes);
    if let Ok(mut guard) = state.qr_tickets.lock() {
        guard.retain(|_, exp| *exp > now);
        guard.insert(ticket.clone(), now + QR_TICKET_TTL_SECS);
    }
    // Pure path format (no '?' or '=') so desktop link wrappers/copy-paste cannot break it via %3F/%3D encoding
    format!("{}/auth/qr/t/{}", origin, ticket)
}

fn consume_qr_ticket(state: &AppState, ticket: &str) -> bool {
    let trimmed = ticket.trim();
    if trimmed.is_empty() {
        return false;
    }
    let now = chrono::Utc::now().timestamp();
    if let Ok(mut guard) = state.qr_tickets.lock() {
        guard.retain(|_, exp| *exp > now);
        if let Some(exp) = guard.remove(trimmed) {
            return exp > now;
        }
    }
    false
}

fn check_admin_auth(
    headers: &HeaderMap,
    query: Option<&HashMap<String, String>>,
    state: &AppState,
) -> bool {
    check_auth(headers, query, state) || has_valid_admin_cookie(headers, state)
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


#[derive(Deserialize)]
struct SellerProfileRequest {
    #[serde(default)]
    user_id: Option<String>,
    #[serde(default)]
    include_raw: bool,
}

#[derive(Deserialize)]
struct SellerItemsRequest {
    user_id: String,
    #[serde(default = "default_page")]
    page: u32,
    #[serde(default = "default_limit")]
    limit: u32,
    #[serde(default)]
    include_raw: bool,
}

#[derive(Deserialize)]
struct FavoritesRequest {
    #[serde(default = "default_favor_type")]
    favor_type: String,
    #[serde(default = "default_page")]
    page: u32,
    #[serde(default = "default_limit")]
    limit: u32,
    #[serde(default)]
    include_raw: bool,
}

fn default_favor_type() -> String {
    "DEFAULT".to_string()
}

#[derive(Deserialize)]
struct OrdersRequest {
    #[serde(default = "default_order_status")]
    order_status: String,
    #[serde(default = "default_page")]
    page: u32,
    #[serde(default)]
    include_raw: bool,
}

fn default_order_status() -> String {
    "ALL".to_string()
}

#[derive(Deserialize)]
struct ChatsListRequest {
    #[serde(default = "default_limit")]
    limit: u32,
    #[serde(default)]
    cursor: Option<i64>,
}

#[derive(Deserialize)]
struct ChatMessagesRequest {
    cid: String,
    #[serde(default = "default_limit")]
    limit: u32,
    #[serde(default)]
    cursor: Option<i64>,
}

pub async fn seller_profile_core(
    mtop: &MtopClient,
    user_id: Option<&str>,
    include_raw: bool,
) -> Result<NormalizedSellerProfile, (String, String)> {
    let raw = mtop.get_user_head(user_id).await.map_err(map_mtop_err)?;
    Ok(schema::normalize_seller_profile(user_id, &raw, include_raw))
}

pub async fn seller_items_core(
    mtop: &MtopClient,
    user_id: &str,
    page: u32,
    limit: u32,
    include_raw: bool,
) -> Result<NormalizedSellerItemsResponse, (String, String)> {
    if user_id.trim().is_empty() {
        return Err(("INVALID_ARGUMENT".to_string(), "user_id 不能为空".to_string()));
    }
    let lim = limit.clamp(1, SEARCH_LIMIT_MAX);
    let raw = mtop
        .get_user_items(user_id, page.max(1), lim)
        .await
        .map_err(map_mtop_err)?;
    Ok(schema::normalize_seller_items(user_id, page.max(1), lim, &raw, include_raw))
}

pub async fn favorites_core(
    mtop: &MtopClient,
    favor_type: &str,
    page: u32,
    limit: u32,
    include_raw: bool,
) -> Result<NormalizedFavoritesResponse, (String, String)> {
    let ftype = if favor_type.trim().is_empty() {
        "DEFAULT"
    } else {
        favor_type.trim()
    };
    let lim = limit.clamp(1, SEARCH_LIMIT_MAX);
    let raw = mtop
        .get_favor_item_list(page.max(1), lim, ftype)
        .await
        .map_err(map_mtop_err)?;
    Ok(schema::normalize_favorites(ftype, page.max(1), lim, &raw, include_raw))
}

pub async fn orders_core(
    mtop: &MtopClient,
    order_status: &str,
    page: u32,
    include_raw: bool,
) -> Result<NormalizedOrdersResponse, (String, String)> {
    let status = if order_status.trim().is_empty() {
        "ALL"
    } else {
        order_status.trim()
    };
    let raw = mtop
        .get_bought_list(page.max(1), status)
        .await
        .map_err(map_mtop_err)?;
    Ok(schema::normalize_orders(status, page.max(1), &raw, include_raw))
}

pub async fn chats_list_core(
    mtop: &MtopClient,
    limit: u32,
    cursor: Option<i64>,
) -> Result<ChatListResponse, (String, String)> {
    im::list_conversations(mtop, limit, cursor)
        .await
        .map_err(map_mtop_err)
}

pub async fn chat_messages_core(
    mtop: &MtopClient,
    cid: &str,
    limit: u32,
    cursor: Option<i64>,
) -> Result<ChatMessagesResponse, (String, String)> {
    if cid.trim().is_empty() {
        return Err(("INVALID_ARGUMENT".to_string(), "cid 不能为空".to_string()));
    }
    im::get_conversation_messages(mtop, cid, limit, cursor)
        .await
        .map_err(map_mtop_err)
}

fn rest_error_response(state: &AppState, code: String, msg: String) -> Response {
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

async fn api_seller_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SellerProfileRequest>,
) -> Response {
    if !check_auth(&headers, None, &state) {
        return unauthorized_response(&state);
    }
    match seller_profile_core(&state.mtop, req.user_id.as_deref(), req.include_raw).await {
        Ok(res) => (StatusCode::OK, Json(serde_json::to_value(res).unwrap())).into_response(),
        Err((c, m)) => rest_error_response(&state, c, m),
    }
}

async fn api_seller_items(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SellerItemsRequest>,
) -> Response {
    if !check_auth(&headers, None, &state) {
        return unauthorized_response(&state);
    }
    match seller_items_core(&state.mtop, &req.user_id, req.page, req.limit, req.include_raw).await {
        Ok(res) => (StatusCode::OK, Json(serde_json::to_value(res).unwrap())).into_response(),
        Err((c, m)) => rest_error_response(&state, c, m),
    }
}

async fn api_favorites(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<FavoritesRequest>,
) -> Response {
    if !check_auth(&headers, None, &state) {
        return unauthorized_response(&state);
    }
    match favorites_core(&state.mtop, &req.favor_type, req.page, req.limit, req.include_raw).await {
        Ok(res) => (StatusCode::OK, Json(serde_json::to_value(res).unwrap())).into_response(),
        Err((c, m)) => rest_error_response(&state, c, m),
    }
}

async fn api_orders(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<OrdersRequest>,
) -> Response {
    if !check_auth(&headers, None, &state) {
        return unauthorized_response(&state);
    }
    match orders_core(&state.mtop, &req.order_status, req.page, req.include_raw).await {
        Ok(res) => (StatusCode::OK, Json(serde_json::to_value(res).unwrap())).into_response(),
        Err((c, m)) => rest_error_response(&state, c, m),
    }
}

async fn api_chats_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ChatsListRequest>,
) -> Response {
    if !check_auth(&headers, None, &state) {
        return unauthorized_response(&state);
    }
    match chats_list_core(&state.mtop, req.limit, req.cursor).await {
        Ok(res) => (StatusCode::OK, Json(serde_json::to_value(res).unwrap())).into_response(),
        Err((c, m)) => rest_error_response(&state, c, m),
    }
}

async fn api_chat_messages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ChatMessagesRequest>,
) -> Response {
    if !check_auth(&headers, None, &state) {
        return unauthorized_response(&state);
    }
    match chat_messages_core(&state.mtop, &req.cid, req.limit, req.cursor).await {
        Ok(res) => (StatusCode::OK, Json(serde_json::to_value(res).unwrap())).into_response(),
        Err((c, m)) => rest_error_response(&state, c, m),
    }
}

async fn auth_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if !check_admin_auth(&headers, Some(&q), &state) {
        return unauthorized_response(&state);
    }
    let snap = state.mtop.cookies().snapshot().await;
    let live_ok = state.mtop.check_has_login().await.unwrap_or(false);
    let lifecycle = auth_history::summarize(10, snap.updated_at, Some(live_ok));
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
            "oauth": state.oauth.summary(),
            "current_session": lifecycle.current_session,
            "auth_qr_url": format!("{}/auth/qr", state.public_url.trim_end_matches('/')),
            "auth_qr_magic_url": issue_qr_magic_url(&state)
        })),
    )
        .into_response()
}

async fn auth_history_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if !check_admin_auth(&headers, Some(&q), &state) {
        return unauthorized_response(&state);
    }
    let limit = q
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(50)
        .clamp(1, 200);
    let snap = state.mtop.cookies().snapshot().await;
    let live_ok = state.mtop.check_has_login().await.unwrap_or(false);
    let lifecycle = auth_history::summarize(limit, snap.updated_at, Some(live_ok));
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
            "oauth": state.oauth.summary(),
            "lifecycle": lifecycle
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct AdminSessionRequest {
    token: String,
}

async fn auth_admin_session(
    State(state): State<AppState>,
    Json(req): Json<AdminSessionRequest>,
) -> Response {
    let trimmed = req.token.trim();
    let valid = state.bearer_token.is_empty()
        || oauth::safe_equal(trimmed, &state.bearer_token)
        || state.oauth.is_access_token_valid(trimmed);
    if !valid {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "Token 无效" })),
        )
            .into_response();
    }
    let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    resp.headers_mut()
        .append(header::SET_COOKIE, mint_admin_session_cookie(&state));
    resp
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
    if !check_admin_auth(&headers, Some(&q), &state) {
        return unauthorized_response(&state);
    }
    match state.mtop.cookies().replace_from_string(&req.cookie).await {
        Ok(count) => {
            auth_history::record(
                "login_cookie_import",
                "main_cookie",
                true,
                format!("Web 页面手动导入 {} 项 Cookie", count),
            );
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
    if !check_admin_auth(&headers, Some(&q), &state) {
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
    if !check_admin_auth(&headers, Some(&q), &state) {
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

async fn auth_qr_ticket_redirect(
    State(state): State<AppState>,
    Path(ticket): Path<String>,
) -> Response {
    if consume_qr_ticket(&state, &ticket) {
        let mut resp = Redirect::to("/auth/qr").into_response();
        resp.headers_mut()
            .append(header::SET_COOKIE, mint_admin_session_cookie(&state));
        return resp;
    }
    Redirect::to("/auth/qr").into_response()
}

/// Graceful fallback if a browser/client percent-encodes `/auth/qr?ticket=...` into `/auth/qr%3Fticket%3D...`
async fn auth_qr_encoded_fallback(
    State(state): State<AppState>,
    Path(segment): Path<String>,
) -> Response {
    if let Some(rest) = segment.strip_prefix("qr?ticket=") {
        let ticket = rest.split('&').next().unwrap_or(rest);
        if consume_qr_ticket(&state, ticket) {
            let mut resp = Redirect::to("/auth/qr").into_response();
            resp.headers_mut()
                .append(header::SET_COOKIE, mint_admin_session_cookie(&state));
            return resp;
        }
        return Redirect::to("/auth/qr").into_response();
    }
    (StatusCode::NOT_FOUND, "Not Found").into_response()
}

async fn auth_qr_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    // 1. One-time Magic Link (?ticket=...) -> set 90-day HttpOnly admin cookie & strip query
    if let Some(ticket) = q.get("ticket") {
        if consume_qr_ticket(&state, ticket) {
            let mut resp = Redirect::to("/auth/qr").into_response();
            resp.headers_mut()
                .append(header::SET_COOKIE, mint_admin_session_cookie(&state));
            return resp;
        }
    }

    // 2. Legacy ?token=... -> set 90-day HttpOnly admin cookie & strip token from URL bar
    if let Some(tok) = q.get("token") {
        let trimmed = tok.trim();
        if state.bearer_token.is_empty()
            || oauth::safe_equal(trimmed, &state.bearer_token)
            || state.oauth.is_access_token_valid(trimmed)
        {
            let mut resp = Redirect::to("/auth/qr").into_response();
            resp.headers_mut()
                .append(header::SET_COOKIE, mint_admin_session_cookie(&state));
            return resp;
        }
    }

    // 3. Check existing HttpOnly admin cookie or Bearer header
    if !check_admin_auth(&headers, None, &state) {
        let login_html = r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Goofish 控制台认证</title>
<style>
  body { font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; background:#f8fafc; color:#0f172a; margin:0; padding:32px 16px; display:flex; justify-content:center; }
  .card { background:#fff; border-radius:16px; box-shadow:0 6px 24px rgba(15,23,42,.08); max-width:420px; width:100%; padding:28px; }
  h1 { font-size:20px; margin:0 0 8px; }
  p { font-size:13px; color:#475569; line-height:1.6; margin:0 0 16px; }
  input { width:100%; box-sizing:border-box; padding:10px 12px; border:1px solid #cbd5e1; border-radius:10px; font-size:14px; margin-bottom:12px; }
  button { width:100%; background:#0f172a; color:#fff; border:none; border-radius:10px; padding:11px; font-size:14px; cursor:pointer; }
  button:hover { opacity:.92; }
  .tip { margin-top:14px; font-size:12px; color:#64748b; background:#f1f5f9; padding:10px 12px; border-radius:10px; }
  #err { color:#dc2626; font-size:13px; margin-top:10px; }
</style>
</head>
<body>
<div class="card">
  <h1>Goofish 登录态控制台</h1>
  <p>首次访问需验证一次权限，验证后浏览器会自动保存 90 天安全登录态（HttpOnly Cookie），以后直接点书签免密进入。</p>
  <input id="tok" type="password" placeholder="粘贴 ~/.local/share/goofish/token.txt 内容" />
  <button onclick="doLogin()">验证并记住本浏览器</button>
  <div id="err"></div>
  <div class="tip">更省事的方式：在 Gemini 对话中调用 <code>goofish_auth_status</code>，直接点击返回的 <b>10 分钟一次性免密链接</b>，无需手动找 Token。</div>
</div>
<script>
async function doLogin() {
  const token = document.getElementById("tok").value.trim();
  if (!token) return;
  const r = await fetch("/auth/session", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token })
  });
  if (r.ok) { location.reload(); }
  else { document.getElementById("err").textContent = "Token 无效，请检查后重试"; }
}
document.getElementById("tok").addEventListener("keydown", e => { if (e.key === "Enter") doLogin(); });
</script>
</body>
</html>"#;
        return (StatusCode::UNAUTHORIZED, Html(login_html.to_string())).into_response();
    }

    let html = r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Goofish 登录态与生命周期控制台</title>
<style>
  :root { --bg:#f8fafc; --card:#ffffff; --text:#0f172a; --muted:#64748b; --border:#e2e8f0; --ok:#16a34a; --ok-bg:#dcfce7; --warn:#d97706; --warn-bg:#fef3c7; --err:#dc2626; --err-bg:#fee2e2; --info:#2563eb; --info-bg:#dbeafe; }
  * { box-sizing:border-box; }
  body { font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); margin:0; padding:24px 16px 48px; }
  .wrap { max-width:980px; margin:0 auto; }
  .topbar { display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:12px; margin-bottom:20px; }
  .topbar h1 { font-size:22px; margin:0; }
  .topbar .actions { display:flex; align-items:center; gap:10px; }
  .badge { display:inline-flex; align-items:center; gap:6px; font-size:12px; font-weight:600; padding:4px 10px; border-radius:999px; }
  .badge.ok { background:var(--ok-bg); color:var(--ok); }
  .badge.err { background:var(--err-bg); color:var(--err); }
  .badge.warn { background:var(--warn-bg); color:var(--warn); }
  .badge.info { background:var(--info-bg); color:var(--info); }
  button { background:#0f172a; color:#fff; border:none; border-radius:10px; padding:9px 14px; cursor:pointer; font-size:13px; font-weight:500; }
  button.secondary { background:#e2e8f0; color:#0f172a; }
  button:hover { opacity:.9; }
  .grid4 { display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:14px; margin-bottom:20px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:18px; box-shadow:0 2px 10px rgba(15,23,42,.04); }
  .card h2 { font-size:15px; margin:0 0 12px; display:flex; align-items:center; justify-content:space-between; }
  .layer-title { font-size:12px; font-weight:600; color:var(--muted); text-transform:uppercase; letter-spacing:.3px; margin-bottom:6px; display:flex; justify-content:space-between; align-items:center; }
  .layer-val { font-size:18px; font-weight:700; margin-bottom:6px; }
  .layer-meta { font-size:12px; color:var(--muted); line-height:1.55; }
  .main-grid { display:grid; grid-template-columns:340px 1fr; gap:16px; margin-bottom:20px; }
  @media (max-width: 820px) { .main-grid { grid-template-columns:1fr; } }
  .qr-wrap { text-align:center; }
  #qrbox { display:inline-flex; align-items:center; justify-content:center; width:232px; height:232px; border:1px solid var(--border); border-radius:12px; background:#fff; margin:8px 0 12px; }
  #status { font-size:13px; padding:9px 12px; border-radius:10px; background:#f1f5f9; margin-bottom:12px; }
  details { text-align:left; margin-top:14px; border-top:1px solid var(--border); padding-top:12px; }
  textarea { width:100%; min-height:76px; margin:8px 0; padding:8px; border:1px solid #cbd5e1; border-radius:8px; font-family:monospace; font-size:12px; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:9px 10px; border-bottom:1px solid var(--border); }
  th { font-size:12px; color:var(--muted); font-weight:600; background:#f8fafc; }
  .timeline { display:flex; flex-direction:column; gap:8px; max-height:420px; overflow-y:auto; }
  .ev { display:flex; align-items:flex-start; gap:10px; padding:9px 12px; border:1px solid var(--border); border-radius:10px; font-size:13px; }
  .ev-ts { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; color:var(--muted); white-space:nowrap; min-width:136px; }
  .ev-body { flex:1; }
  .empty { color:var(--muted); font-size:13px; padding:12px 0; text-align:center; }
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <h1>Goofish 登录态与 Token 生命周期控制台</h1>
    <div class="actions">
      <span id="topBadge" class="badge info">检测中...</span>
      <button class="secondary" onclick="loadDashboard()">刷新状态</button>
    </div>
  </div>

  <div class="grid4">
    <div class="card">
      <div class="layer-title"><span>① 闲鱼主登录态</span><span id="l1Badge" class="badge info">--</span></div>
      <div class="layer-val" id="l1Val">--</div>
      <div class="layer-meta" id="l1Meta">加载中...</div>
    </div>
    <div class="card">
      <div class="layer-title"><span>② MTOP 签名 (_m_h5_tk)</span><span id="l2Badge" class="badge info">--</span></div>
      <div class="layer-val" id="l2Val">--</div>
      <div class="layer-meta" id="l2Meta">约 2 小时自动静默续期</div>
    </div>
    <div class="card">
      <div class="layer-title"><span>③ 私聊 IM 临时令牌</span><span class="badge info">按需签发</span></div>
      <div class="layer-val" id="l3Val">--</div>
      <div class="layer-meta" id="l3Meta">短连接现拿现用，不落盘</div>
    </div>
    <div class="card">
      <div class="layer-title"><span>④ MCP OAuth 2.1</span><span id="l4Badge" class="badge ok">持久有效</span></div>
      <div class="layer-val" id="l4Val">--</div>
      <div class="layer-meta" id="l4Meta">独立于闲鱼 Cookie</div>
    </div>
  </div>

  <div class="main-grid">
    <div class="card qr-wrap">
      <h2><span>扫码登录 / 更新 Cookie</span></h2>
      <div id="qrbox">点击下方生成二维码</div>
      <div id="status">若当前登录态有效，无需重复扫码</div>
      <button onclick="startQr()">生成 / 刷新二维码</button>
      <details>
        <summary style="cursor:pointer;font-size:13px;color:#475569;">兜底：手动粘贴浏览器 Cookie</summary>
        <textarea id="cookieInput" placeholder="粘贴 goofish.com 的完整 Cookie 字符串..."></textarea>
        <button onclick="submitCookie()">保存 Cookie</button>
        <div id="cookieMsg" style="font-size:12px;margin-top:8px;color:#475569;"></div>
      </details>
    </div>

    <div class="card">
      <h2><span>历次登录会话汇总</span><span id="sessCount" style="font-size:12px;color:#64748b;font-weight:400;"></span></h2>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>#</th>
              <th>来源 / 状态</th>
              <th>生效起点</th>
              <th>结束 / 失效时间</th>
              <th>存活</th>
              <th>保活 / 令牌续期</th>
            </tr>
          </thead>
          <tbody id="sessionsBody">
            <tr><td colspan="6" class="empty">加载中...</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>

  <div class="card">
    <h2><span>全生命周期事件时间线</span><span id="evCount" style="font-size:12px;color:#64748b;font-weight:400;"></span></h2>
    <div class="timeline" id="timeline">
      <div class="empty">加载中...</div>
    </div>
  </div>
</div>

<script>
const FETCH_OPTS = { credentials: "same-origin" };
let timer = null;

function fmtTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso;
  const pad = n => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function fmtHours(h) {
  if (h == null) return "—";
  if (h < 1) return `${Math.round(h * 60)} 分钟`;
  if (h < 48) return `${h.toFixed(1)} 小时`;
  return `${(h / 24).toFixed(1)} 天`;
}

function kindMeta(kind) {
  const map = {
    login_qr: ["扫码登录", "ok"],
    login_cookie_import: ["导入Cookie", "ok"],
    keepalive_ok: ["保活成功", "ok"],
    keepalive_fail: ["保活失败", "warn"],
    m_h5_tk_refresh: ["_m_h5_tk续期", "info"],
    im_token_issued: ["IM临时令牌", "info"],
    session_expired: ["会话失效", "err"],
    captcha_triggered: ["触发风控", "err"],
  };
  return map[kind] || [kind, "info"];
}

function statusBadge(st) {
  if (st === "active") return '<span class="badge ok">有效中</span>';
  if (st === "expired") return '<span class="badge err">已失效</span>';
  if (st === "replaced") return '<span class="badge warn">已替换</span>';
  return '<span class="badge info">未知</span>';
}

async function loadDashboard() {
  const r = await fetch("/auth/history?limit=60", FETCH_OPTS);
  if (r.status === 401) { location.reload(); return; }
  const d = await r.json();

  const topBadge = document.getElementById("topBadge");
  topBadge.className = "badge " + (d.logged_in ? "ok" : "err");
  topBadge.textContent = d.logged_in ? "闲鱼登录态有效" : "闲鱼登录态已失效，请扫码";

  const cur = d.lifecycle && d.lifecycle.current_session;

  // Layer 1: Main Cookie
  const l1b = document.getElementById("l1Badge");
  l1b.className = "badge " + (d.logged_in ? "ok" : "err");
  l1b.textContent = d.logged_in ? "在线" : "需重登";
  document.getElementById("l1Val").textContent = cur ? ("已存活 " + fmtHours(cur.lived_hours)) : (d.logged_in ? "有效" : "未登录");
  document.getElementById("l1Meta").innerHTML =
    `生效起点：${fmtTime(cur ? cur.started_at : d.updated_at)}<br/>` +
    `最近保活：${fmtTime(d.last_keepalive_at)}（成功 ${cur ? cur.keepalive_ok_count : 0} 次）<br/>` +
    `最近活跃：${fmtTime(d.last_active_at)}`;

  // Layer 2: _m_h5_tk
  const l2b = document.getElementById("l2Badge");
  l2b.className = "badge " + (d.has_m_h5_tk ? "ok" : "warn");
  l2b.textContent = d.has_m_h5_tk ? "就绪" : "待刷新";
  document.getElementById("l2Val").textContent = `续期 ${cur ? cur.m_h5_tk_refresh_count : 0} 次`;
  document.getElementById("l2Meta").innerHTML =
    `最近刷新：${fmtTime(cur ? cur.last_m_h5_tk_at : d.updated_at)}<br/>` +
    `Cookie 项数：${d.cookie_count} 项（遇过期自动静默续期）`;

  // Layer 3: IM Token
  document.getElementById("l3Val").textContent = `签发 ${cur ? cur.im_token_count : 0} 次`;
  document.getElementById("l3Meta").innerHTML =
    `最近签发：${fmtTime(cur ? cur.last_im_token_at : null)}<br/>` +
    `单次短连接用完即弃，不落盘`;

  // Layer 4: OAuth 2.1
  const oa = d.oauth || {};
  document.getElementById("l4Val").textContent = `${oa.active_refresh_tokens || 0} 个长效会话`;
  document.getElementById("l4Meta").innerHTML =
    `Access 到期：${fmtTime(oa.latest_access_expires_at)}<br/>` +
    `Refresh 到期：${fmtTime(oa.latest_refresh_expires_at)}<br/>` +
    `已注册客户端：${oa.client_count || 0}`;

  // Sessions Table
  const allSessions = [];
  if (cur) allSessions.push(cur);
  if (d.lifecycle && Array.isArray(d.lifecycle.past_sessions)) {
    allSessions.push(...d.lifecycle.past_sessions);
  }
  document.getElementById("sessCount").textContent = `共 ${allSessions.length} 次会话记录`;
  const tbody = document.getElementById("sessionsBody");
  if (allSessions.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty">暂无历史会话记录</td></tr>';
  } else {
    tbody.innerHTML = allSessions.map(s => `
      <tr>
        <td>#${s.session_index}</td>
        <td>${s.source} ${statusBadge(s.status)}</td>
        <td>${fmtTime(s.started_at)}</td>
        <td>${s.ended_at ? fmtTime(s.ended_at) : "进行中"}${s.end_reason ? `<div style="font-size:11px;color:#64748b;">${s.end_reason}</div>` : ""}</td>
        <td>${fmtHours(s.lived_hours)}</td>
        <td>保活 ${s.keepalive_ok_count} / 令牌 ${s.m_h5_tk_refresh_count}</td>
      </tr>
    `).join("");
  }

  // Timeline
  const evs = (d.lifecycle && d.lifecycle.recent_events) || [];
  document.getElementById("evCount").textContent = `最近 ${evs.length} 条（累计 ${d.lifecycle ? d.lifecycle.total_events : 0} 条）`;
  const tl = document.getElementById("timeline");
  if (evs.length === 0) {
    tl.innerHTML = '<div class="empty">暂无事件记录（后续扫码、保活、_m_h5_tk 刷新、IM 令牌签发和失效都会自动记录在这里）</div>';
  } else {
    tl.innerHTML = evs.map(e => {
      const [label, cls] = kindMeta(e.kind);
      return `<div class="ev">
        <div class="ev-ts">${fmtTime(e.ts)}</div>
        <span class="badge ${cls}">${label}</span>
        <div class="ev-body">${e.detail}</div>
      </div>`;
    }).join("");
  }

  // Auto-generate QR only if currently logged out
  if (!d.logged_in && document.getElementById("qrbox").textContent.includes("点击下方")) {
    startQr();
  }
}

async function startQr() {
  if (timer) { clearInterval(timer); timer = null; }
  document.getElementById("status").textContent = "正在生成二维码...";
  const r = await fetch("/auth/qr/start", { method: "POST", credentials: "same-origin" });
  const d = await r.json();
  if (!r.ok) {
    document.getElementById("status").textContent = "生成失败: " + (d.message || r.status);
    return;
  }
  document.getElementById("qrbox").innerHTML = d.svg;
  document.getElementById("status").textContent = "请用手机闲鱼 App 扫码...";
  timer = setInterval(async () => {
    const pr = await fetch("/auth/qr/poll", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ t: d.t, ck: d.ck })
    });
    const pd = await pr.json();
    document.getElementById("status").textContent = pd.message || pd.status;
    if (pd.logged_in) {
      clearInterval(timer); timer = null;
      loadDashboard();
    } else if (pd.status === "EXPIRED" || pd.status === "CANCELED") {
      clearInterval(timer); timer = null;
    }
  }, 2000);
}

async function submitCookie() {
  const c = document.getElementById("cookieInput").value.trim();
  if (!c) return;
  const r = await fetch("/auth/cookie", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ cookie: c })
  });
  const d = await r.json();
  document.getElementById("cookieMsg").textContent = d.ok
    ? ("已保存 " + d.cookie_count + " 项 Cookie，登录校验: " + (d.logged_in ? "有效" : "未通过"))
    : ("保存失败: " + d.error);
  if (d.ok) loadDashboard();
}

loadDashboard();
</script>
</body>
</html>"#;
    (StatusCode::OK, Html(html.to_string())).into_response()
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

fn format_mcp_tool_error(code: &str, msg: &str, state: &AppState) -> Value {
    let magic_url = match code {
        "AUTH_REQUIRED" | "CAPTCHA_REQUIRED" => Some(issue_qr_magic_url(state)),
        _ => None,
    };
    let hint = match code {
        "AUTH_REQUIRED" | "CAPTCHA_REQUIRED" => format!(
            "\n请不要循环重试，请向用户提供以下任一方式重新登录或更新 Cookie：\n1) 点击 10 分钟一次性免密链接直接扫码/粘贴 Cookie（无需手动找 MCP Token，首次打开会自动记住本浏览器 90 天）：{}\n2) 或在本机 WSL 终端直接执行：`goofish auth qr`",
            magic_url.as_deref().unwrap_or("")
        ),
        "RATE_LIMITED" => "\n已触发闲鱼限流熔断，请暂停请求并稍后再试。".to_string(),
        _ => String::new(),
    };
    let mut sc = json!({
        "error": code,
        "message": msg
    });
    if let Some(url) = magic_url {
        sc["auth_qr_magic_url"] = json!(url);
        sc["cli_login_command"] = json!("goofish auth qr");
    }
    json!({
        "content": [{
            "type": "text",
            "text": format!("[{}] {}{}", code, msg, hint)
        }],
        "structuredContent": sc,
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
            },
            "instructions": "闲鱼（Goofish）只读选品与私聊查看 MCP 服务。若任意工具返回 AUTH_REQUIRED、CAPTCHA_REQUIRED 或 goofish_auth_status 显示 logged_in=false：严禁循环重试，请直接向用户提供返回的 10 分钟一次性免密链接（auth_qr_magic_url，无需找 Token）或提示用户在本机 WSL 终端执行 `goofish auth qr` 完成扫码登录。"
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
                        "description": "检查闲鱼登录态、4 层 Token 生命周期摘要与保活状态；若未登录（logged_in=false），会返回 10 分钟一次性免密扫码链接（auth_qr_magic_url，无需找 Token）及本机 WSL 扫码命令（goofish auth qr），请直接提供给用户完成登录。",
                        "inputSchema": {
                            "type": "object",
                            "properties": {}
                        }
                    },
                    {
                        "name": "get_xianyu_seller_profile",
                        "description": "查询指定卖家（或本人）的闲鱼主页画像：昵称、IP归属地、个人简介、粉丝/关注数、在售宝贝数、评价数、芝麻信用/认证标签及鱼小铺好评率。用于辨别个人闲置与专业商家。",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "user_id": {
                                    "type": "string",
                                    "description": "卖家数字 userId（留空则查询当前登录账号本人）"
                                },
                                "include_raw": {
                                    "type": "boolean",
                                    "default": false
                                }
                            }
                        }
                    },
                    {
                        "name": "list_xianyu_seller_items",
                        "description": "列出指定卖家的在售商品列表（精简结构，单次上限 30 条），用于判断卖家是否批量铺货、是否二道贩子或查看其其他闲置。",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "user_id": {
                                    "type": "string",
                                    "description": "卖家数字 userId（必填，可从 parse_xianyu_item 的 seller.seller_id 获取）"
                                },
                                "page": {
                                    "type": "integer",
                                    "minimum": 1,
                                    "default": 1
                                },
                                "limit": {
                                    "type": "integer",
                                    "minimum": 1,
                                    "maximum": 30,
                                    "default": 20
                                },
                                "include_raw": {
                                    "type": "boolean",
                                    "default": false
                                }
                            },
                            "required": ["user_id"]
                        }
                    },
                    {
                        "name": "list_my_favorites",
                        "description": "获取当前账号在闲鱼收藏/关注的宝贝列表（支持筛选全部 DEFAULT、降价宝贝 REDUCE、有效 VALID、失效 INVALID），方便横向比价与降价追踪。",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "favor_type": {
                                    "type": "string",
                                    "enum": ["DEFAULT", "REDUCE", "VALID", "INVALID"],
                                    "default": "DEFAULT",
                                    "description": "收藏筛选类型：DEFAULT(全部)、REDUCE(降价宝贝)、VALID(有效)、INVALID(失效)"
                                },
                                "page": {
                                    "type": "integer",
                                    "minimum": 1,
                                    "default": 1
                                },
                                "limit": {
                                    "type": "integer",
                                    "minimum": 1,
                                    "maximum": 30,
                                    "default": 20
                                },
                                "include_raw": {
                                    "type": "boolean",
                                    "default": false
                                }
                            }
                        }
                    },
                    {
                        "name": "list_my_orders",
                        "description": "获取当前账号在闲鱼买到的订单列表，支持按状态筛选（ALL/NOT_PAY/NOT_SHIP/SHIPPED/NOT_RATE/REFUND）。",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "order_status": {
                                    "type": "string",
                                    "enum": ["ALL", "NOT_PAY", "NOT_SHIP", "SHIPPED", "NOT_RATE", "REFUND"],
                                    "default": "ALL",
                                    "description": "订单状态筛选"
                                },
                                "page": {
                                    "type": "integer",
                                    "minimum": 1,
                                    "default": 1
                                },
                                "include_raw": {
                                    "type": "boolean",
                                    "default": false
                                }
                            }
                        }
                    },
                    {
                        "name": "list_xianyu_chats",
                        "description": "【只读】获取闲鱼私聊最近会话列表（包含 cid、对方昵称与 userId、关联商品 ID/标题、最新消息摘要、未读数与时间）。仅按需短连接读取，不发送任何消息。",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "limit": {
                                    "type": "integer",
                                    "minimum": 1,
                                    "maximum": 30,
                                    "default": 20,
                                    "description": "返回会话数（默认 20，上限 30）"
                                },
                                "cursor": {
                                    "type": "integer",
                                    "description": "可选分页游标（上一次返回的 next_cursor）"
                                }
                            }
                        }
                    },
                    {
                        "name": "get_xianyu_chat_messages",
                        "description": "【只读】按会话 ID (cid) 拉取与卖家的历史私聊消息（按时间正序返回，包含发送方、文本内容、图片 URL 及卡片摘要），用于复盘沟通细节、核对成色承诺或起草议价回复。",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "cid": {
                                    "type": "string",
                                    "description": "会话 ID（从 list_xianyu_chats 返回的 cid 获取）"
                                },
                                "limit": {
                                    "type": "integer",
                                    "minimum": 1,
                                    "maximum": 50,
                                    "default": 20,
                                    "description": "拉取最近消息条数（默认 20，上限 50）"
                                },
                                "cursor": {
                                    "type": "integer",
                                    "description": "可选翻页游标（上一次返回的 next_cursor）"
                                }
                            },
                            "required": ["cid"]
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
                            &state,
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
                                    Ok(format_mcp_tool_error(&code, &msg, &state))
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
                            Ok(format_mcp_tool_error(&code, &msg, &state))
                        }
                    }
                }
                "goofish_auth_status" => {
                    let snap = state.mtop.cookies().snapshot().await;
                    let live_ok = state.mtop.check_has_login().await.unwrap_or(false);
                    let lifecycle = auth_history::summarize(10, snap.updated_at, Some(live_ok));
                    let payload = json!({
                        "logged_in": live_ok,
                        "cookie_count": snap.cookies.len(),
                        "has_m_h5_tk": state.mtop.cookies().m_h5_tk_token().await.is_some(),
                        "updated_at": snap.updated_at,
                        "last_active_at": snap.last_active_at,
                        "last_keepalive_at": snap.last_keepalive_at,
                        "last_keepalive_ok": snap.last_keepalive_ok,
                        "last_error": snap.last_error,
                        "oauth": state.oauth.summary(),
                        "current_session": lifecycle.current_session,
                        "recent_events": lifecycle.recent_events,
                        "auth_qr_url": format!("{}/auth/qr", state.public_url.trim_end_matches('/')),
                        "auth_qr_magic_url": issue_qr_magic_url(&state),
                        "cli_login_command": "goofish auth qr"
                    });
                    Ok(json!({
                        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&payload).unwrap() }],
                        "structuredContent": payload,
                        "isError": false
                    }))
                }
                "get_xianyu_seller_profile" => {
                    let user_id = args.get("user_id").and_then(|v| v.as_str());
                    let include_raw = args.get("include_raw").and_then(|v| v.as_bool()).unwrap_or(false);
                    match seller_profile_core(&state.mtop, user_id, include_raw).await {
                        Ok(res) => {
                            let val = serde_json::to_value(&res).unwrap();
                            Ok(json!({
                                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&val).unwrap() }],
                                "structuredContent": val,
                                "isError": false
                            }))
                        }
                        Err((c, m)) => Ok(format_mcp_tool_error(&c, &m, &state)),
                    }
                }
                "list_xianyu_seller_items" => {
                    let user_id = args.get("user_id").and_then(|v| v.as_str()).unwrap_or("");
                    let page = args.get("page").and_then(|v| v.as_u64()).map(|n| n as u32).unwrap_or(1);
                    let limit = args.get("limit").and_then(|v| v.as_u64()).map(|n| n as u32).unwrap_or(SEARCH_LIMIT_DEFAULT);
                    let include_raw = args.get("include_raw").and_then(|v| v.as_bool()).unwrap_or(false);
                    match seller_items_core(&state.mtop, user_id, page, limit, include_raw).await {
                        Ok(res) => {
                            let val = serde_json::to_value(&res).unwrap();
                            Ok(json!({
                                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&val).unwrap() }],
                                "structuredContent": val,
                                "isError": false
                            }))
                        }
                        Err((c, m)) => Ok(format_mcp_tool_error(&c, &m, &state)),
                    }
                }
                "list_my_favorites" => {
                    let favor_type = args.get("favor_type").and_then(|v| v.as_str()).unwrap_or("DEFAULT");
                    let page = args.get("page").and_then(|v| v.as_u64()).map(|n| n as u32).unwrap_or(1);
                    let limit = args.get("limit").and_then(|v| v.as_u64()).map(|n| n as u32).unwrap_or(SEARCH_LIMIT_DEFAULT);
                    let include_raw = args.get("include_raw").and_then(|v| v.as_bool()).unwrap_or(false);
                    match favorites_core(&state.mtop, favor_type, page, limit, include_raw).await {
                        Ok(res) => {
                            let val = serde_json::to_value(&res).unwrap();
                            Ok(json!({
                                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&val).unwrap() }],
                                "structuredContent": val,
                                "isError": false
                            }))
                        }
                        Err((c, m)) => Ok(format_mcp_tool_error(&c, &m, &state)),
                    }
                }
                "list_my_orders" => {
                    let order_status = args.get("order_status").and_then(|v| v.as_str()).unwrap_or("ALL");
                    let page = args.get("page").and_then(|v| v.as_u64()).map(|n| n as u32).unwrap_or(1);
                    let include_raw = args.get("include_raw").and_then(|v| v.as_bool()).unwrap_or(false);
                    match orders_core(&state.mtop, order_status, page, include_raw).await {
                        Ok(res) => {
                            let val = serde_json::to_value(&res).unwrap();
                            Ok(json!({
                                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&val).unwrap() }],
                                "structuredContent": val,
                                "isError": false
                            }))
                        }
                        Err((c, m)) => Ok(format_mcp_tool_error(&c, &m, &state)),
                    }
                }
                "list_xianyu_chats" => {
                    let limit = args.get("limit").and_then(|v| v.as_u64()).map(|n| n as u32).unwrap_or(20);
                    let cursor = args.get("cursor").and_then(|v| v.as_i64());
                    match chats_list_core(&state.mtop, limit, cursor).await {
                        Ok(res) => {
                            let val = serde_json::to_value(&res).unwrap();
                            Ok(json!({
                                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&val).unwrap() }],
                                "structuredContent": val,
                                "isError": false
                            }))
                        }
                        Err((c, m)) => Ok(format_mcp_tool_error(&c, &m, &state)),
                    }
                }
                "get_xianyu_chat_messages" => {
                    let cid = args.get("cid").and_then(|v| v.as_str()).unwrap_or("");
                    let limit = args.get("limit").and_then(|v| v.as_u64()).map(|n| n as u32).unwrap_or(20);
                    let cursor = args.get("cursor").and_then(|v| v.as_i64());
                    match chat_messages_core(&state.mtop, cid, limit, cursor).await {
                        Ok(res) => {
                            let val = serde_json::to_value(&res).unwrap();
                            Ok(json!({
                                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&val).unwrap() }],
                                "structuredContent": val,
                                "isError": false
                            }))
                        }
                        Err((c, m)) => Ok(format_mcp_tool_error(&c, &m, &state)),
                    }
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
        .route("/api/seller/profile", post(api_seller_profile).options(cors_preflight))
        .route("/api/seller/items", post(api_seller_items).options(cors_preflight))
        .route("/api/favorites", post(api_favorites).options(cors_preflight))
        .route("/api/orders", post(api_orders).options(cors_preflight))
        .route("/api/chats", post(api_chats_list).options(cors_preflight))
        .route("/api/chats/messages", post(api_chat_messages).options(cors_preflight))
        .route("/auth/status", get(auth_status))
        .route("/auth/history", get(auth_history_handler))
        .route("/auth/session", post(auth_admin_session))
        .route("/auth/cookie", post(auth_set_cookie))
        .route("/auth/qr", get(auth_qr_page))
        .route("/auth/qr/t/:ticket", get(auth_qr_ticket_redirect))
        .route("/auth/qr/start", post(auth_qr_start))
        .route("/auth/qr/poll", post(auth_qr_poll))
        .route("/auth/:encoded_qr", get(auth_qr_encoded_fallback))
        .route("/*path", options(cors_preflight))
        .layer(middleware::from_fn(cors_middleware))
        .with_state(state);

    let addr = format!("{}:{}", host, port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    info!("Goofish MCP & OAuth 2.1 server listening on http://{}", addr);
    axum::serve(listener, app).await?;
    Ok(())
}
