//! OAuth 2.1 Authorization Server for Goofish Streamable HTTP MCP.
//!
//! Implements the MCP Remote Authorization specification (2025-03-26 / 2025-06-18):
//!   - RFC 9728: OAuth Protected Resource Metadata (`/.well-known/oauth-protected-resource`)
//!   - RFC 8414: OAuth Authorization Server Metadata (`/.well-known/oauth-authorization-server`)
//!   - RFC 7591: Dynamic Client Registration (`POST /oauth/register`)
//!   - OAuth 2.1 Authorization Code + PKCE (`S256` / `plain`) + Refresh Token rotation
//!   - Optional pre-configured static Client ID / Client Secret for UI forms

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

pub const DEFAULT_ACCESS_TOKEN_TTL: u64 = 7 * 24 * 3600; // 7 days
pub const DEFAULT_REFRESH_TOKEN_TTL: u64 = 90 * 24 * 3600; // 90 days
pub const AUTH_CODE_TTL: u64 = 180; // 3 minutes
pub const DEFAULT_STATIC_CLIENT_ID: &str = "goofish-mcp";

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn safe_equal(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn random_hex(n_bytes: usize) -> String {
    let mut buf = vec![0u8; n_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

fn random_urlsafe(n_bytes: usize) -> String {
    let mut buf = vec![0u8; n_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

pub fn verify_pkce(code_verifier: &str, code_challenge: &str, method: &str) -> bool {
    if code_challenge.is_empty() {
        return true;
    }
    if code_verifier.is_empty() {
        return false;
    }
    match method.trim().to_ascii_uppercase().as_str() {
        "S256" => {
            let digest = Sha256::digest(code_verifier.as_bytes());
            let computed = URL_SAFE_NO_PAD.encode(digest);
            safe_equal(&computed, code_challenge)
        }
        "PLAIN" | "" => safe_equal(code_verifier, code_challenge),
        _ => false,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientRecord {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub client_id_issued_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret_expires_at: Option<u64>,
    #[serde(default, skip_serializing)]
    pub is_static: bool,
}

#[derive(Debug, Clone)]
struct AuthCodeRecord {
    client_id: String,
    redirect_uri: String,
    scope: String,
    code_challenge: String,
    code_challenge_method: String,
    #[allow(dead_code)]
    resource: String,
    expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TokenRecord {
    client_id: String,
    scope: String,
    issued_at: u64,
    expires_at: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedOAuthState {
    #[serde(default)]
    clients: HashMap<String, ClientRecord>,
    #[serde(default)]
    access_tokens: HashMap<String, TokenRecord>,
    #[serde(default)]
    refresh_tokens: HashMap<String, TokenRecord>,
}

#[derive(Debug, Default)]
struct InnerState {
    clients: HashMap<String, ClientRecord>,
    codes: HashMap<String, AuthCodeRecord>,
    access_tokens: HashMap<String, TokenRecord>,
    refresh_tokens: HashMap<String, TokenRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub refresh_token: String,
    pub scope: String,
}

pub struct OAuthStore {
    admin_secret: String,
    static_client_id: String,
    static_client_secret: String,
    access_token_ttl: u64,
    refresh_token_ttl: u64,
    state_file: Option<PathBuf>,
    inner: Mutex<InnerState>,
}

impl OAuthStore {
    pub fn new(
        admin_secret: String,
        static_client_id: Option<String>,
        static_client_secret: Option<String>,
        state_file: Option<PathBuf>,
    ) -> Self {
        let static_id = static_client_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_STATIC_CLIENT_ID.to_string());
        let static_sec = static_client_secret
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| admin_secret.clone());

        let store = Self {
            admin_secret,
            static_client_id: static_id,
            static_client_secret: static_sec,
            access_token_ttl: DEFAULT_ACCESS_TOKEN_TTL,
            refresh_token_ttl: DEFAULT_REFRESH_TOKEN_TTL,
            state_file,
            inner: Mutex::new(InnerState::default()),
        };
        store.load();
        store
    }

    fn load(&self) {
        let Some(path) = &self.state_file else {
            return;
        };
        if !path.exists() {
            return;
        }
        let Ok(raw) = fs::read_to_string(path) else {
            return;
        };
        let Ok(persisted) = serde_json::from_str::<PersistedOAuthState>(&raw) else {
            return;
        };
        let now = now_secs();
        let mut guard = self.inner.lock().unwrap();
        guard.clients = persisted.clients;
        guard.access_tokens = persisted
            .access_tokens
            .into_iter()
            .filter(|(_, v)| v.expires_at > now)
            .collect();
        guard.refresh_tokens = persisted
            .refresh_tokens
            .into_iter()
            .filter(|(_, v)| v.expires_at > now)
            .collect();
    }

    fn save_locked(&self, guard: &InnerState) {
        let Some(path) = &self.state_file else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let payload = PersistedOAuthState {
            clients: guard.clients.clone(),
            access_tokens: guard.access_tokens.clone(),
            refresh_tokens: guard.refresh_tokens.clone(),
        };
        let Ok(json_str) = serde_json::to_string_pretty(&payload) else {
            return;
        };
        let tmp = path.with_extension("json.tmp");
        if fs::write(&tmp, json_str).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
            }
            let _ = fs::rename(&tmp, path);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            }
        }
    }

    pub fn register_client(&self, req: &Value) -> Result<ClientRecord, String> {
        let redirect_uris = req
            .get("redirect_uris")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "redirect_uris must be a non-empty array".to_string())?;
        let clean_uris: Vec<String> = redirect_uris
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect();
        if clean_uris.is_empty() {
            return Err("redirect_uris must contain valid URIs".to_string());
        }

        let auth_method_raw = req
            .get("token_endpoint_auth_method")
            .and_then(|v| v.as_str())
            .unwrap_or("none")
            .trim();
        let auth_method = match auth_method_raw {
            "none" | "client_secret_post" | "client_secret_basic" => auth_method_raw.to_string(),
            _ => "none".to_string(),
        };

        let client_name = req
            .get("client_name")
            .and_then(|v| v.as_str())
            .unwrap_or("MCP Client")
            .chars()
            .take(128)
            .collect::<String>();

        let grant_types = req
            .get("grant_types")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect::<Vec<_>>()
            })
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec!["authorization_code".to_string(), "refresh_token".to_string()]);

        let response_types = req
            .get("response_types")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect::<Vec<_>>()
            })
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec!["code".to_string()]);

        let client_id = format!("mcp_{}", random_hex(12));
        let (client_secret, client_secret_expires_at) = if auth_method == "none" {
            (None, None)
        } else {
            (Some(format!("mcs_{}", random_hex(24))), Some(0))
        };

        let record = ClientRecord {
            client_id: client_id.clone(),
            client_name,
            redirect_uris: clean_uris,
            grant_types,
            response_types,
            token_endpoint_auth_method: auth_method,
            client_id_issued_at: now_secs(),
            client_secret,
            client_secret_expires_at,
            is_static: false,
        };

        let mut guard = self.inner.lock().unwrap();
        guard.clients.insert(client_id, record.clone());
        self.save_locked(&guard);
        Ok(record)
    }

    pub fn get_client(&self, client_id: &str) -> Option<ClientRecord> {
        if safe_equal(client_id, &self.static_client_id) {
            return Some(ClientRecord {
                client_id: self.static_client_id.clone(),
                client_name: "Pre-configured MCP Client".to_string(),
                redirect_uris: vec![],
                grant_types: vec!["authorization_code".to_string(), "refresh_token".to_string()],
                response_types: vec!["code".to_string()],
                token_endpoint_auth_method: "client_secret_post".to_string(),
                client_id_issued_at: 0,
                client_secret: Some(self.static_client_secret.clone()),
                client_secret_expires_at: Some(0),
                is_static: true,
            });
        }
        let guard = self.inner.lock().unwrap();
        guard.clients.get(client_id).cloned()
    }

    pub fn is_redirect_uri_allowed(&self, client: &ClientRecord, redirect_uri: &str) -> bool {
        if redirect_uri.is_empty() {
            return false;
        }
        let Ok(parsed) = Url::parse(redirect_uri) else {
            return false;
        };
        match parsed.scheme() {
            "https" => {}
            "http" => {
                let host = parsed.host_str().unwrap_or("");
                if !matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]") {
                    return false;
                }
            }
            _ => return false,
        }
        if client.is_static {
            return true;
        }
        client.redirect_uris.iter().any(|u| u == redirect_uri)
    }

    pub fn verify_admin_secret(&self, secret: &str) -> bool {
        let trimmed = secret.trim();
        !trimmed.is_empty() && safe_equal(trimmed, &self.admin_secret)
    }

    pub fn issue_code(
        &self,
        client_id: &str,
        redirect_uri: &str,
        scope: &str,
        code_challenge: &str,
        code_challenge_method: &str,
        resource: &str,
    ) -> String {
        let code = random_urlsafe(32);
        let now = now_secs();
        let mut guard = self.inner.lock().unwrap();
        guard.codes.retain(|_, v| v.expires_at > now);
        guard.codes.insert(
            code.clone(),
            AuthCodeRecord {
                client_id: client_id.to_string(),
                redirect_uri: redirect_uri.to_string(),
                scope: if scope.trim().is_empty() {
                    "mcp:tools".to_string()
                } else {
                    scope.trim().to_string()
                },
                code_challenge: code_challenge.to_string(),
                code_challenge_method: if code_challenge_method.trim().is_empty() {
                    "S256".to_string()
                } else {
                    code_challenge_method.trim().to_string()
                },
                resource: resource.to_string(),
                expires_at: now + AUTH_CODE_TTL,
            },
        );
        code
    }

    fn authenticate_client(
        &self,
        client_id: &str,
        client_secret: &str,
    ) -> Result<ClientRecord, &'static str> {
        if client_id.is_empty() {
            return Err("invalid_client");
        }
        let client = self.get_client(client_id).ok_or("invalid_client")?;
        if let Some(expected) = &client.client_secret {
            if !expected.is_empty() && !safe_equal(client_secret, expected) {
                return Err("invalid_client");
            }
        }
        Ok(client)
    }

    pub fn exchange_code(
        &self,
        code: &str,
        client_id: &str,
        client_secret: &str,
        redirect_uri: &str,
        code_verifier: &str,
    ) -> Result<TokenResponse, &'static str> {
        let _client = self.authenticate_client(client_id, client_secret)?;

        let rec = {
            let mut guard = self.inner.lock().unwrap();
            guard.codes.remove(code)
        }
        .ok_or("invalid_grant")?;

        if rec.expires_at < now_secs() {
            return Err("invalid_grant");
        }
        if !safe_equal(&rec.client_id, client_id) {
            return Err("invalid_grant");
        }
        if !redirect_uri.is_empty() && rec.redirect_uri != redirect_uri {
            return Err("invalid_grant");
        }
        if !verify_pkce(code_verifier, &rec.code_challenge, &rec.code_challenge_method) {
            return Err("invalid_grant");
        }

        Ok(self.mint_tokens(client_id, &rec.scope))
    }

    pub fn refresh(
        &self,
        refresh_token: &str,
        client_id: &str,
        client_secret: &str,
    ) -> Result<TokenResponse, &'static str> {
        let rec = {
            let guard = self.inner.lock().unwrap();
            guard.refresh_tokens.get(refresh_token).cloned()
        }
        .ok_or("invalid_grant")?;

        if rec.expires_at < now_secs() {
            return Err("invalid_grant");
        }
        let effective_cid = if client_id.is_empty() {
            rec.client_id.as_str()
        } else {
            client_id
        };
        if !safe_equal(effective_cid, &rec.client_id) {
            return Err("invalid_grant");
        }
        let _client = self.authenticate_client(effective_cid, client_secret)?;

        {
            let mut guard = self.inner.lock().unwrap();
            guard.refresh_tokens.remove(refresh_token);
        }
        Ok(self.mint_tokens(effective_cid, &rec.scope))
    }

    fn mint_tokens(&self, client_id: &str, scope: &str) -> TokenResponse {
        let now = now_secs();
        let access_tok = format!("gfo_{}", random_urlsafe(32));
        let refresh_tok = format!("gfr_{}", random_urlsafe(36));

        let mut guard = self.inner.lock().unwrap();
        guard.access_tokens.insert(
            access_tok.clone(),
            TokenRecord {
                client_id: client_id.to_string(),
                scope: scope.to_string(),
                issued_at: now,
                expires_at: now + self.access_token_ttl,
            },
        );
        guard.refresh_tokens.insert(
            refresh_tok.clone(),
            TokenRecord {
                client_id: client_id.to_string(),
                scope: scope.to_string(),
                issued_at: now,
                expires_at: now + self.refresh_token_ttl,
            },
        );
        self.save_locked(&guard);

        TokenResponse {
            access_token: access_tok,
            token_type: "Bearer".to_string(),
            expires_in: self.access_token_ttl,
            refresh_token: refresh_tok,
            scope: scope.to_string(),
        }
    }

    pub fn is_access_token_valid(&self, token: &str) -> bool {
        let mut guard = self.inner.lock().unwrap();
        let Some(rec) = guard.access_tokens.get(token) else {
            return false;
        };
        if rec.expires_at < now_secs() {
            guard.access_tokens.remove(token);
            self.save_locked(&guard);
            return false;
        }
        true
    }

    /// Return secret-free OAuth 2.1 lifecycle metadata for status & dashboard display.
    pub fn summary(&self) -> Value {
        let now = now_secs();
        let guard = self.inner.lock().unwrap();
        let active_access: Vec<&TokenRecord> = guard
            .access_tokens
            .values()
            .filter(|r| r.expires_at > now)
            .collect();
        let active_refresh: Vec<&TokenRecord> = guard
            .refresh_tokens
            .values()
            .filter(|r| r.expires_at > now)
            .collect();

        let fmt_ts = |ts: u64| {
            chrono::DateTime::<chrono::Utc>::from_timestamp(ts as i64, 0)
                .map(|dt| dt.to_rfc3339())
        };

        let latest_access = active_access.iter().max_by_key(|r| r.issued_at);
        let latest_refresh = active_refresh.iter().max_by_key(|r| r.issued_at);

        json!({
            "client_count": guard.clients.len(),
            "active_access_tokens": active_access.len(),
            "active_refresh_tokens": active_refresh.len(),
            "access_ttl_days": self.access_token_ttl / 86400,
            "refresh_ttl_days": self.refresh_token_ttl / 86400,
            "latest_access_issued_at": latest_access.and_then(|r| fmt_ts(r.issued_at)),
            "latest_access_expires_at": latest_access.and_then(|r| fmt_ts(r.expires_at)),
            "latest_refresh_issued_at": latest_refresh.and_then(|r| fmt_ts(r.issued_at)),
            "latest_refresh_expires_at": latest_refresh.and_then(|r| fmt_ts(r.expires_at)),
        })
    }
}

pub fn build_protected_resource_metadata(origin: &str) -> Value {
    let origin = origin.trim_end_matches('/');
    json!({
        "resource": format!("{}/mcp", origin),
        "authorization_servers": [origin],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp:tools"]
    })
}

pub fn build_authorization_server_metadata(origin: &str) -> Value {
    let origin = origin.trim_end_matches('/');
    json!({
        "issuer": origin,
        "authorization_endpoint": format!("{}/oauth/authorize", origin),
        "token_endpoint": format!("{}/oauth/token", origin),
        "registration_endpoint": format!("{}/oauth/register", origin),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256", "plain"],
        "token_endpoint_auth_methods_supported": [
            "none",
            "client_secret_post",
            "client_secret_basic"
        ],
        "scopes_supported": ["mcp:tools"]
    })
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

#[allow(clippy::too_many_arguments)]
pub fn render_authorize_html(
    origin: &str,
    client_name: &str,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    scope: &str,
    code_challenge: &str,
    code_challenge_method: &str,
    resource: &str,
    error_msg: Option<&str>,
) -> String {
    let origin = origin.trim_end_matches('/');
    let err_html = match error_msg {
        Some(msg) if !msg.is_empty() => format!(r#"<div class="err">{}</div>"#, html_escape(msg)),
        _ => String::new(),
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize MCP Access · goofish-mcp</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    display: flex; align-items: center; justify-content: center;
    min-height: 100vh; margin: 0; padding: 16px;
    background: #0f172a; color: #e2e8f0;
  }}
  .card {{
    width: 100%; max-width: 440px; padding: 28px; border-radius: 14px;
    background: #1e293b; border: 1px solid #334155;
    box-shadow: 0 20px 45px rgba(0,0,0,.35);
  }}
  h1 {{ font-size: 19px; margin: 0 0 6px; }}
  p.sub {{ font-size: 13px; color: #94a3b8; margin: 0 0 18px; line-height: 1.5; }}
  .meta {{
    background: #0f172a; border: 1px solid #334155; border-radius: 10px;
    padding: 12px 14px; font-size: 12.5px; margin-bottom: 18px; word-break: break-all;
  }}
  .meta div {{ margin: 4px 0; }}
  .meta span {{ color: #94a3b8; }}
  label {{ display: block; font-size: 13px; margin-bottom: 6px; color: #cbd5e1; }}
  input[type=password] {{
    width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px;
    border: 1px solid #475569; background: #0f172a; color: #f8fafc;
    font-size: 14px; margin-bottom: 14px;
  }}
  .err {{
    background: rgba(239,68,68,.15); border: 1px solid #ef4444; color: #fecaca;
    padding: 10px 12px; border-radius: 8px; font-size: 13px; margin-bottom: 14px;
  }}
  .actions {{ display: flex; gap: 10px; }}
  button {{
    flex: 1; padding: 10px 14px; border-radius: 8px; font-size: 14px;
    font-weight: 600; cursor: pointer; border: none;
  }}
  .approve {{ background: #2563eb; color: #fff; }}
  .approve:hover {{ background: #1d4ed8; }}
  .deny {{ background: #334155; color: #e2e8f0; }}
  .deny:hover {{ background: #475569; }}
</style>
</head>
<body>
  <div class="card">
    <h1>授权 MCP 客户端接入 / Authorize Goofish MCP</h1>
    <p class="sub">允许该 AI 客户端通过你的 Goofish MCP 搜索闲鱼商品与解析商品详情。<br>输入本机 <code>~/.local/share/goofish/token.txt</code> 中的 Token 以确认授权。</p>
    <div class="meta">
      <div><span>MCP Endpoint:</span> {origin}/mcp</div>
      <div><span>Client:</span> {client_name} ({client_id})</div>
      <div><span>Redirect:</span> {redirect_uri}</div>
    </div>
    {err_html}
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="client_id" value="{client_id}">
      <input type="hidden" name="redirect_uri" value="{redirect_uri}">
      <input type="hidden" name="state" value="{state}">
      <input type="hidden" name="scope" value="{scope}">
      <input type="hidden" name="code_challenge" value="{code_challenge}">
      <input type="hidden" name="code_challenge_method" value="{code_challenge_method}">
      <input type="hidden" name="resource" value="{resource}">
      <label for="token">GOOFISH_TOKEN</label>
      <input id="token" type="password" name="admin_secret" placeholder="输入 Goofish Bearer Token" autocomplete="off" autofocus>
      <div class="actions">
        <button class="deny" type="submit" name="decision" value="deny">拒绝 / Deny</button>
        <button class="approve" type="submit" name="decision" value="approve">授权 / Approve</button>
      </div>
    </form>
  </div>
</body>
</html>"#,
        origin = html_escape(origin),
        client_name = html_escape(client_name),
        client_id = html_escape(client_id),
        redirect_uri = html_escape(redirect_uri),
        state = html_escape(state),
        scope = html_escape(scope),
        code_challenge = html_escape(code_challenge),
        code_challenge_method = html_escape(code_challenge_method),
        resource = html_escape(resource),
        err_html = err_html,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pkce_s256_and_plain() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        assert!(verify_pkce(verifier, &challenge, "S256"));
        assert!(!verify_pkce("wrong-verifier", &challenge, "S256"));
        assert!(verify_pkce("abc123", "abc123", "plain"));
        assert!(!verify_pkce("abc123", "xyz", "plain"));
    }

    #[test]
    fn test_dcr_auth_code_pkce_and_refresh_flow() {
        let store = OAuthStore::new("super-secret-token".to_string(), None, None, None);
        let client = store
            .register_client(&json!({
                "client_name": "Gemini Web",
                "redirect_uris": ["https://gemini.google.com/oauth/callback"],
                "token_endpoint_auth_method": "none"
            }))
            .expect("register failed");

        assert!(client.client_id.starts_with("mcp_"));
        assert!(client.client_secret.is_none());
        assert!(store.is_redirect_uri_allowed(&client, "https://gemini.google.com/oauth/callback"));
        assert!(!store.is_redirect_uri_allowed(&client, "https://evil.example/cb"));

        let verifier = "test-pkce-verifier-0123456789abcdef";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

        let code = store.issue_code(
            &client.client_id,
            "https://gemini.google.com/oauth/callback",
            "mcp:tools",
            &challenge,
            "S256",
            "https://goofish.winstern.uk:2096/mcp",
        );

        // Wrong verifier must fail (and consumes code)
        let code2 = store.issue_code(
            &client.client_id,
            "https://gemini.google.com/oauth/callback",
            "mcp:tools",
            &challenge,
            "S256",
            "",
        );
        assert!(store
            .exchange_code(
                &code2,
                &client.client_id,
                "",
                "https://gemini.google.com/oauth/callback",
                "bad-verifier"
            )
            .is_err());

        // Valid exchange
        let tok = store
            .exchange_code(
                &code,
                &client.client_id,
                "",
                "https://gemini.google.com/oauth/callback",
                verifier,
            )
            .expect("exchange failed");
        assert!(tok.access_token.starts_with("gfo_"));
        assert!(tok.refresh_token.starts_with("gfr_"));
        assert!(store.is_access_token_valid(&tok.access_token));

        // Refresh rotates token
        let tok2 = store
            .refresh(&tok.refresh_token, &client.client_id, "")
            .expect("refresh failed");
        assert_ne!(tok2.access_token, tok.access_token);
        assert!(store.is_access_token_valid(&tok2.access_token));
        assert!(store
            .refresh(&tok.refresh_token, &client.client_id, "")
            .is_err());
    }
}
