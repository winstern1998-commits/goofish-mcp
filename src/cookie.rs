use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use tokio::sync::RwLock;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CookieState {
    pub cookies: BTreeMap<String, String>,
    pub updated_at: Option<DateTime<Utc>>,
    pub last_active_at: Option<DateTime<Utc>>,
    pub last_keepalive_at: Option<DateTime<Utc>>,
    pub last_keepalive_ok: Option<bool>,
    pub last_error: Option<String>,
}

pub struct CookieStore {
    path: PathBuf,
    state: RwLock<CookieState>,
}

pub fn default_data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("GOOFISH_DATA_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".local/share/goofish")
}

pub fn default_cookie_path() -> PathBuf {
    if let Ok(p) = std::env::var("GOOFISH_COOKIE_FILE") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    default_data_dir().join("cookies.json")
}

pub fn parse_cookie_header(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for part in raw.split(';') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if !key.is_empty() && !val.is_empty() {
                map.insert(key.to_string(), val.to_string());
            }
        }
    }
    map
}

impl CookieStore {
    pub fn load(path: PathBuf) -> Result<Self> {
        let mut state = if path.exists() {
            let content = fs::read_to_string(&path)
                .with_context(|| format!("读取 Cookie 文件失败: {}", path.display()))?;
            if content.trim().starts_with('{') {
                serde_json::from_str::<CookieState>(&content).unwrap_or_default()
            } else {
                CookieState {
                    cookies: parse_cookie_header(&content),
                    updated_at: Some(Utc::now()),
                    ..Default::default()
                }
            }
        } else {
            CookieState::default()
        };

        // Allow env override when file has no cookies yet
        if state.cookies.is_empty() {
            if let Ok(env_cookie) = std::env::var("XIANYU_COOKIE") {
                if !env_cookie.trim().is_empty() {
                    state.cookies = parse_cookie_header(&env_cookie);
                    state.updated_at = Some(Utc::now());
                }
            }
        }

        Ok(Self {
            path,
            state: RwLock::new(state),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn persist_locked(&self, state: &CookieState) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let data = serde_json::to_string_pretty(state)?;
        fs::write(&tmp, data)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    pub async fn snapshot(&self) -> CookieState {
        self.state.read().await.clone()
    }

    pub async fn cookie_header(&self) -> String {
        let guard = self.state.read().await;
        guard
            .cookies
            .iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect::<Vec<_>>()
            .join("; ")
    }

    pub async fn get(&self, key: &str) -> Option<String> {
        self.state.read().await.cookies.get(key).cloned()
    }

    pub async fn m_h5_tk_token(&self) -> Option<String> {
        let raw = self.get("_m_h5_tk").await?;
        let token = raw.split('_').next().unwrap_or("").trim();
        if token.is_empty() {
            None
        } else {
            Some(token.to_string())
        }
    }

    pub async fn has_login_cookies(&self) -> bool {
        let guard = self.state.read().await;
        guard.cookies.contains_key("cookie2")
            || guard.cookies.contains_key("unb")
            || guard.cookies.contains_key("_m_h5_tk")
    }

    pub async fn replace_from_string(&self, raw_cookie: &str) -> Result<usize> {
        let parsed = parse_cookie_header(raw_cookie);
        let count = parsed.len();
        let mut guard = self.state.write().await;
        guard.cookies = parsed;
        guard.updated_at = Some(Utc::now());
        guard.last_error = None;
        self.persist_locked(&guard)?;
        Ok(count)
    }

    pub async fn absorb_set_cookies(&self, headers: &HeaderMap) -> Result<bool> {
        let mut updates = BTreeMap::new();
        for val in headers.get_all(reqwest::header::SET_COOKIE) {
            let Ok(s) = val.to_str() else { continue };
            let mut parts = s.split(';');
            let Some(first) = parts.next() else { continue };
            let Some((name, value)) = first.trim().split_once('=') else {
                continue;
            };
            let name = name.trim();
            let value = value.trim();
            if name.is_empty() || value.is_empty() {
                continue;
            }
            let mut domain_ok = true;
            for attr in parts {
                let attr = attr.trim();
                if let Some((ak, av)) = attr.split_once('=') {
                    if ak.eq_ignore_ascii_case("domain") {
                        let d = av.trim().trim_start_matches('.').to_ascii_lowercase();
                        if !d.is_empty()
                            && !d.ends_with("goofish.com")
                            && !d.ends_with("taobao.com")
                        {
                            domain_ok = false;
                        }
                    }
                }
            }
            if domain_ok {
                updates.insert(name.to_string(), value.to_string());
            }
        }

        if updates.is_empty() {
            return Ok(false);
        }

        let mut guard = self.state.write().await;
        let mut changed = false;
        for (k, v) in updates {
            if guard.cookies.get(&k).map(|old| old != &v).unwrap_or(true) {
                guard.cookies.insert(k, v);
                changed = true;
            }
        }
        if changed {
            guard.updated_at = Some(Utc::now());
            self.persist_locked(&guard)?;
        }
        Ok(changed)
    }

    pub async fn mark_active(&self) {
        let mut guard = self.state.write().await;
        guard.last_active_at = Some(Utc::now());
        guard.last_error = None;
        let _ = self.persist_locked(&guard);
    }

    pub async fn mark_keepalive(&self, ok: bool, err: Option<String>) {
        let mut guard = self.state.write().await;
        guard.last_keepalive_at = Some(Utc::now());
        guard.last_keepalive_ok = Some(ok);
        guard.last_error = err;
        let _ = self.persist_locked(&guard);
    }
}
