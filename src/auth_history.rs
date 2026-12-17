//! Persistent, secret-free lifecycle audit log for Xianyu authentication & tokens.
//!
//! Appends structured JSONL events to `~/.local/share/goofish/auth_history.jsonl` (mode 0600).
//! Never stores any Cookie values, tokens, or credentials — only timestamps, event kinds,
//! layers (`main_cookie`, `m_h5_tk`, `im_token`, `risk_control`), and short status notes.

use crate::cookie::default_data_dir;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::Mutex;

const MAX_EVENTS_KEPT: usize = 500;
const DEDUP_WINDOW_SECS: i64 = 60;

static HISTORY_LOCK: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();

fn history_mutex() -> &'static Mutex<()> {
    HISTORY_LOCK.get_or_init(|| Mutex::new(()))
}

pub fn default_history_path() -> PathBuf {
    if let Ok(p) = std::env::var("GOOFISH_AUTH_HISTORY_FILE") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    default_data_dir().join("auth_history.jsonl")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthEvent {
    pub ts: DateTime<Utc>,
    /// `login_qr` | `login_cookie_import` | `m_h5_tk_refresh` | `keepalive_ok`
    /// | `keepalive_fail` | `session_expired` | `captcha_triggered` | `im_token_issued`
    pub kind: String,
    /// `main_cookie` | `m_h5_tk` | `im_token` | `risk_control`
    pub layer: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSessionRecord {
    pub session_index: usize,
    pub source: String,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub status: String,
    pub end_reason: Option<String>,
    pub lived_hours: f64,
    pub keepalive_ok_count: u64,
    pub keepalive_fail_count: u64,
    pub m_h5_tk_refresh_count: u64,
    pub im_token_count: u64,
    pub captcha_count: u64,
    pub last_keepalive_at: Option<DateTime<Utc>>,
    pub last_m_h5_tk_at: Option<DateTime<Utc>>,
    pub last_im_token_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthLifecycleSummary {
    pub total_events: usize,
    pub current_session: Option<AuthSessionRecord>,
    pub past_sessions: Vec<AuthSessionRecord>,
    pub recent_events: Vec<AuthEvent>,
}

fn read_all_events_unlocked(path: &PathBuf) -> Vec<AuthEvent> {
    let Ok(file) = fs::File::open(path) else {
        return Vec::new();
    };
    let reader = BufReader::new(file);
    let mut out = Vec::new();
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(ev) = serde_json::from_str::<AuthEvent>(trimmed) {
            out.push(ev);
        }
    }
    out
}

/// Record an auth lifecycle event. Deduplicates repeated identical failure/refresh events
/// within `DEDUP_WINDOW_SECS` (never deduplicates `login_*` events).
pub fn record(kind: &str, layer: &str, ok: bool, detail: impl Into<String>) {
    let path = default_history_path();
    let detail_str = detail.into();
    let now = Utc::now();

    let Ok(_guard) = history_mutex().lock() else {
        return;
    };

    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    let is_login = kind == "login_qr" || kind == "login_cookie_import";
    let mut events = read_all_events_unlocked(&path);

    if !is_login {
        if let Some(last) = events.last() {
            if last.kind == kind
                && last.layer == layer
                && now.signed_duration_since(last.ts).num_seconds().abs() < DEDUP_WINDOW_SECS
            {
                return;
            }
        }
    }

    let ev = AuthEvent {
        ts: now,
        kind: kind.to_string(),
        layer: layer.to_string(),
        ok,
        detail: detail_str,
    };

    if events.len() >= MAX_EVENTS_KEPT {
        events.push(ev);
        let keep_from = events.len().saturating_sub(MAX_EVENTS_KEPT);
        let trimmed = &events[keep_from..];
        let tmp = path.with_extension("jsonl.tmp");
        if let Ok(mut f) = fs::File::create(&tmp) {
            for item in trimmed {
                if let Ok(line) = serde_json::to_string(item) {
                    let _ = writeln!(f, "{}", line);
                }
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
            }
            let _ = fs::rename(&tmp, &path);
        }
        return;
    }

    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        if let Ok(line) = serde_json::to_string(&ev) {
            let _ = writeln!(f, "{}", line);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

/// Build a structured lifecycle summary (current session, past sessions, recent events).
/// `fallback_started_at` is used when no explicit `login_*` event exists yet in history.
pub fn summarize(
    recent_limit: usize,
    fallback_started_at: Option<DateTime<Utc>>,
    live_logged_in: Option<bool>,
) -> AuthLifecycleSummary {
    let path = default_history_path();
    let events = {
        let _guard = history_mutex().lock();
        read_all_events_unlocked(&path)
    };
    summarize_events(&events, recent_limit, fallback_started_at, live_logged_in, Utc::now())
}

pub(crate) fn summarize_events(
    events: &[AuthEvent],
    recent_limit: usize,
    fallback_started_at: Option<DateTime<Utc>>,
    live_logged_in: Option<bool>,
    now: DateTime<Utc>,
) -> AuthLifecycleSummary {
    let mut sessions: Vec<AuthSessionRecord> = Vec::new();

    for ev in events {
        if ev.kind == "login_qr" || ev.kind == "login_cookie_import" {
            // Close previous open session if it wasn't already marked expired
            if let Some(prev) = sessions.last_mut() {
                if prev.ended_at.is_none() {
                    prev.ended_at = Some(ev.ts);
                    prev.status = "replaced".to_string();
                    prev.end_reason = Some("重新登录替换".to_string());
                    prev.lived_hours = round1(
                        (ev.ts.signed_duration_since(prev.started_at).num_seconds().max(0) as f64)
                            / 3600.0,
                    );
                }
            }
            let idx = sessions.len() + 1;
            let source = if ev.kind == "login_qr" {
                "扫码登录".to_string()
            } else {
                "手动导入 Cookie".to_string()
            };
            sessions.push(AuthSessionRecord {
                session_index: idx,
                source,
                started_at: ev.ts,
                ended_at: None,
                status: "active".to_string(),
                end_reason: None,
                lived_hours: 0.0,
                keepalive_ok_count: 0,
                keepalive_fail_count: 0,
                m_h5_tk_refresh_count: 0,
                im_token_count: 0,
                captcha_count: 0,
                last_keepalive_at: None,
                last_m_h5_tk_at: None,
                last_im_token_at: None,
            });
            continue;
        }

        // If events exist before any login_* event, synthesize an initial session
        if sessions.is_empty() {
            let start = fallback_started_at.unwrap_or(ev.ts).min(ev.ts);
            sessions.push(AuthSessionRecord {
                session_index: 1,
                source: "历史登录态".to_string(),
                started_at: start,
                ended_at: None,
                status: "active".to_string(),
                end_reason: None,
                lived_hours: 0.0,
                keepalive_ok_count: 0,
                keepalive_fail_count: 0,
                m_h5_tk_refresh_count: 0,
                im_token_count: 0,
                captcha_count: 0,
                last_keepalive_at: None,
                last_m_h5_tk_at: None,
                last_im_token_at: None,
            });
        }

        if let Some(cur) = sessions.last_mut() {
            match ev.kind.as_str() {
                "keepalive_ok" => {
                    cur.keepalive_ok_count += 1;
                    cur.last_keepalive_at = Some(ev.ts);
                }
                "keepalive_fail" => {
                    cur.keepalive_fail_count += 1;
                    cur.last_keepalive_at = Some(ev.ts);
                }
                "m_h5_tk_refresh" => {
                    cur.m_h5_tk_refresh_count += 1;
                    cur.last_m_h5_tk_at = Some(ev.ts);
                }
                "im_token_issued" => {
                    cur.im_token_count += 1;
                    cur.last_im_token_at = Some(ev.ts);
                }
                "captcha_triggered" => {
                    cur.captcha_count += 1;
                }
                "session_expired" => {
                    if cur.ended_at.is_none() {
                        cur.ended_at = Some(ev.ts);
                        cur.status = "expired".to_string();
                        cur.end_reason = Some(ev.detail.clone());
                        cur.lived_hours = round1(
                            (ev.ts.signed_duration_since(cur.started_at).num_seconds().max(0)
                                as f64)
                                / 3600.0,
                        );
                    }
                }
                _ => {}
            }
        }
    }

    // If no events at all yet, synthesize current session from cookies.json fallback timestamp
    if sessions.is_empty() {
        if let Some(start) = fallback_started_at {
            let status = match live_logged_in {
                Some(true) => "active",
                Some(false) => "expired",
                None => "unknown",
            };
            sessions.push(AuthSessionRecord {
                session_index: 1,
                source: "当前已保存 Cookie".to_string(),
                started_at: start,
                ended_at: None,
                status: status.to_string(),
                end_reason: None,
                lived_hours: round1(
                    (now.signed_duration_since(start).num_seconds().max(0) as f64) / 3600.0,
                ),
                keepalive_ok_count: 0,
                keepalive_fail_count: 0,
                m_h5_tk_refresh_count: 0,
                im_token_count: 0,
                captcha_count: 0,
                last_keepalive_at: None,
                last_m_h5_tk_at: None,
                last_im_token_at: None,
            });
        }
    }

    // Update live duration and live status for the latest session if still open
    if let Some(last) = sessions.last_mut() {
        if last.ended_at.is_none() {
            last.lived_hours = round1(
                (now.signed_duration_since(last.started_at).num_seconds().max(0) as f64) / 3600.0,
            );
            if let Some(false) = live_logged_in {
                last.status = "expired".to_string();
            } else if let Some(true) = live_logged_in {
                last.status = "active".to_string();
            }
        }
    }

    let current_session = sessions.pop();
    let mut past_sessions = sessions;
    past_sessions.reverse();
    past_sessions.truncate(15);

    let mut recent_events: Vec<AuthEvent> = events.iter().rev().take(recent_limit).cloned().collect();
    // Already newest-first
    recent_events.truncate(recent_limit);

    AuthLifecycleSummary {
        total_events: events.len(),
        current_session,
        past_sessions,
        recent_events,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn test_summarize_sessions_and_duration() {
        let t0 = Utc::now() - Duration::hours(30);
        let t1 = t0 + Duration::hours(4);
        let t2 = t0 + Duration::hours(12);
        let t3 = t0 + Duration::hours(24);
        let t4 = t0 + Duration::hours(26);
        let now = t0 + Duration::hours(30);

        let events = vec![
            AuthEvent { ts: t0, kind: "login_qr".into(), layer: "main_cookie".into(), ok: true, detail: "扫码登录".into() },
            AuthEvent { ts: t1, kind: "m_h5_tk_refresh".into(), layer: "m_h5_tk".into(), ok: true, detail: "刷新".into() },
            AuthEvent { ts: t2, kind: "keepalive_ok".into(), layer: "main_cookie".into(), ok: true, detail: "保活".into() },
            AuthEvent { ts: t3, kind: "session_expired".into(), layer: "main_cookie".into(), ok: false, detail: "Session过期".into() },
            AuthEvent { ts: t4, kind: "login_qr".into(), layer: "main_cookie".into(), ok: true, detail: "重新扫码".into() },
        ];

        let summary = summarize_events(&events, 10, None, Some(true), now);
        assert_eq!(summary.past_sessions.len(), 1);
        assert_eq!(summary.past_sessions[0].status, "expired");
        assert_eq!(summary.past_sessions[0].lived_hours, 24.0);
        assert_eq!(summary.past_sessions[0].keepalive_ok_count, 1);
        assert_eq!(summary.past_sessions[0].m_h5_tk_refresh_count, 1);

        let cur = summary.current_session.unwrap();
        assert_eq!(cur.status, "active");
        assert_eq!(cur.lived_hours, 4.0);
        assert_eq!(summary.recent_events.len(), 5);
    }
}
