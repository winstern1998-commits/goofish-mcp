//! Read-only Xianyu (Goofish) IM WebSocket client (`wss://wss-goofish.dingtalk.com/`).
//!
//! Strictly read-only: supports listing recent conversations (`/r/Conversation/listNewestPagination`)
//! and reading message history (`/r/MessageManager/listUserMessages`), using short-lived on-demand
//! serialized connections so it never competes with mobile/web sessions or sends automated messages.

use crate::mtop::{MtopClient, MtopError};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tracing::debug;

const IM_WS_URL: &str = "wss://wss-goofish.dingtalk.com/";
pub const IM_APP_KEY: &str = "444e9908a51d1cb236a27862abc769c9";
const IM_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36 DingTalk(2.2.0) OS(Windows) Browser(Chrome/146.0.0.0) DingWeb/2.2.0 IMPaaS DingWeb/2.2.0";
const IM_WS_VERSION: &str = "im:3,au:3,sy:6";
const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;

/// Global serializer so only one short-lived IM WebSocket session runs at a time.
static IM_LOCK: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();

fn im_mutex() -> &'static Mutex<()> {
    IM_LOCK.get_or_init(|| Mutex::new(()))
}

fn generate_mid() -> String {
    let mut rng = rand::thread_rng();
    let rnd: u32 = rng.gen_range(0..1000);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    format!("{}{} 0", rnd, ts)
}

fn generate_device_id(user_id: &str) -> String {
    let mut rng = rand::thread_rng();
    let chars = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut parts = [0u8; 36];
    for (i, b) in parts.iter_mut().enumerate() {
        *b = match i {
            8 | 13 | 18 | 23 => b'-',
            14 => b'4',
            _ => chars[rng.gen_range(0..chars.len())],
        };
    }
    let uuid = String::from_utf8_lossy(&parts);
    if user_id.is_empty() {
        uuid.to_string()
    } else {
        format!("{}-{}", uuid, user_id)
    }
}

fn normalize_cid(cid: &str) -> String {
    let trimmed = cid.trim();
    if trimmed.contains('@') {
        trimmed.to_string()
    } else {
        format!("{}@goofish", trimmed)
    }
}

fn strip_domain(s: &str) -> String {
    s.split('@').next().unwrap_or(s).to_string()
}

fn str_at(v: &Value, keys: &[&str]) -> Option<String> {
    let mut cur = v;
    for k in keys {
        cur = cur.get(*k)?;
    }
    match cur {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn i64_at(v: &Value, keys: &[&str]) -> Option<i64> {
    let mut cur = v;
    for k in keys {
        cur = cur.get(*k)?;
    }
    match cur {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ChatConversationSummary {
    /// Conversation ID (pass to `get_xianyu_chat_messages` / `goofish chats messages`).
    pub cid: String,
    /// Peer user ID (numeric string without `@goofish`).
    pub peer_user_id: Option<String>,
    /// Peer nickname / reminder title if available.
    pub peer_nick: Option<String>,
    /// Associated Xianyu item ID if this chat is about an item.
    pub item_id: Option<String>,
    /// Associated item title if available.
    pub item_title: Option<String>,
    /// Canonical item URL when `item_id` is available.
    pub item_url: Option<String>,
    /// Summary text of the most recent message.
    pub last_message_summary: Option<String>,
    /// Timestamp (ms) of the most recent message / modification.
    pub last_message_time_ms: Option<i64>,
    /// Unread message count (red point).
    pub unread_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ChatListResponse {
    pub total_returned: usize,
    pub has_more: bool,
    pub next_cursor: Option<i64>,
    pub fetched_at: String,
    pub conversations: Vec<ChatConversationSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ChatMessageItem {
    pub message_id: Option<String>,
    pub sender_id: Option<String>,
    pub sender_name: Option<String>,
    pub is_self: bool,
    pub created_at_ms: Option<i64>,
    /// Normalized message type (`text`, `image`, `card`, `system`, `unknown`).
    pub msg_type: String,
    /// Readable text content (when text or decoded card text).
    pub text: Option<String>,
    /// Image URL (when an image message was sent).
    pub image_url: Option<String>,
    /// Fallback summary string from upstream.
    pub summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ChatMessagesResponse {
    pub cid: String,
    pub total_returned: usize,
    pub has_more: bool,
    pub next_cursor: Option<i64>,
    pub fetched_at: String,
    /// Messages ordered chronologically (oldest -> newest).
    pub messages: Vec<ChatMessageItem>,
}

async fn connect_and_register(
    mtop: &MtopClient,
) -> Result<
    (
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        String,
    ),
    MtopError,
> {
    let my_uid = mtop.cookies().get("unb").await.unwrap_or_default();
    if my_uid.is_empty() {
        return Err(MtopError::AuthRequired(
            "缺少 unb 登录 Cookie，无法建立闲鱼 IM 连接，请重新扫码".to_string(),
        ));
    }
    let device_id = generate_device_id(&my_uid);
    let token_resp = mtop.get_im_login_token(&device_id).await?;
    let access_token = str_at(&token_resp, &["data", "accessToken"]).ok_or_else(|| {
        MtopError::AuthRequired("未获取到 IM accessToken，登录态可能已失效".to_string())
    })?;

    let cookie_header = mtop.cookies().cookie_header().await;
    let mut request = IM_WS_URL
        .into_client_request()
        .map_err(|e| MtopError::Network(format!("构造 IM WebSocket 请求失败: {}", e)))?;
    {
        let headers = request.headers_mut();
        headers.insert("Origin", HeaderValue::from_static("https://www.goofish.com"));
        headers.insert(
            "User-Agent",
            HeaderValue::from_static(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36",
            ),
        );
        headers.insert("Accept-Language", HeaderValue::from_static("zh-CN,zh;q=0.9"));
        headers.insert("Cache-Control", HeaderValue::from_static("no-cache"));
        headers.insert("Pragma", HeaderValue::from_static("no-cache"));
        if let Ok(hv) = HeaderValue::from_str(&cookie_header) {
            headers.insert("Cookie", hv);
        }
    }

    let (mut ws, _) = tokio::time::timeout(
        Duration::from_secs(15),
        tokio_tungstenite::connect_async(request),
    )
    .await
    .map_err(|_| MtopError::Network("连接闲鱼 IM WebSocket 超时".to_string()))?
    .map_err(|e| MtopError::Network(format!("连接闲鱼 IM WebSocket 失败: {}", e)))?;

    // Send /reg
    let reg_mid = generate_mid();
    let reg_msg = json!({
        "lwp": "/reg",
        "headers": {
            "cache-header": "app-key token ua wv",
            "app-key": IM_APP_KEY,
            "token": access_token,
            "ua": IM_UA,
            "dt": "j",
            "wv": IM_WS_VERSION,
            "sync": "0,0;0;0;",
            "did": device_id,
            "mid": reg_mid,
        }
    });
    ws.send(WsMessage::Text(reg_msg.to_string()))
        .await
        .map_err(|e| MtopError::Network(format!("发送 IM /reg 失败: {}", e)))?;

    let reg_resp = wait_for_mid(&mut ws, &reg_mid, Duration::from_secs(12)).await?;
    let code = i64_at(&reg_resp, &["code"]).unwrap_or(0);
    if code != 200 {
        return Err(MtopError::AuthRequired(format!(
            "IM /reg 认证失败 (code={}): {:?}",
            code,
            reg_resp.get("body")
        )));
    }
    debug!("IM /reg 成功 (uid={})", my_uid);
    Ok((ws, my_uid))
}

async fn send_lwp_request(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    lwp: &str,
    body: Value,
) -> Result<Value, MtopError> {
    let mid = generate_mid();
    let msg = json!({
        "lwp": lwp,
        "headers": { "mid": mid },
        "body": body,
    });
    ws.send(WsMessage::Text(msg.to_string()))
        .await
        .map_err(|e| MtopError::Network(format!("发送 IM {} 失败: {}", lwp, e)))?;
    wait_for_mid(ws, &mid, Duration::from_secs(15)).await
}

async fn wait_for_mid(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    expected_mid: &str,
    timeout: Duration,
) -> Result<Value, MtopError> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(MtopError::Network(format!(
                "等待 IM 响应超时 (mid={})",
                expected_mid
            )));
        }
        let remaining = deadline - now;
        let next = tokio::time::timeout(remaining, ws.next())
            .await
            .map_err(|_| MtopError::Network(format!("等待 IM 响应超时 (mid={})", expected_mid)))?;

        let Some(frame) = next else {
            return Err(MtopError::Network("IM WebSocket 连接被远端关闭".to_string()));
        };
        let frame = frame.map_err(|e| MtopError::Network(format!("读取 IM 帧失败: {}", e)))?;
        match frame {
            WsMessage::Text(txt) => {
                let Ok(val) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };
                let recv_mid = str_at(&val, &["headers", "mid"]).unwrap_or_default();
                if recv_mid == expected_mid {
                    return Ok(val);
                }
                // Acknowledge server pushes lightly so connection stays healthy during query
                if val.get("lwp").is_some() && !recv_mid.is_empty() {
                    let ack = json!({
                        "code": 200,
                        "headers": {
                            "mid": recv_mid,
                            "sid": str_at(&val, &["headers", "sid"]).unwrap_or_default(),
                        }
                    });
                    let _ = ws.send(WsMessage::Text(ack.to_string())).await;
                }
            }
            WsMessage::Ping(p) => {
                let _ = ws.send(WsMessage::Pong(p)).await;
            }
            WsMessage::Close(_) => {
                return Err(MtopError::Network("IM WebSocket 连接已关闭".to_string()));
            }
            _ => {}
        }
    }
}

pub async fn list_conversations(
    mtop: &MtopClient,
    limit: u32,
    cursor: Option<i64>,
) -> Result<ChatListResponse, MtopError> {
    let _guard = im_mutex().lock().await;
    let effective_limit = limit.clamp(1, 30);
    let start_ts = cursor.unwrap_or(MAX_SAFE_INT);

    let (mut ws, my_uid) = connect_and_register(mtop).await?;
    let resp = send_lwp_request(
        &mut ws,
        "/r/Conversation/listNewestPagination",
        json!([start_ts, effective_limit]),
    )
    .await;
    let _ = ws.close(None).await;
    let resp = resp?;

    let code = i64_at(&resp, &["code"]).unwrap_or(0);
    if code != 200 {
        return Err(MtopError::Upstream(format!(
            "listNewestPagination 返回失败 (code={}): {:?}",
            code,
            resp.get("body")
        )));
    }

    let body = resp.get("body").unwrap_or(&Value::Null);
    let has_more = i64_at(body, &["hasMore"]).unwrap_or(0) != 0;
    let next_cursor = i64_at(body, &["nextCursor"]);

    let mut conversations = Vec::new();
    if let Some(arr) = body.get("userConvs").and_then(|v| v.as_array()) {
        for conv in arr {
            let Some(sc) = conv.get("singleChatUserConversation") else {
                continue;
            };
            let scc = sc.get("singleChatConversation").unwrap_or(&Value::Null);
            let ext = scc.get("extension").unwrap_or(&Value::Null);
            let last_msg = sc
                .get("lastMessage")
                .and_then(|lm| lm.get("message"))
                .unwrap_or(&Value::Null);

            let Some(cid) = str_at(scc, &["cid"]).or_else(|| str_at(last_msg, &["cid"])) else {
                continue;
            };

            let pair_first = str_at(scc, &["pairFirst"]).map(|s| strip_domain(&s));
            let pair_second = str_at(scc, &["pairSecond"]).map(|s| strip_domain(&s));
            let peer_user_id = match (pair_first, pair_second) {
                (Some(a), Some(b)) => {
                    if a == my_uid {
                        Some(b)
                    } else {
                        Some(a)
                    }
                }
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => str_at(ext, &["itemSellerId"]),
            };

            let peer_nick = str_at(last_msg, &["extension", "reminderTitle"])
                .or_else(|| str_at(ext, &["peerNick"]));
            let item_id = str_at(ext, &["itemId"]);
            let item_title = str_at(ext, &["itemTitle"]);
            let item_url = item_id
                .as_ref()
                .map(|id| format!("https://www.goofish.com/item?id={}", id));

            let last_message_summary = str_at(last_msg, &["searchableContent", "summary"])
                .or_else(|| str_at(last_msg, &["content", "custom", "summary"]))
                .or_else(|| str_at(last_msg, &["extension", "reminderContent"]));

            let last_message_time_ms =
                i64_at(last_msg, &["createAt"]).or_else(|| i64_at(sc, &["modifyTime"]));
            let unread_count = i64_at(sc, &["redPoint"]).unwrap_or(0);

            conversations.push(ChatConversationSummary {
                cid,
                peer_user_id,
                peer_nick,
                item_id,
                item_title,
                item_url,
                last_message_summary,
                last_message_time_ms,
                unread_count,
            });
        }
    }

    let total_returned = conversations.len();
    Ok(ChatListResponse {
        total_returned,
        has_more,
        next_cursor,
        fetched_at: Utc::now().to_rfc3339(),
        conversations,
    })
}

pub(crate) fn decode_custom_message_payload(b64: &str) -> (String, Option<String>, Option<String>) {
    let Ok(bytes) = BASE64_STD.decode(b64.trim()) else {
        return ("unknown".to_string(), None, None);
    };
    let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
        let raw = String::from_utf8_lossy(&bytes).trim().to_string();
        if raw.is_empty() {
            return ("unknown".to_string(), None, None);
        }
        return ("text".to_string(), Some(raw), None);
    };

    // Standard Xianyu text message: {"contentType": 1, "text": {"text": "..."}}
    if let Some(t) = str_at(&val, &["text", "text"]) {
        return ("text".to_string(), Some(t), None);
    }
    // Image message: {"contentType": 2, "image": {"pics": [{"url": "..."}]}}
    if let Some(pics) = val
        .get("image")
        .and_then(|i| i.get("pics"))
        .and_then(|p| p.as_array())
    {
        if let Some(url) = pics.first().and_then(|p| str_at(p, &["url"])) {
            return ("image".to_string(), None, Some(url));
        }
    }
    // Card / dxCard / order / item card
    if let Some(tip) = str_at(&val, &["tip", "tip"])
        .or_else(|| str_at(&val, &["dxCard", "item", "main", "exContent", "title"]))
        .or_else(|| str_at(&val, &["dxCard", "item", "main", "exContent", "detailParams", "title"]))
        .or_else(|| str_at(&val, &["text"]))
    {
        return ("card".to_string(), Some(tip), None);
    }

    ("system".to_string(), None, None)
}

pub async fn get_conversation_messages(
    mtop: &MtopClient,
    cid: &str,
    limit: u32,
    cursor: Option<i64>,
) -> Result<ChatMessagesResponse, MtopError> {
    if cid.trim().is_empty() {
        return Err(MtopError::Upstream("cid 不能为空".to_string()));
    }
    let _guard = im_mutex().lock().await;
    let effective_limit = limit.clamp(1, 50);
    let full_cid = normalize_cid(cid);
    let start_cursor = cursor.unwrap_or(MAX_SAFE_INT);

    let (mut ws, my_uid) = connect_and_register(mtop).await?;
    let resp = send_lwp_request(
        &mut ws,
        "/r/MessageManager/listUserMessages",
        json!([full_cid, false, start_cursor, effective_limit, false]),
    )
    .await;
    let _ = ws.close(None).await;
    let resp = resp?;

    let code = i64_at(&resp, &["code"]).unwrap_or(0);
    if code != 200 {
        return Err(MtopError::Upstream(format!(
            "listUserMessages 返回失败 (code={}): {:?}",
            code,
            resp.get("body")
        )));
    }

    let body = resp.get("body").unwrap_or(&Value::Null);
    let has_more = i64_at(body, &["hasMore"]).unwrap_or(0) != 0;
    let next_cursor = i64_at(body, &["nextCursor"]);

    let mut messages = Vec::new();
    if let Some(arr) = body.get("userMessageModels").and_then(|v| v.as_array()) {
        for item in arr {
            let msg = item.get("message").unwrap_or(&Value::Null);
            let message_id = str_at(msg, &["messageId"]);
            let sender_id = str_at(msg, &["extension", "senderUserId"])
                .or_else(|| str_at(msg, &["sender", "uid"]).map(|s| strip_domain(&s)));
            let is_self = sender_id.as_deref() == Some(my_uid.as_str());
            let sender_name = str_at(msg, &["extension", "reminderTitle"]);
            let created_at_ms = i64_at(msg, &["createAt"]);
            let summary = str_at(msg, &["searchableContent", "summary"])
                .or_else(|| str_at(msg, &["content", "custom", "summary"]))
                .or_else(|| str_at(msg, &["extension", "reminderContent"]));

            let (msg_type, mut text, image_url) =
                if let Some(b64) = str_at(msg, &["content", "custom", "data"]) {
                    decode_custom_message_payload(&b64)
                } else if let Some(plain) = str_at(msg, &["content", "text", "text"]) {
                    ("text".to_string(), Some(plain), None)
                } else {
                    ("unknown".to_string(), None, None)
                };

            if text.is_none() && image_url.is_none() {
                text = summary.clone();
            }

            messages.push(ChatMessageItem {
                message_id,
                sender_id,
                sender_name,
                is_self,
                created_at_ms,
                msg_type,
                text,
                image_url,
                summary,
            });
        }
    }

    // Upstream returns newest -> oldest; reverse to chronological (oldest -> newest)
    messages.reverse();
    let total_returned = messages.len();

    Ok(ChatMessagesResponse {
        cid: full_cid,
        total_returned,
        has_more,
        next_cursor,
        fetched_at: Utc::now().to_rfc3339(),
        messages,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_custom_message_payload() {
        let text_json = json!({"contentType": 1, "text": {"text": "最低600包邮出吗？"}}).to_string();
        let b64 = BASE64_STD.encode(text_json.as_bytes());
        let (kind, text, img) = decode_custom_message_payload(&b64);
        assert_eq!(kind, "text");
        assert_eq!(text.as_deref(), Some("最低600包邮出吗？"));
        assert!(img.is_none());

        let img_json = json!({"contentType": 2, "image": {"pics": [{"url": "https://img.alicdn.com/a.jpg"}]}}).to_string();
        let b64_img = BASE64_STD.encode(img_json.as_bytes());
        let (kind2, text2, img2) = decode_custom_message_payload(&b64_img);
        assert_eq!(kind2, "image");
        assert!(text2.is_none());
        assert_eq!(img2.as_deref(), Some("https://img.alicdn.com/a.jpg"));
    }

    #[test]
    fn test_normalize_cid() {
        assert_eq!(normalize_cid("123456"), "123456@goofish");
        assert_eq!(normalize_cid("123456@goofish"), "123456@goofish");
    }
}
