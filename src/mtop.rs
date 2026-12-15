use crate::cookie::CookieStore;
use md5::{Digest, Md5};
use reqwest::Client;
use serde_json::Value;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tracing::{debug, warn};

pub const APP_KEY: &str = "34839810";
pub const DEFAULT_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36";

const ITEM_DETAIL_URL: &str = "https://h5api.m.goofish.com/h5/mtop.taobao.idle.pc.detail/1.0/";
const LOGIN_USER_URL: &str =
    "https://h5api.m.goofish.com/h5/mtop.taobao.idlemessage.pc.loginuser.get/1.0/";
const USER_PAGE_NAV_URL: &str =
    "https://h5api.m.goofish.com/h5/mtop.idle.web.user.page.nav/1.0/";
const HAS_LOGIN_URL: &str = "https://passport.goofish.com/newlogin/hasLogin.do";

#[derive(Debug, Error)]
pub enum MtopError {
    #[error("AUTH_REQUIRED: {0}")]
    AuthRequired(String),
    #[error("RISK_CONTROL: {0}")]
    RiskControl(String),
    #[error("UPSTREAM_ERROR: {0}")]
    Upstream(String),
    #[error("NETWORK_ERROR: {0}")]
    Network(String),
}

pub fn generate_sign(timestamp_ms: &str, token: &str, data: &str) -> String {
    let msg = format!("{}&{}&{}&{}", token, timestamp_ms, APP_KEY, data);
    let mut hasher = Md5::new();
    hasher.update(msg.as_bytes());
    format!("{:x}", hasher.finalize())
}

fn now_ms() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .to_string()
}

pub struct MtopClient {
    http: Client,
    cookies: Arc<CookieStore>,
}

impl MtopClient {
    pub fn new(http: Client, cookies: Arc<CookieStore>) -> Self {
        Self { http, cookies }
    }

    pub fn http(&self) -> &Client {
        &self.http
    }

    pub fn cookies(&self) -> &Arc<CookieStore> {
        &self.cookies
    }

    async fn post_mtop_once(
        &self,
        url: &str,
        api: &str,
        spm_cnt: &str,
        data_val: &str,
    ) -> Result<Value, MtopError> {
        let t = now_ms();
        let token = self.cookies.m_h5_tk_token().await.unwrap_or_default();
        let sign = generate_sign(&t, &token, data_val);
        let cookie_header = self.cookies.cookie_header().await;

        let params = [
            ("jsv", "2.7.2"),
            ("appKey", APP_KEY),
            ("t", t.as_str()),
            ("sign", sign.as_str()),
            ("v", "1.0"),
            ("type", "originaljson"),
            ("accountSite", "xianyu"),
            ("dataType", "json"),
            ("timeout", "20000"),
            ("api", api),
            ("sessionOption", "AutoLoginOnly"),
            ("spm_cnt", spm_cnt),
        ];

        let mut req = self
            .http
            .post(url)
            .query(&params)
            .header("Accept", "application/json")
            .header("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
            .header("Cache-Control", "no-cache")
            .header("Origin", "https://www.goofish.com")
            .header("Referer", "https://www.goofish.com/")
            .header("User-Agent", DEFAULT_UA)
            .form(&[("data", data_val)]);

        if !cookie_header.is_empty() {
            req = req.header("Cookie", cookie_header);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| MtopError::Network(format!("请求 {} 失败: {}", api, e)))?;

        let _ = self.cookies.absorb_set_cookies(resp.headers()).await;

        let status = resp.status();
        let body_text = resp
            .text()
            .await
            .map_err(|e| MtopError::Network(format!("读取 {} 响应失败: {}", api, e)))?;

        if !status.is_success() {
            return Err(MtopError::Upstream(format!(
                "{} HTTP {}: {}",
                api,
                status,
                &body_text[..body_text.len().min(300)]
            )));
        }

        serde_json::from_str::<Value>(&body_text).map_err(|e| {
            MtopError::Upstream(format!(
                "{} 返回非 JSON ({}): {}",
                api,
                e,
                &body_text[..body_text.len().min(200)]
            ))
        })
    }

    fn classify_ret(payload: &Value) -> Result<(), (&'static str, String)> {
        let ret_joined = payload
            .get("ret")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(" | ")
            })
            .unwrap_or_default();

        if ret_joined.contains("SUCCESS") {
            return Ok(());
        }

        let upper = ret_joined.to_uppercase();
        if upper.contains("FAIL_SYS_TOKEN") {
            return Err(("TOKEN_EXPIRED", ret_joined));
        }
        if upper.contains("RGV587")
            || upper.contains("USER_VALIDATE")
            || upper.contains("ILLEGAL_ACCESS")
            || upper.contains("ACCESS_DENIED")
            || ret_joined.contains("被挤爆")
            || ret_joined.contains("验证")
        {
            return Err(("RISK_CONTROL", ret_joined));
        }
        if upper.contains("SESSION")
            || upper.contains("LOGIN")
            || ret_joined.contains("未登录")
            || ret_joined.contains("登录")
        {
            return Err(("AUTH_REQUIRED", ret_joined));
        }
        Err(("UPSTREAM", ret_joined))
    }

    /// Execute an MTOP request with automatic single-shot `_m_h5_tk` renewal on token expiration.
    pub async fn post_mtop(
        &self,
        url: &str,
        api: &str,
        spm_cnt: &str,
        data_val: &str,
    ) -> Result<Value, MtopError> {
        let first = self.post_mtop_once(url, api, spm_cnt, data_val).await?;
        match Self::classify_ret(&first) {
            Ok(()) => Ok(first),
            Err(("TOKEN_EXPIRED", msg)) => {
                debug!("{} 触发令牌刷新 ({})，正在使用新 _m_h5_tk 重试", api, msg);
                // First response already absorbed Set-Cookie if server sent a fresh _m_h5_tk.
                // If still missing, poke loginuser.get once to trigger Set-Cookie.
                if self.cookies.m_h5_tk_token().await.is_none() {
                    let _ = self
                        .post_mtop_once(
                            LOGIN_USER_URL,
                            "mtop.taobao.idlemessage.pc.loginuser.get",
                            "a21ybx.home.0.0",
                            "{}",
                        )
                        .await;
                }
                let second = self.post_mtop_once(url, api, spm_cnt, data_val).await?;
                match Self::classify_ret(&second) {
                    Ok(()) => Ok(second),
                    Err(("TOKEN_EXPIRED", m)) | Err(("AUTH_REQUIRED", m)) => Err(
                        MtopError::AuthRequired(format!("令牌刷新后仍需重新登录 ({})", m)),
                    ),
                    Err(("RISK_CONTROL", m)) => Err(MtopError::RiskControl(format!(
                        "触发闲鱼风控/滑块验证 ({})",
                        m
                    ))),
                    Err((_, m)) => Err(MtopError::Upstream(format!("{} 返回失败: {}", api, m))),
                }
            }
            Err(("RISK_CONTROL", m)) => Err(MtopError::RiskControl(format!(
                "触发闲鱼风控/滑块验证 ({})",
                m
            ))),
            Err(("AUTH_REQUIRED", m)) => {
                Err(MtopError::AuthRequired(format!("登录态失效，请重新扫码 ({})", m)))
            }
            Err((_, m)) => Err(MtopError::Upstream(format!("{} 返回失败: {}", api, m))),
        }
    }

    pub async fn get_item_detail(&self, item_id: &str) -> Result<Value, MtopError> {
        let data_val = format!(r#"{{"itemId":"{}"}}"#, item_id);
        let res = self
            .post_mtop(
                ITEM_DETAIL_URL,
                "mtop.taobao.idle.pc.detail",
                "a21ybx.item.0.0",
                &data_val,
            )
            .await?;
        self.cookies.mark_active().await;
        Ok(res)
    }

    pub async fn refresh_mtop_token(&self) -> Result<Value, MtopError> {
        self.post_mtop(
            LOGIN_USER_URL,
            "mtop.taobao.idlemessage.pc.loginuser.get",
            "a21ybx.home.0.0",
            "{}",
        )
        .await
    }

    pub async fn get_user_nav(&self) -> Result<Value, MtopError> {
        self.post_mtop(
            USER_PAGE_NAV_URL,
            "mtop.idle.web.user.page.nav",
            "a21ybx.personal.0.0",
            "{}",
        )
        .await
    }

    pub async fn check_has_login(&self) -> Result<bool, MtopError> {
        let cookie_header = self.cookies.cookie_header().await;
        if cookie_header.is_empty() {
            return Ok(false);
        }
        let unb = self.cookies.get("unb").await.unwrap_or_default();
        let csrf = self.cookies.get("XSRF-TOKEN").await.unwrap_or_default();
        let cookie2 = self.cookies.get("cookie2").await.unwrap_or_default();
        let cna = self.cookies.get("cna").await.unwrap_or_default();

        let form = [
            ("hid", unb.as_str()),
            ("ltl", "true"),
            ("appName", "xianyu"),
            ("appEntrance", "web"),
            ("_csrf_token", csrf.as_str()),
            ("umidToken", ""),
            ("hsiz", cookie2.as_str()),
            ("bizParams", "taobaoBizLoginFrom=web"),
            ("mainPage", "false"),
            ("isMobile", "false"),
            ("lang", "zh_CN"),
            ("returnUrl", ""),
            ("fromSite", "77"),
            ("isIframe", "true"),
            ("documentReferer", "https://www.goofish.com/"),
            ("defaultView", "hasLogin"),
            ("umidTag", "SERVER"),
            ("deviceId", cna.as_str()),
        ];

        let resp = self
            .http
            .post(HAS_LOGIN_URL)
            .query(&[("appName", "xianyu"), ("fromSite", "77")])
            .header("User-Agent", DEFAULT_UA)
            .header("Referer", "https://www.goofish.com/")
            .header("Origin", "https://www.goofish.com")
            .header("Cookie", cookie_header)
            .form(&form)
            .send()
            .await
            .map_err(|e| MtopError::Network(format!("hasLogin.do 请求失败: {}", e)))?;

        let _ = self.cookies.absorb_set_cookies(resp.headers()).await;
        let json: Value = resp
            .json()
            .await
            .map_err(|e| MtopError::Upstream(format!("hasLogin.do 解析失败: {}", e)))?;

        let ok = json
            .get("content")
            .and_then(|c| c.get("success"))
            .and_then(|b| b.as_bool())
            .unwrap_or(false);
        if !ok {
            warn!("hasLogin.do 返回未登录: {}", json);
        }
        Ok(ok)
    }
}
