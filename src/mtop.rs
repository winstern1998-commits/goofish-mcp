use crate::cookie::CookieStore;
use md5::{Digest, Md5};
use rand::Rng;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::Mutex;
use tracing::{debug, warn};

pub const APP_KEY: &str = "34839810";
pub const DEFAULT_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36";

const ITEM_DETAIL_URL: &str = "https://h5api.m.goofish.com/h5/mtop.taobao.idle.pc.detail/1.0/";
const ITEM_SEARCH_URL: &str =
    "https://h5api.m.goofish.com/h5/mtop.taobao.idlemtopsearch.pc.search/1.0/";
const LOGIN_USER_URL: &str =
    "https://h5api.m.goofish.com/h5/mtop.taobao.idlemessage.pc.loginuser.get/1.0/";
const USER_PAGE_NAV_URL: &str =
    "https://h5api.m.goofish.com/h5/mtop.idle.web.user.page.nav/1.0/";
const USER_PAGE_HEAD_URL: &str =
    "https://h5api.m.goofish.com/h5/mtop.idle.web.user.page.head/1.0/";
const USER_ITEMS_URL: &str =
    "https://h5api.m.goofish.com/h5/mtop.idle.web.xyh.item.list/1.0/";
const FAVOR_ITEM_LIST_URL: &str =
    "https://h5api.m.goofish.com/h5/mtop.taobao.idle.web.favor.item.list/1.0/";
const BOUGHT_LIST_URL: &str =
    "https://h5api.m.goofish.com/h5/mtop.idle.web.trade.bought.list/1.0/";
const IM_LOGIN_TOKEN_URL: &str =
    "https://h5api.m.goofish.com/h5/mtop.taobao.idlemessage.pc.login.token/1.0/";
const HAS_LOGIN_URL: &str = "https://passport.goofish.com/newlogin/hasLogin.do";

/// Default minimum / maximum random jitter between consecutive MTOP requests (ms).
const DEFAULT_MIN_INTERVAL_MS: u64 = 1500;
const DEFAULT_MAX_INTERVAL_MS: u64 = 3000;

/// Hard upper bound on search items per request (no automatic infinite pagination).
pub const SEARCH_LIMIT_DEFAULT: u32 = 20;
pub const SEARCH_LIMIT_MAX: u32 = 30;

#[derive(Debug, Error)]
pub enum MtopError {
    #[error("AUTH_REQUIRED: {0}")]
    AuthRequired(String),
    #[error("CAPTCHA_REQUIRED: {0}")]
    CaptchaRequired(String),
    #[error("RATE_LIMITED: {0}")]
    RateLimited(String),
    #[error("UPSTREAM_ERROR: {0}")]
    Upstream(String),
    #[error("NETWORK_ERROR: {0}")]
    Network(String),
}

impl MtopError {
    pub fn code(&self) -> &'static str {
        match self {
            MtopError::AuthRequired(_) => "AUTH_REQUIRED",
            MtopError::CaptchaRequired(_) => "CAPTCHA_REQUIRED",
            MtopError::RateLimited(_) => "RATE_LIMITED",
            MtopError::Upstream(_) => "UPSTREAM_ERROR",
            MtopError::Network(_) => "NETWORK_ERROR",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SearchSort {
    #[default]
    Default,
    Latest,
    PriceAsc,
    PriceDesc,
    CreditDesc,
}

impl SearchSort {
    pub fn parse_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "default" | "comprehensive" | "综合" => Ok(Self::Default),
            "latest" | "newest" | "create_desc" | "time" | "最新" => Ok(Self::Latest),
            "price_asc" | "price-asc" | "价格升序" => Ok(Self::PriceAsc),
            "price_desc" | "price-desc" | "价格降序" => Ok(Self::PriceDesc),
            "credit_desc" | "credit" | "信用" | "信用降序" => Ok(Self::CreditDesc),
            other => Err(format!(
                "不支持的排序方式 '{}'，可选: default, latest, price_asc, price_desc, credit_desc",
                other
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Latest => "latest",
            Self::PriceAsc => "price_asc",
            Self::PriceDesc => "price_desc",
            Self::CreditDesc => "credit_desc",
        }
    }

    pub fn to_mtop_fields(&self) -> (&'static str, &'static str) {
        match self {
            Self::Default => ("", ""),
            Self::Latest => ("create", "desc"),
            Self::PriceAsc => ("price", "asc"),
            Self::PriceDesc => ("price", "desc"),
            Self::CreditDesc => ("credit", "credit_desc"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SearchQuery {
    pub query: String,
    pub page: u32,
    pub limit: u32,
    pub sort: SearchSort,
    pub min_price: Option<f64>,
    pub max_price: Option<f64>,
    pub personal_only: bool,
    pub free_shipping: bool,
    pub publish_days: Option<u8>,
    pub quick_filters: Vec<String>,
}

impl SearchQuery {
    pub fn normalized_page(&self) -> u32 {
        self.page.max(1)
    }

    pub fn normalized_limit(&self) -> u32 {
        let l = if self.limit == 0 {
            SEARCH_LIMIT_DEFAULT
        } else {
            self.limit
        };
        l.clamp(1, SEARCH_LIMIT_MAX)
    }

    pub fn build_mtop_data(&self) -> Value {
        let (sort_field, sort_value) = self.sort.to_mtop_fields();

        let mut filter_parts: Vec<String> = Vec::new();
        if self.min_price.is_some() || self.max_price.is_some() {
            let from = self.min_price.map(format_price_bound).unwrap_or_default();
            let to = self.max_price.map(format_price_bound).unwrap_or_default();
            filter_parts.push(format!("priceRange:{},{}", from, to));
        }
        if let Some(days) = self.publish_days {
            if matches!(days, 1 | 3 | 7 | 14) {
                filter_parts.push(format!("publishDays:{}", days));
            }
        }

        let mut qf: Vec<String> = Vec::new();
        if self.personal_only {
            qf.push("filterPersonal".to_string());
        }
        if self.free_shipping {
            qf.push("filterFreePostage".to_string());
        }
        for raw_f in &self.quick_filters {
            let trimmed = raw_f.trim();
            if !trimmed.is_empty() && !qf.iter().any(|x| x == trimmed) {
                qf.push(trimmed.to_string());
            }
        }
        if !qf.is_empty() {
            filter_parts.push(format!("quickFilter:{}", qf.join(",")));
        }

        let search_filter: String = filter_parts.iter().map(|p| format!("{};", p)).collect();
        let from_filter = !sort_field.is_empty()
            || !sort_value.is_empty()
            || !search_filter.is_empty();

        // Request at most 30 rows per page; fetch enough rows to survive ad filtering.
        let rows_per_page = self.normalized_limit().clamp(10, SEARCH_LIMIT_MAX);

        json!({
            "pageNumber": self.normalized_page(),
            "keyword": self.query.trim(),
            "fromFilter": from_filter,
            "rowsPerPage": rows_per_page,
            "sortField": sort_field,
            "sortValue": sort_value,
            "searchReqFromPage": "pcSearch",
            "customDistance": "",
            "gps": "",
            "customGps": "",
            "propValueStr": {
                "searchFilter": search_filter
            },
            "extraFilterValue": "{}",
            "userPositionJson": "{}"
        })
    }
}

fn format_price_bound(v: f64) -> String {
    if !v.is_finite() || v < 0.0 {
        return String::new();
    }
    if (v.fract()).abs() < 1e-9 {
        format!("{}", v as i64)
    } else {
        format!("{:.2}", v)
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_string()
    }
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

/// Global async serial rate-limiter for MTOP requests.
/// Ensures strictly serialized MTOP requests with a random jitter interval between calls.
pub struct MtopRateLimiter {
    last_request: Mutex<Option<Instant>>,
    min_interval_ms: u64,
    max_interval_ms: u64,
}

impl MtopRateLimiter {
    pub fn new(min_interval_ms: u64, max_interval_ms: u64) -> Self {
        let hi = max_interval_ms.max(min_interval_ms);
        Self {
            last_request: Mutex::new(None),
            min_interval_ms,
            max_interval_ms: hi,
        }
    }

    pub async fn wait_turn(&self) {
        let mut guard = self.last_request.lock().await;
        if let Some(prev) = *guard {
            let jitter_ms = if self.min_interval_ms == self.max_interval_ms {
                self.min_interval_ms
            } else {
                let mut rng = rand::thread_rng();
                rng.gen_range(self.min_interval_ms..=self.max_interval_ms)
            };
            let target = Duration::from_millis(jitter_ms);
            let elapsed = prev.elapsed();
            if elapsed < target {
                let wait = target - elapsed;
                debug!("MTOP 限速门控等待 {}ms", wait.as_millis());
                tokio::time::sleep(wait).await;
            }
        }
        *guard = Some(Instant::now());
    }
}

pub struct MtopClient {
    http: Client,
    cookies: Arc<CookieStore>,
    rate_limiter: MtopRateLimiter,
}

impl MtopClient {
    pub fn new(http: Client, cookies: Arc<CookieStore>) -> Self {
        Self::with_rate_limit(http, cookies, DEFAULT_MIN_INTERVAL_MS, DEFAULT_MAX_INTERVAL_MS)
    }

    pub fn with_rate_limit(
        http: Client,
        cookies: Arc<CookieStore>,
        min_interval_ms: u64,
        max_interval_ms: u64,
    ) -> Self {
        Self {
            http,
            cookies,
            rate_limiter: MtopRateLimiter::new(min_interval_ms, max_interval_ms),
        }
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
        // Enforce global async serial rate limiting (1.5s–3.0s random jitter between MTOP requests).
        self.rate_limiter.wait_turn().await;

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
        let location = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();

        if status.as_u16() == 401
            || location.contains("passport.goofish.com")
            || location.contains("login")
        {
            return Err(MtopError::AuthRequired(format!(
                "{} 返回未登录/重定向 (HTTP {})",
                api, status
            )));
        }
        if status.as_u16() == 429 {
            return Err(MtopError::RateLimited(format!(
                "{} 触发频率限制 (HTTP 429)，已立即熔断",
                api
            )));
        }
        if status.as_u16() == 403
            || location.contains("sec.taobao.com")
            || location.contains("punish")
            || location.contains("captcha")
        {
            return Err(MtopError::CaptchaRequired(format!(
                "{} 触发人机/滑块风控 (HTTP {})，已立即熔断",
                api, status
            )));
        }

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

        match serde_json::from_str::<Value>(&body_text) {
            Ok(v) => Ok(v),
            Err(e) => {
                if body_text.contains("滑动验证")
                    || body_text.contains("人机验证")
                    || body_text.contains("安全验证")
                    || body_text.contains("验证码")
                    || body_text.contains("punish")
                {
                    return Err(MtopError::CaptchaRequired(format!(
                        "{} 返回验证页，已立即熔断，请人工通过验证或更新 Cookie",
                        api
                    )));
                }
                if body_text.contains("请登录") || body_text.contains("扫码登录") {
                    return Err(MtopError::AuthRequired(format!(
                        "{} 返回登录页，请重新扫码",
                        api
                    )));
                }
                Err(MtopError::Upstream(format!(
                    "{} 返回非 JSON ({}): {}",
                    api,
                    e,
                    &body_text[..body_text.len().min(200)]
                )))
            }
        }
    }

    pub(crate) fn classify_ret(payload: &Value) -> Result<(), (&'static str, String)> {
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
        let data_url = payload
            .get("data")
            .and_then(|d| d.get("url"))
            .and_then(|u| u.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if upper.contains("FAIL_SYS_TOKEN") {
            return Err(("TOKEN_EXPIRED", ret_joined));
        }
        if upper.contains("RGV587")
            || upper.contains("USER_VALIDATE")
            || upper.contains("VALIDATE")
            || upper.contains("PUNISH")
            || upper.contains("CAPTCHA")
            || ret_joined.contains("滑块")
            || ret_joined.contains("验证")
            || data_url.contains("sec.taobao.com")
            || data_url.contains("punish")
            || data_url.contains("captcha")
        {
            return Err(("CAPTCHA_REQUIRED", ret_joined));
        }
        if upper.contains("FLOW_CONTROL")
            || upper.contains("RATE_LIMIT")
            || upper.contains("TRAFFIC_LIMIT")
            || upper.contains("ILLEGAL_ACCESS")
            || upper.contains("ACCESS_DENIED")
            || ret_joined.contains("被挤爆")
            || ret_joined.contains("过于频繁")
        {
            return Err(("RATE_LIMITED", ret_joined));
        }
        if upper.contains("SESSION")
            || upper.contains("LOGIN")
            || ret_joined.contains("未登录")
            || ret_joined.contains("登录")
            || data_url.contains("login")
        {
            return Err(("AUTH_REQUIRED", ret_joined));
        }
        Err(("UPSTREAM", ret_joined))
    }

    fn map_classified_err(api: &str, kind: &str, msg: String) -> MtopError {
        match kind {
            "CAPTCHA_REQUIRED" => {
                crate::auth_history::record(
                    "captcha_triggered",
                    "risk_control",
                    false,
                    format!("{}: {}", api, msg),
                );
                MtopError::CaptchaRequired(format!(
                    "触发闲鱼风控/滑块验证，已立即熔断 ({})",
                    msg
                ))
            }
            "RATE_LIMITED" => MtopError::RateLimited(format!(
                "触发闲鱼限流/拒绝访问，已立即熔断 ({})",
                msg
            )),
            "AUTH_REQUIRED" => {
                crate::auth_history::record(
                    "session_expired",
                    "main_cookie",
                    false,
                    format!("{}: {}", api, msg),
                );
                MtopError::AuthRequired(format!(
                    "登录态失效，请重新扫码 ({})",
                    msg
                ))
            }
            _ => MtopError::Upstream(format!("{} 返回失败: {}", api, msg)),
        }
    }

    /// Execute an MTOP request with automatic single-shot `_m_h5_tk` renewal on token expiration.
    /// Risk-control / captcha / rate-limit errors circuit-break immediately with zero retries.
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
                debug!("{} 触发令牌刷新 ({})，正在使用新 _m_h5_tk 重试一次", api, msg);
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
                    Ok(()) => {
                        crate::auth_history::record(
                            "m_h5_tk_refresh",
                            "m_h5_tk",
                            true,
                            format!("{} 触发 _m_h5_tk 自动续期成功", api),
                        );
                        Ok(second)
                    }
                    Err(("TOKEN_EXPIRED", m)) | Err(("AUTH_REQUIRED", m)) => {
                        crate::auth_history::record(
                            "session_expired",
                            "main_cookie",
                            false,
                            format!("{} 令牌刷新后仍失效: {}", api, m),
                        );
                        Err(MtopError::AuthRequired(format!(
                            "令牌刷新后仍需重新登录 ({})",
                            m
                        )))
                    }
                    Err((kind, m)) => Err(Self::map_classified_err(api, kind, m)),
                }
            }
            Err((kind, m)) => Err(Self::map_classified_err(api, kind, m)),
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

    pub async fn search_items(&self, query: &SearchQuery) -> Result<Value, MtopError> {
        if query.query.trim().is_empty() {
            return Err(MtopError::Upstream("搜索关键词不能为空".to_string()));
        }
        let data_val = serde_json::to_string(&query.build_mtop_data())
            .map_err(|e| MtopError::Upstream(format!("序列化搜索参数失败: {}", e)))?;
        let res = self
            .post_mtop(
                ITEM_SEARCH_URL,
                "mtop.taobao.idlemtopsearch.pc.search",
                "a21ybx.search.0.0",
                &data_val,
            )
            .await?;
        self.cookies.mark_active().await;
        Ok(res)
    }

    pub async fn refresh_mtop_token(&self) -> Result<Value, MtopError> {
        let res = self
            .post_mtop(
                LOGIN_USER_URL,
                "mtop.taobao.idlemessage.pc.loginuser.get",
                "a21ybx.home.0.0",
                "{}",
            )
            .await?;
        crate::auth_history::record(
            "m_h5_tk_refresh",
            "m_h5_tk",
            true,
            "loginuser.get 刷新 _m_h5_tk 成功",
        );
        Ok(res)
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

    pub async fn get_user_head(&self, user_id: Option<&str>) -> Result<Value, MtopError> {
        let data = match user_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(uid) => json!({ "self": false, "userId": uid }),
            None => json!({ "self": true }),
        };
        let res = self
            .post_mtop(
                USER_PAGE_HEAD_URL,
                "mtop.idle.web.user.page.head",
                "a21ybx.personal.0.0",
                &data.to_string(),
            )
            .await?;
        self.cookies.mark_active().await;
        Ok(res)
    }

    pub async fn get_user_items(
        &self,
        user_id: &str,
        page: u32,
        limit: u32,
    ) -> Result<Value, MtopError> {
        let uid = user_id.trim();
        if uid.is_empty() {
            return Err(MtopError::Upstream("user_id 不能为空".to_string()));
        }
        let data = json!({
            "pageNumber": page.max(1),
            "userId": uid,
            "pageSize": limit.clamp(1, SEARCH_LIMIT_MAX),
        });
        let res = self
            .post_mtop(
                USER_ITEMS_URL,
                "mtop.idle.web.xyh.item.list",
                "a21ybx.personal.0.0",
                &data.to_string(),
            )
            .await?;
        self.cookies.mark_active().await;
        Ok(res)
    }

    pub async fn get_favor_item_list(
        &self,
        page: u32,
        limit: u32,
        favor_type: &str,
    ) -> Result<Value, MtopError> {
        let ftype = match favor_type.trim().to_ascii_uppercase().as_str() {
            "" | "DEFAULT" | "ALL" => "DEFAULT",
            "REDUCE" => "REDUCE",
            "VALID" => "VALID",
            "INVALID" => "INVALID",
            other => {
                return Err(MtopError::Upstream(format!(
                    "不支持的收藏类型 '{}'，可选: DEFAULT, REDUCE, VALID, INVALID",
                    other
                )))
            }
        };
        let data = json!({
            "pageNumber": page.max(1),
            "rowsPerPage": limit.clamp(1, SEARCH_LIMIT_MAX),
            "type": ftype,
        });
        let res = self
            .post_mtop(
                FAVOR_ITEM_LIST_URL,
                "mtop.taobao.idle.web.favor.item.list",
                "a21ybx.personal.0.0",
                &data.to_string(),
            )
            .await?;
        self.cookies.mark_active().await;
        Ok(res)
    }

    pub async fn get_bought_list(
        &self,
        page: u32,
        order_status: &str,
    ) -> Result<Value, MtopError> {
        let status = match order_status.trim().to_ascii_uppercase().as_str() {
            "" | "ALL" => "ALL",
            "NOT_PAY" => "NOT_PAY",
            "NOT_SHIP" => "NOT_SHIP",
            "SHIPPED" => "SHIPPED",
            "NOT_RATE" => "NOT_RATE",
            "REFUND" => "REFUND",
            other => {
                return Err(MtopError::Upstream(format!(
                    "不支持的订单状态 '{}'，可选: ALL, NOT_PAY, NOT_SHIP, SHIPPED, NOT_RATE, REFUND",
                    other
                )))
            }
        };
        let data = json!({
            "pageNumber": page.max(1),
            "orderStatus": status,
        });
        let res = self
            .post_mtop(
                BOUGHT_LIST_URL,
                "mtop.idle.web.trade.bought.list",
                "a21ybx.personal.0.0",
                &data.to_string(),
            )
            .await?;
        self.cookies.mark_active().await;
        Ok(res)
    }

    pub async fn get_im_login_token(&self, device_id: &str) -> Result<Value, MtopError> {
        let data = json!({
            "appKey": crate::im::IM_APP_KEY,
            "deviceId": device_id,
        });
        let res = self
            .post_mtop(
                IM_LOGIN_TOKEN_URL,
                "mtop.taobao.idlemessage.pc.login.token",
                "a21ybx.im.0.0",
                &data.to_string(),
            )
            .await?;
        crate::auth_history::record(
            "im_token_issued",
            "im_token",
            true,
            "私聊 IM 临时 accessToken 已签发（用完即弃）",
        );
        Ok(res)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_search_query_builder_and_clamping() {
        let q = SearchQuery {
            query: "N100 ITX".to_string(),
            page: 0,
            limit: 99,
            sort: SearchSort::PriceAsc,
            min_price: Some(200.0),
            max_price: Some(600.5),
            personal_only: true,
            free_shipping: true,
            publish_days: Some(7),
            quick_filters: vec!["filterAppraise".to_string()],
        };
        assert_eq!(q.normalized_page(), 1);
        assert_eq!(q.normalized_limit(), 30);
        let data = q.build_mtop_data();
        assert_eq!(data["pageNumber"], 1);
        assert_eq!(data["rowsPerPage"], 30);
        assert_eq!(data["sortField"], "price");
        assert_eq!(data["sortValue"], "asc");
        assert_eq!(data["fromFilter"], true);
        assert_eq!(
            data["propValueStr"]["searchFilter"],
            "priceRange:200,600.5;publishDays:7;quickFilter:filterPersonal,filterFreePostage,filterAppraise;"
        );
    }

    #[test]
    fn test_classify_ret_circuit_breakers() {
        let captcha = json!({"ret": ["RGV587_ERROR::SM::哎哟喂,被挤爆啦,请稍后重试!"]});
        assert_eq!(MtopClient::classify_ret(&captcha).unwrap_err().0, "CAPTCHA_REQUIRED");

        let rate = json!({"ret": ["FAIL_SYS_FLOW_CONTROL::访问过于频繁"]});
        assert_eq!(MtopClient::classify_ret(&rate).unwrap_err().0, "RATE_LIMITED");

        let tok = json!({"ret": ["FAIL_SYS_TOKEN_EXOIRED::令牌过期"]});
        assert_eq!(MtopClient::classify_ret(&tok).unwrap_err().0, "TOKEN_EXPIRED");

        let auth = json!({"ret": ["FAIL_SYS_SESSION_EXPIRED::Session过期"]});
        assert_eq!(MtopClient::classify_ret(&auth).unwrap_err().0, "AUTH_REQUIRED");

        let ok = json!({"ret": ["SUCCESS::调用成功"]});
        assert!(MtopClient::classify_ret(&ok).is_ok());
    }

    #[tokio::test]
    async fn test_rate_limiter_serializes_with_interval() {
        let limiter = Arc::new(MtopRateLimiter::new(60, 80));
        let start = Instant::now();
        let l1 = limiter.clone();
        let l2 = limiter.clone();
        let t1 = tokio::spawn(async move { l1.wait_turn().await });
        let t2 = tokio::spawn(async move { l2.wait_turn().await });
        let _ = tokio::join!(t1, t2);
        assert!(start.elapsed() >= Duration::from_millis(55));
    }
}
