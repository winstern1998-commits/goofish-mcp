use crate::mtop::{MtopClient, DEFAULT_UA};
use anyhow::{anyhow, Context, Result};
use qrcode::render::{svg, unicode};
use qrcode::QrCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const QR_GENERATE_URL: &str = "https://passport.goofish.com/newlogin/qrcode/generate.do";
const QR_QUERY_URL: &str = "https://passport.goofish.com/newlogin/qrcode/query.do";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QrSession {
    pub t: String,
    pub ck: String,
    pub code_content: String,
    pub svg: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QrPollResult {
    /// NEW | SCANED | CONFIRMED | EXPIRED | CANCELED | UNKNOWN
    pub status: String,
    pub message: String,
    pub logged_in: bool,
}

pub fn render_qr_terminal(content: &str) -> Result<String> {
    let code = QrCode::new(content.as_bytes())?;
    Ok(code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build())
}

pub fn render_qr_svg(content: &str) -> Result<String> {
    let code = QrCode::new(content.as_bytes())?;
    Ok(code
        .render::<svg::Color>()
        .min_dimensions(240, 240)
        .dark_color(svg::Color("#111827"))
        .light_color(svg::Color("#ffffff"))
        .build())
}

pub async fn generate_qr(mtop: &MtopClient) -> Result<QrSession> {
    let resp = mtop
        .http()
        .get(QR_GENERATE_URL)
        .query(&[
            ("appName", "xianyu"),
            ("fromSite", "77"),
            ("appEntrance", "web"),
            ("mainPage", "false"),
            ("isMobile", "false"),
            ("lang", "zh_CN"),
            ("bx_et", "not_loaded"),
            ("umidTag", "SERVER"),
        ])
        .header("User-Agent", DEFAULT_UA)
        .header("Referer", "https://www.goofish.com/")
        .send()
        .await
        .context("请求生成闲鱼二维码失败")?;

    let _ = mtop.cookies().absorb_set_cookies(resp.headers()).await;
    let body: Value = resp.json().await.context("解析二维码响应失败")?;
    let data = body
        .get("content")
        .and_then(|c| c.get("data"))
        .ok_or_else(|| anyhow!("生成二维码失败，返回: {}", body))?;

    let t = data
        .get("t")
        .map(|v| match v {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => String::new(),
        })
        .unwrap_or_default();
    let ck = data
        .get("ck")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let code_content = data
        .get("codeContent")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    if t.is_empty() || ck.is_empty() || code_content.is_empty() {
        return Err(anyhow!("二维码字段不完整: {}", body));
    }

    let svg = render_qr_svg(&code_content)?;
    Ok(QrSession {
        t,
        ck,
        code_content,
        svg,
    })
}

pub async fn poll_qr(mtop: &MtopClient, t: &str, ck: &str) -> Result<QrPollResult> {
    let cookie_header = mtop.cookies().cookie_header().await;
    let mut req = mtop
        .http()
        .post(QR_QUERY_URL)
        .query(&[("appName", "xianyu"), ("fromSite", "77")])
        .header("User-Agent", DEFAULT_UA)
        .header("Referer", "https://www.goofish.com/")
        .header("Origin", "https://www.goofish.com")
        .form(&[
            ("appName", "xianyu"),
            ("fromSite", "77"),
            ("t", t),
            ("ck", ck),
            ("appEntrance", "web"),
            ("mainPage", "false"),
            ("isMobile", "false"),
            ("lang", "zh_CN"),
            ("umidTag", "SERVER"),
            ("isIframe", "true"),
            ("defaultView", "qrcode"),
            ("bx_et", "not_loaded"),
        ]);

    if !cookie_header.is_empty() {
        req = req.header("Cookie", cookie_header);
    }

    let resp = req.send().await.context("查询扫码状态失败")?;
    let _ = mtop.cookies().absorb_set_cookies(resp.headers()).await;
    let body: Value = resp.json().await.context("解析扫码状态响应失败")?;
    let data = body.get("content").and_then(|c| c.get("data"));
    let status = data
        .and_then(|d| d.get("qrCodeStatus"))
        .and_then(|s| s.as_str())
        .unwrap_or("UNKNOWN")
        .to_string();

    match status.as_str() {
        "CONFIRMED" => {
            crate::auth_history::record("login_qr", "main_cookie", true, "扫码登录成功，主登录态生效");
            // Warm up MTOP cookies (_m_h5_tk / _m_h5_tk_enc) immediately after login
            let _ = mtop.refresh_mtop_token().await;
            mtop.cookies().mark_active().await;
            Ok(QrPollResult {
                status,
                message: "扫码登录成功，Cookie 与 _m_h5_tk 已自动保存".to_string(),
                logged_in: true,
            })
        }
        "SCANED" => Ok(QrPollResult {
            status,
            message: "已扫描，请在手机闲鱼 App 上点击确认登录".to_string(),
            logged_in: false,
        }),
        "NEW" => Ok(QrPollResult {
            status,
            message: "等待扫码...".to_string(),
            logged_in: false,
        }),
        "EXPIRED" => Ok(QrPollResult {
            status,
            message: "二维码已过期，请刷新重新生成".to_string(),
            logged_in: false,
        }),
        "CANCELED" => Ok(QrPollResult {
            status,
            message: "已取消登录".to_string(),
            logged_in: false,
        }),
        _ => Ok(QrPollResult {
            status,
            message: format!("当前状态: {}", body),
            logged_in: false,
        }),
    }
}
