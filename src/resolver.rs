use anyhow::{anyhow, Context, Result};
use regex::Regex;
use reqwest::Client;
use url::Url;

const DEFAULT_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

#[derive(Debug, Clone)]
pub struct ResolvedLink {
    pub item_id: String,
    pub canonical_url: String,
    pub share_title: Option<String>,
}

/// Extract optional bracketed title from Xianyu share text, e.g. 「快来捡漏【N100处理器itx主板】」.
fn extract_share_title(input: &str) -> Option<String> {
    let re = Regex::new(r"「[^」]*?【([^】]+)】[^」]*?」").ok()?;
    if let Some(caps) = re.captures(input) {
        return Some(caps[1].trim().to_string());
    }
    let re2 = Regex::new(r"「([^」]+)」").ok()?;
    re2.captures(input).map(|c| c[1].trim().to_string())
}

/// Try to extract numeric itemId from a URL query string.
fn extract_item_id_from_url(raw_url: &str) -> Option<String> {
    if let Ok(parsed) = Url::parse(raw_url) {
        for (k, v) in parsed.query_pairs() {
            if (k == "itemId" || k == "id") && v.chars().all(|c| c.is_ascii_digit()) && v.len() >= 6 {
                return Some(v.into_owned());
            }
        }
    }
    let re = Regex::new(r"(?:[?&](?:itemId|id)=)(\d{6,})").ok()?;
    re.captures(raw_url).map(|c| c[1].to_string())
}

/// Resolve raw item ID, direct goofish URL, or Xianyu share text containing m.tb.cn short link.
pub async fn resolve_input(client: &Client, input: &str) -> Result<ResolvedLink> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("输入为空，请提供闲鱼分享文案、链接或商品 ID"));
    }

    let share_title = extract_share_title(trimmed);

    // Case 1: Pure numeric item ID
    if trimmed.chars().all(|c| c.is_ascii_digit()) && trimmed.len() >= 6 {
        return Ok(ResolvedLink {
            item_id: trimmed.to_string(),
            canonical_url: format!("https://www.goofish.com/item?id={}", trimmed),
            share_title,
        });
    }

    // Extract first URL from arbitrary share text
    let url_re = Regex::new(r"https?://[^\s\u{3000}「」【】<>]+")?;
    let found_url = url_re
        .find(trimmed)
        .map(|m| m.as_str().trim_end_matches(&['.', ',', ';', ')', ']', '」', '】'][..]))
        .ok_or_else(|| anyhow!("未在输入中找到有效链接或商品 ID: {}", trimmed))?;

    // Case 2: Direct URL already contains itemId/id
    if let Some(id) = extract_item_id_from_url(found_url) {
        return Ok(ResolvedLink {
            item_id: id.clone(),
            canonical_url: format!("https://www.goofish.com/item?id={}", id),
            share_title,
        });
    }

    // Case 3: Short link (e.g. https://m.tb.cn/h.xxxx?tk=...) -> fetch and inspect redirect + JS `var url = '...'`
    let resp = client
        .get(found_url)
        .header("User-Agent", DEFAULT_UA)
        .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
        .header("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
        .send()
        .await
        .with_context(|| format!("请求短链失败: {}", found_url))?;

    let final_url = resp.url().as_str().to_string();
    if let Some(id) = extract_item_id_from_url(&final_url) {
        return Ok(ResolvedLink {
            item_id: id.clone(),
            canonical_url: format!("https://www.goofish.com/item?id={}", id),
            share_title,
        });
    }

    let body = resp.text().await.unwrap_or_default();

    // Look for `var url = 'https://h5.m.goofish.com/item?...'`
    let js_url_re = Regex::new(r#"var\s+url\s*=\s*['"]([^'"]+)['"]"#)?;
    if let Some(caps) = js_url_re.captures(&body) {
        let target = &caps[1];
        if let Some(id) = extract_item_id_from_url(target) {
            return Ok(ResolvedLink {
                item_id: id.clone(),
                canonical_url: format!("https://www.goofish.com/item?id={}", id),
                share_title,
            });
        }
    }

    // Fallback: scan body for itemId= or goofish.com/item?id=
    if let Some(id) = extract_item_id_from_url(&body) {
        return Ok(ResolvedLink {
            item_id: id.clone(),
            canonical_url: format!("https://www.goofish.com/item?id={}", id),
            share_title,
        });
    }

    Err(anyhow!(
        "短链 {} 解析成功（最终 URL: {}），但未能从中提取到商品 itemId（可能短链已失效）",
        found_url,
        final_url
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_share_title() {
        let s = "【闲鱼】https://m.tb.cn/h.jF5FZ7Q?tk=FB436NdUwZx MF287 「快来捡漏【N100处理器itx主板】」";
        assert_eq!(extract_share_title(s).as_deref(), Some("N100处理器itx主板"));
    }

    #[test]
    fn test_extract_item_id_from_url() {
        let u = "https://h5.m.goofish.com/item?forceFlush=1&itemId=1102745429371&id=1102745429371";
        assert_eq!(extract_item_id_from_url(u).as_deref(), Some("1102745429371"));
    }
}
