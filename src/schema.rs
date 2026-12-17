use crate::mtop::SearchQuery;
use chrono::Utc;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;

/// Normalized Xianyu (Goofish) item payload returned to Agents and CLI callers.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NormalizedItem {
    /// Numeric Xianyu item ID.
    pub item_id: String,
    /// Canonical web URL for this item.
    pub canonical_url: String,
    /// Original input text or URL supplied by the caller.
    pub source_input: String,
    /// UTC timestamp (RFC3339) when this item was fetched.
    pub fetched_at: String,
    /// Item title (falls back to share text title if upstream omits it).
    pub title: String,
    /// Plain-text item description written by the seller.
    pub description: String,
    /// Numeric upstream item status code (e.g. 0 = on sale, 1 = sold/off-shelf; upstream may vary).
    pub item_status: Option<i64>,
    /// Human-readable item status string if provided by upstream.
    pub item_status_text: Option<String>,
    /// Publish timestamp in milliseconds since Unix epoch.
    pub created_at_ms: Option<i64>,
    /// Publish date string (e.g. YYYY-MM-DD) if provided.
    pub created_date: Option<String>,
    /// Category ID and name if available.
    pub category_id: Option<i64>,
    pub category_name: Option<String>,
    /// Condition / brand / service labels extracted from itemLabelExtList and cpvLabels.
    pub labels: Vec<String>,
    /// Pricing, shipping fee, inventory, and multi-SKU breakdown.
    pub price: PriceInfo,
    /// Engagement counters (views, wants, favorites).
    pub engagement: EngagementInfo,
    /// Full-resolution image URLs (no base64).
    pub images: Vec<ImageInfo>,
    /// Optional local paths when --download-images is requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub downloaded_images: Option<Vec<String>>,
    /// Seller profile, activity, and credit indicators.
    pub seller: SellerInfo,
    /// Optional Xianyu inspection service ("验货宝") metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub appraise: Option<AppraiseInfo>,
    /// Optional raw upstream `data` JSON (included only when raw=true).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PriceInfo {
    /// Currency code, always CNY for Xianyu.
    pub currency: String,
    /// Current listed price string (yuan), e.g. "299.00".
    pub current: Option<String>,
    /// Original price string (yuan) if provided.
    pub original: Option<String>,
    /// Minimum price string across SKUs if multi-SKU.
    pub min: Option<String>,
    /// Maximum price string across SKUs if multi-SKU.
    pub max: Option<String>,
    /// Shipping / transport fee string (yuan), e.g. "0.00" means free shipping.
    pub transport_fee: Option<String>,
    /// Available quantity.
    pub quantity: Option<i64>,
    /// Sold count if present.
    pub sold_count: Option<i64>,
    /// Multi-specification SKU list (empty for single-item listings).
    pub skus: Vec<SkuInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SkuInfo {
    pub sku_id: String,
    /// Price in yuan formatted as decimal string (converted from priceInCent).
    pub price: Option<String>,
    /// Exact price in fen (cents).
    pub price_in_cent: Option<i64>,
    pub quantity: Option<i64>,
    /// Key-value specification attributes, e.g. {"颜色": "黑色", "容量": "256G"}.
    pub attributes: serde_json::Map<String, Value>,
    /// Concatenated human-readable label for this SKU.
    pub label: String,
    pub available: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EngagementInfo {
    pub browse_count: Option<i64>,
    pub want_count: Option<i64>,
    pub collect_count: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ImageInfo {
    pub url: String,
    pub is_major: bool,
    pub width: Option<i64>,
    pub height: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SellerInfo {
    pub seller_id: Option<String>,
    pub nick: Option<String>,
    pub unique_name: Option<String>,
    pub city: Option<String>,
    pub publish_city: Option<String>,
    pub signature: Option<String>,
    pub portrait_url: Option<String>,
    pub user_reg_days: Option<i64>,
    pub has_sold_count: Option<i64>,
    pub item_count: Option<i64>,
    pub reply_ratio_24h: Option<String>,
    pub reply_interval: Option<String>,
    pub last_visit_time: Option<String>,
    pub zhima_auth: Option<bool>,
    pub zhima_level: Option<String>,
    pub credit_tag: Option<String>,
    pub identity_tags: Vec<String>,
    pub summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AppraiseInfo {
    pub version: Option<String>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub promises: Vec<String>,
}

/// Lightweight candidate item returned by Xianyu PC search (`search_xianyu_items` / `goofish search`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SearchCandidate {
    /// Numeric Xianyu item ID (can be passed directly to `parse_xianyu_item` / `goofish parse`).
    pub item_id: String,
    /// Listing title.
    pub title: String,
    /// Listed price string in CNY yuan (e.g. "299" or "299.00").
    pub price: Option<String>,
    /// Seller city or area string (e.g. "浙江 杭州").
    pub area: Option<String>,
    /// Number of users who marked "想要" (parsed integer when available).
    pub want_count: Option<i64>,
    /// Seller nickname.
    pub seller_nick: Option<String>,
    /// Concise seller / listing tags (e.g. "芝麻信用极好", "包邮", "个人闲置").
    pub seller_tags: Vec<String>,
    /// Full-resolution main image URL (no base64).
    pub main_image_url: Option<String>,
    /// Canonical Xianyu web URL (`https://www.goofish.com/item?id=<item_id>`).
    pub item_url: String,
}

/// Normalized search response returned to Agents and CLI callers.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NormalizedSearchResponse {
    /// Search keyword.
    pub query: String,
    /// Requested page number (1-indexed).
    pub page: u32,
    /// Effective limit applied (capped at 30).
    pub limit: u32,
    /// Sort mode used (`default`, `latest`, `price_asc`, `price_desc`, `credit_desc`).
    pub sort: String,
    /// Optional minimum price filter (CNY).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_price: Option<f64>,
    /// Optional maximum price filter (CNY).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_price: Option<f64>,
    /// Whether upstream indicates additional pages exist.
    pub has_next_page: bool,
    /// Number of candidate items returned in `items`.
    pub total_returned: usize,
    /// UTC timestamp (RFC3339) when this search was executed.
    pub fetched_at: String,
    /// Lightweight deduplicated candidate items.
    pub items: Vec<SearchCandidate>,
    /// Optional raw upstream `data` JSON (included only when raw=true).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<Value>,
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

fn bool_at(v: &Value, keys: &[&str]) -> Option<bool> {
    let mut cur = v;
    for k in keys {
        cur = cur.get(*k)?;
    }
    cur.as_bool()
}

fn normalize_url(url: String) -> String {
    if url.starts_with("//") {
        format!("https:{}", url)
    } else {
        url
    }
}

/// Parse Chinese want-count strings like "12人想要", "1.2万人想要", "12" into integer counts.
pub(crate) fn parse_want_count(text: &str) -> Option<i64> {
    let s = text.trim();
    if s.is_empty() {
        return None;
    }
    let mut num_buf = String::new();
    let mut seen_digit = false;
    let mut seen_dot = false;
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            num_buf.push(ch);
            seen_digit = true;
        } else if ch == '.' && seen_digit && !seen_dot {
            num_buf.push(ch);
            seen_dot = true;
        } else if seen_digit {
            break;
        }
    }
    if num_buf.is_empty() {
        return None;
    }
    let base: f64 = num_buf.parse().ok()?;
    let mult = if s.contains('万') { 10_000.0 } else { 1.0 };
    Some((base * mult).round() as i64)
}

fn extract_search_price(ex_content: &Value) -> Option<String> {
    if let Some(arr) = ex_content.get("price").and_then(|v| v.as_array()) {
        let mut combined = String::new();
        for part in arr {
            if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
                combined.push_str(t);
            }
        }
        let cleaned = combined
            .trim()
            .trim_start_matches('¥')
            .trim_start_matches('￥')
            .trim();
        if !cleaned.is_empty() {
            return Some(cleaned.to_string());
        }
    }
    str_at(ex_content, &["detailParams", "soldPrice"])
        .or_else(|| str_at(ex_content, &["priceText"]))
        .map(|s| {
            s.trim()
                .trim_start_matches('¥')
                .trim_start_matches('￥')
                .trim()
                .to_string()
        })
        .filter(|s| !s.is_empty())
}

fn collect_tag_list(group: Option<&Value>, out: &mut Vec<String>) {
    let Some(arr) = group
        .and_then(|g| g.get("tagList"))
        .and_then(|v| v.as_array())
    else {
        return;
    };
    for tag in arr {
        if let Some(raw_text) = str_at(tag, &["data", "content"]) {
            let text = match raw_text.as_str() {
                "freeShippingIcon" => "包邮".to_string(),
                _ => raw_text,
            };
            if !out.contains(&text) {
                out.push(text);
            }
        }
    }
}

fn is_recommend_flag(v: &Value) -> bool {
    match v.get("isRecommend") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s == "true" || s == "1",
        Some(Value::Number(n)) => n.as_i64() == Some(1),
        _ => false,
    }
}

pub fn normalize_search_results(
    query: &SearchQuery,
    raw_response: &Value,
    include_raw: bool,
) -> NormalizedSearchResponse {
    let data = raw_response.get("data").unwrap_or(raw_response);
    let limit = query.normalized_limit() as usize;
    let mut items = Vec::new();
    let mut seen_ids = HashSet::new();

    if let Some(result_list) = data.get("resultList").and_then(|v| v.as_array()) {
        for entry in result_list {
            if items.len() >= limit {
                break;
            }
            let Some(row) = entry.get("data") else {
                continue;
            };
            let Some(main) = row.get("item").and_then(|i| i.get("main")) else {
                continue;
            };
            let Some(ex_content) = main.get("exContent") else {
                continue;
            };
            let click_args = main
                .get("clickParam")
                .and_then(|c| c.get("args"))
                .unwrap_or(&Value::Null);

            // Skip ads & non-item recommendation cards.
            if bool_at(ex_content, &["isAliMaMaAD"]) == Some(true) {
                continue;
            }
            if let Some(biz_type) = str_at(click_args, &["biz_type"]) {
                if biz_type != "item" {
                    continue;
                }
            }
            if is_recommend_flag(entry)
                || is_recommend_flag(row)
                || is_recommend_flag(main)
                || is_recommend_flag(ex_content)
            {
                continue;
            }

            let Some(item_id) = str_at(ex_content, &["itemId"])
                .or_else(|| str_at(ex_content, &["detailParams", "itemId"]))
                .or_else(|| str_at(click_args, &["item_id"]))
                .or_else(|| str_at(row, &["id"]))
            else {
                continue;
            };

            if !seen_ids.insert(item_id.clone()) {
                continue;
            }

            let title = str_at(ex_content, &["title"])
                .or_else(|| str_at(ex_content, &["detailParams", "title"]))
                .or_else(|| str_at(row, &["title"]))
                .unwrap_or_default();
            if title.is_empty() {
                continue;
            }

            let price = extract_search_price(ex_content);
            let area = str_at(ex_content, &["area"]);

            let seller_nick = str_at(ex_content, &["userNickName"])
                .or_else(|| str_at(ex_content, &["userNick"]))
                .or_else(|| str_at(ex_content, &["detailParams", "userNick"]));

            let mut seller_tags = Vec::new();
            if let Some(ident) = str_at(ex_content, &["userIdentityShow"]) {
                seller_tags.push(ident);
            }
            collect_tag_list(ex_content.get("userFishShopLabel"), &mut seller_tags);
            if let Some(fish_tags) = ex_content.get("fishTags") {
                for key in ["r1", "r2", "r3", "r4", "r5"] {
                    collect_tag_list(fish_tags.get(key), &mut seller_tags);
                }
            }

            let tag_want = seller_tags
                .iter()
                .find(|t| t.contains("想要"))
                .and_then(|t| parse_want_count(t));
            let arg_want = i64_at(click_args, &["wantNum"]).filter(|&n| n > 0);
            let field_want = str_at(ex_content, &["want"]).and_then(|w| parse_want_count(&w));
            let want_count = tag_want
                .or(arg_want)
                .or(field_want)
                .or_else(|| i64_at(click_args, &["wantNum"]));

            let main_image_url = str_at(ex_content, &["picUrl"]).map(normalize_url);
            let item_url = format!("https://www.goofish.com/item?id={}", item_id);

            items.push(SearchCandidate {
                item_id,
                title,
                price,
                area,
                want_count,
                seller_nick,
                seller_tags,
                main_image_url,
                item_url,
            });
        }
    }

    let has_next_page = bool_at(data, &["resultInfo", "hasNextPage"])
        .or_else(|| bool_at(data, &["resultInfo", "searchResControlFields", "nextPage"]))
        .unwrap_or(false);

    let total_returned = items.len();

    NormalizedSearchResponse {
        query: query.query.trim().to_string(),
        page: query.normalized_page(),
        limit: query.normalized_limit(),
        sort: query.sort.as_str().to_string(),
        min_price: query.min_price,
        max_price: query.max_price,
        has_next_page,
        total_returned,
        fetched_at: Utc::now().to_rfc3339(),
        items,
        raw: if include_raw { Some(data.clone()) } else { None },
    }
}

pub fn normalize_detail(
    item_id: &str,
    canonical_url: &str,
    source_input: &str,
    fallback_title: Option<&str>,
    raw_response: &Value,
    include_raw: bool,
) -> NormalizedItem {
    let data = raw_response.get("data").unwrap_or(raw_response);
    let item_do = data.get("itemDO").unwrap_or(&Value::Null);
    let seller_do = data.get("sellerDO").unwrap_or(&Value::Null);

    let title = str_at(item_do, &["title"])
        .or_else(|| fallback_title.map(|s| s.to_string()))
        .unwrap_or_default();
    let description = str_at(item_do, &["desc"])
        .or_else(|| str_at(item_do, &["richTextDesc"]))
        .unwrap_or_default();

    // Labels from itemLabelExtList and cpvLabels
    let mut labels = Vec::new();
    if let Some(arr) = item_do.get("itemLabelExtList").and_then(|v| v.as_array()) {
        for entry in arr {
            if let Some(t) = str_at(entry, &["text"]) {
                if !labels.contains(&t) {
                    labels.push(t);
                }
            }
        }
    }
    if let Some(arr) = item_do.get("cpvLabels").and_then(|v| v.as_array()) {
        for entry in arr {
            let prop = str_at(entry, &["propertyName"]);
            let val = str_at(entry, &["valueName"]).or_else(|| str_at(entry, &["text"]));
            let combined = match (prop, val) {
                (Some(p), Some(v)) => Some(format!("{}: {}", p, v)),
                (None, Some(v)) => Some(v),
                _ => None,
            };
            if let Some(t) = combined {
                if !labels.contains(&t) {
                    labels.push(t);
                }
            }
        }
    }

    // Images
    let mut images = Vec::new();
    if let Some(arr) = item_do.get("imageInfos").and_then(|v| v.as_array()) {
        for img in arr {
            if let Some(url) = str_at(img, &["url"]).map(normalize_url) {
                images.push(ImageInfo {
                    url,
                    is_major: bool_at(img, &["major"]).unwrap_or(false),
                    width: i64_at(img, &["widthSize"]),
                    height: i64_at(img, &["heightSize"]),
                });
            }
        }
    }

    // SKUs
    let mut skus = Vec::new();
    let sku_arr = item_do
        .get("skuList")
        .or_else(|| item_do.get("idleItemSkuList"))
        .and_then(|v| v.as_array());
    if let Some(arr) = sku_arr {
        for row in arr {
            let sku_id = str_at(row, &["skuId"]).unwrap_or_default();
            let price_in_cent = i64_at(row, &["priceInCent"]);
            let price = price_in_cent.map(|c| format!("{}.{:02}", c / 100, (c % 100).abs()));
            let quantity = i64_at(row, &["quantity"]);
            let mut attributes = serde_json::Map::new();
            let mut label_parts = Vec::new();
            let mut disabled = false;
            if let Some(props) = row.get("propertyList").and_then(|v| v.as_array()) {
                for p in props {
                    if bool_at(p, &["enabled"]) == Some(false) {
                        disabled = true;
                    }
                    let k = str_at(p, &["propertyText"]).unwrap_or_else(|| "规格".to_string());
                    let v = str_at(p, &["actualValueText"])
                        .or_else(|| str_at(p, &["valueText"]))
                        .unwrap_or_default();
                    if !v.is_empty() {
                        label_parts.push(v.clone());
                        attributes.insert(k, Value::String(v));
                    }
                }
            }
            let available = if disabled || quantity == Some(0) {
                Some(false)
            } else if quantity.map(|q| q > 0).unwrap_or(false) {
                Some(true)
            } else {
                None
            };
            skus.push(SkuInfo {
                sku_id,
                price,
                price_in_cent,
                quantity,
                attributes,
                label: label_parts.join(" / "),
                available,
            });
        }
    }

    // Seller identity tags
    let mut identity_tags = Vec::new();
    if let Some(arr) = seller_do.get("identityTags").and_then(|v| v.as_array()) {
        for tag in arr {
            if let Some(t) = str_at(tag, &["text"]).or_else(|| str_at(tag, &["name"])) {
                if !identity_tags.contains(&t) {
                    identity_tags.push(t);
                }
            }
        }
    }
    if let Some(arr) = seller_do.get("levelTags").and_then(|v| v.as_array()) {
        for tag in arr {
            if let Some(t) = str_at(tag, &["text"]).or_else(|| str_at(tag, &["name"])) {
                if !identity_tags.contains(&t) {
                    identity_tags.push(t);
                }
            }
        }
    }

    // Appraise info (验货宝)
    let appraise = item_do.get("appraiseInfo").and_then(|ap| {
        if ap.is_null() {
            return None;
        }
        let title = str_at(ap, &["serviceDetailTitle"]);
        let description = str_at(ap, &["serviceDescription"]);
        let version = str_at(ap, &["yhbVersion"]);
        let promises = ap
            .get("servicePromiseItems")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if title.is_none() && description.is_none() && promises.is_empty() {
            None
        } else {
            Some(AppraiseInfo {
                version,
                title,
                description,
                promises,
            })
        }
    });

    NormalizedItem {
        item_id: str_at(item_do, &["itemId"]).unwrap_or_else(|| item_id.to_string()),
        canonical_url: canonical_url.to_string(),
        source_input: source_input.to_string(),
        fetched_at: Utc::now().to_rfc3339(),
        title,
        description,
        item_status: i64_at(item_do, &["itemStatus"]),
        item_status_text: str_at(item_do, &["itemStatusStr"]),
        created_at_ms: i64_at(item_do, &["gmtCreate"]),
        created_date: str_at(item_do, &["GMT_CREATE_DATE_KEY"]),
        category_id: i64_at(item_do, &["categoryId"]),
        category_name: str_at(item_do, &["itemCatDTO", "catName"])
            .or_else(|| str_at(item_do, &["itemCatDTO", "leafCatName"])),
        labels,
        price: PriceInfo {
            currency: "CNY".to_string(),
            current: str_at(item_do, &["soldPrice"]),
            original: str_at(item_do, &["originalPrice"]),
            min: str_at(item_do, &["minPrice"]),
            max: str_at(item_do, &["maxPrice"]),
            transport_fee: str_at(item_do, &["transportFee"]),
            quantity: i64_at(item_do, &["quantity"]),
            sold_count: i64_at(item_do, &["soldCnt"]),
            skus,
        },
        engagement: EngagementInfo {
            browse_count: i64_at(item_do, &["browseCnt"]),
            want_count: i64_at(item_do, &["wantCnt"]),
            collect_count: i64_at(item_do, &["collectCnt"]),
        },
        images,
        downloaded_images: None,
        seller: SellerInfo {
            seller_id: str_at(seller_do, &["sellerId"]),
            nick: str_at(seller_do, &["nick"]),
            unique_name: str_at(seller_do, &["uniqueName"]),
            city: str_at(seller_do, &["city"]),
            publish_city: str_at(seller_do, &["publishCity"]),
            signature: str_at(seller_do, &["signature"]),
            portrait_url: str_at(seller_do, &["portraitUrl"]).map(normalize_url),
            user_reg_days: i64_at(seller_do, &["userRegDay"]),
            has_sold_count: i64_at(seller_do, &["hasSoldNumInteger"]),
            item_count: i64_at(seller_do, &["itemCount"]),
            reply_ratio_24h: str_at(seller_do, &["replyRatio24h"]),
            reply_interval: str_at(seller_do, &["replyInterval"]),
            last_visit_time: str_at(seller_do, &["lastVisitTime"]),
            zhima_auth: bool_at(seller_do, &["zhimaAuth"]),
            zhima_level: str_at(seller_do, &["zhimaLevelInfo", "levelName"]),
            credit_tag: str_at(seller_do, &["idleFishCreditTag", "text"])
                .or_else(|| str_at(seller_do, &["idleFishCreditTag", "trackParams", "sellerLevel"])),
            identity_tags,
            summary: str_at(seller_do, &["xianyuSummary"]),
        },
        appraise,
        raw: if include_raw { Some(data.clone()) } else { None },
    }
}


/// Normalized seller/user profile from `mtop.idle.web.user.page.head`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NormalizedSellerProfile {
    pub user_id: Option<String>,
    pub is_self: bool,
    pub display_name: Option<String>,
    pub ip_location: Option<String>,
    pub introduction: Option<String>,
    pub avatar_url: Option<String>,
    pub followers: Option<String>,
    pub following: Option<String>,
    pub item_count: Option<String>,
    pub rate_count: Option<String>,
    pub ylz_tags: Vec<String>,
    pub shop_level: Option<String>,
    pub praise_ratio: Option<f64>,
    pub review_num: Option<i64>,
    pub shop_score: Option<f64>,
    pub fetched_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<Value>,
}

/// Lightweight item entry returned by `list_xianyu_seller_items`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SellerItemCandidate {
    pub item_id: String,
    pub title: String,
    pub price: Option<String>,
    pub item_status: Option<i64>,
    pub want_count: Option<i64>,
    pub main_image_url: Option<String>,
    pub item_url: String,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NormalizedSellerItemsResponse {
    pub user_id: String,
    pub page: u32,
    pub limit: u32,
    pub has_next_page: bool,
    pub total_returned: usize,
    pub fetched_at: String,
    pub items: Vec<SellerItemCandidate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<Value>,
}

/// Lightweight favorite item returned by `list_my_favorites`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FavoriteItem {
    pub item_id: String,
    pub title: String,
    pub price: Option<String>,
    pub original_price: Option<String>,
    pub reduce_price: Option<String>,
    pub area: Option<String>,
    pub seller_nick: Option<String>,
    pub seller_id: Option<String>,
    pub zhima_level: Option<i64>,
    pub want_count: Option<i64>,
    pub free_ship: Option<bool>,
    pub bargain: Option<bool>,
    pub item_status: Option<i64>,
    pub favor_time: Option<String>,
    pub main_image_url: Option<String>,
    pub item_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NormalizedFavoritesResponse {
    pub favor_type: String,
    pub page: u32,
    pub limit: u32,
    pub has_next_page: bool,
    pub total_count: Option<i64>,
    pub total_returned: usize,
    pub fetched_at: String,
    pub items: Vec<FavoriteItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<Value>,
}

/// Lightweight bought order summary returned by `list_my_orders`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BoughtOrderSummary {
    pub order_id: String,
    pub item_id: Option<String>,
    pub title: Option<String>,
    pub price: Option<String>,
    pub buy_amount: Option<String>,
    pub status_text: Option<String>,
    pub trade_status_enum: Option<String>,
    pub create_time: Option<String>,
    pub seller_nick: Option<String>,
    pub seller_id: Option<String>,
    pub main_image_url: Option<String>,
    pub item_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NormalizedOrdersResponse {
    pub order_status: String,
    pub page: u32,
    pub has_next_page: bool,
    pub total_count: Option<i64>,
    pub total_returned: usize,
    pub fetched_at: String,
    pub orders: Vec<BoughtOrderSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<Value>,
}

fn f64_at(v: &Value, keys: &[&str]) -> Option<f64> {
    let mut cur = v;
    for k in keys {
        cur = cur.get(*k)?;
    }
    match cur {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

pub fn normalize_seller_profile(
    requested_user_id: Option<&str>,
    raw_response: &Value,
    include_raw: bool,
) -> NormalizedSellerProfile {
    let data = raw_response.get("data").unwrap_or(raw_response);
    let base_info = data.get("baseInfo").unwrap_or(&Value::Null);
    let module = data.get("module").unwrap_or(&Value::Null);
    let base = module.get("base").unwrap_or(&Value::Null);
    let social = module.get("social").unwrap_or(&Value::Null);
    let tabs = module.get("tabs").unwrap_or(&Value::Null);
    let shop = module.get("shop").unwrap_or(&Value::Null);

    let mut ylz_tags = Vec::new();
    if let Some(arr) = base.get("ylzTags").and_then(|v| v.as_array()) {
        for tag in arr {
            if let Some(t) = str_at(tag, &["text"]) {
                if !ylz_tags.contains(&t) {
                    ylz_tags.push(t);
                }
            }
        }
    }

    NormalizedSellerProfile {
        user_id: requested_user_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| str_at(base_info, &["kcUserId"]))
            .or_else(|| str_at(base_info, &["encryptedUserId"])),
        is_self: bool_at(base_info, &["self"]).unwrap_or(requested_user_id.is_none()),
        display_name: str_at(base, &["displayName"]),
        ip_location: str_at(base, &["ipLocation"]),
        introduction: str_at(base, &["introduction"]),
        avatar_url: str_at(base, &["avatar", "avatar"]).map(normalize_url),
        followers: str_at(social, &["followers"]),
        following: str_at(social, &["following"]),
        item_count: str_at(tabs, &["item", "number"]),
        rate_count: str_at(tabs, &["rate", "number"]),
        ylz_tags,
        shop_level: str_at(shop, &["level"]),
        praise_ratio: f64_at(shop, &["praiseRatio"]),
        review_num: i64_at(shop, &["reviewNum"]),
        shop_score: f64_at(shop, &["score"]),
        fetched_at: Utc::now().to_rfc3339(),
        raw: if include_raw { Some(data.clone()) } else { None },
    }
}

pub fn normalize_seller_items(
    user_id: &str,
    page: u32,
    limit: u32,
    raw_response: &Value,
    include_raw: bool,
) -> NormalizedSellerItemsResponse {
    let data = raw_response.get("data").unwrap_or(raw_response);
    let mut items = Vec::new();
    let mut seen = HashSet::new();

    if let Some(arr) = data.get("cardList").and_then(|v| v.as_array()) {
        for entry in arr {
            if items.len() >= limit as usize {
                break;
            }
            let card = entry.get("cardData").unwrap_or(entry);
            let Some(item_id) = str_at(card, &["id"])
                .or_else(|| str_at(card, &["itemId"]))
                .or_else(|| str_at(card, &["detailParams", "itemId"]))
            else {
                continue;
            };
            if !seen.insert(item_id.clone()) {
                continue;
            }
            let title = str_at(card, &["title"])
                .or_else(|| str_at(card, &["detailParams", "title"]))
                .unwrap_or_default();
            let price = str_at(card, &["priceInfo", "price"])
                .or_else(|| str_at(card, &["price"]))
                .or_else(|| str_at(card, &["detailParams", "soldPrice"]));
            let main_image_url = str_at(card, &["picInfo", "picUrl"])
                .or_else(|| str_at(card, &["picUrl"]))
                .map(normalize_url);
            let item_status = i64_at(card, &["itemStatus"]);
            let want_count = i64_at(card, &["wantNum"])
                .or_else(|| str_at(card, &["want"]).and_then(|w| parse_want_count(&w)));

            let mut tags = Vec::new();
            if let Some(tag_arr) = card.get("itemLabelExtList").and_then(|v| v.as_array()) {
                for t in tag_arr {
                    if let Some(txt) = str_at(t, &["text"]) {
                        if !tags.contains(&txt) {
                            tags.push(txt);
                        }
                    }
                }
            }
            let item_url = format!("https://www.goofish.com/item?id={}", item_id);
            items.push(SellerItemCandidate {
                item_id,
                title,
                price,
                item_status,
                want_count,
                main_image_url,
                item_url,
                tags,
            });
        }
    }

    let has_next_page = bool_at(data, &["nextPage"]).unwrap_or(false);
    let total_returned = items.len();
    NormalizedSellerItemsResponse {
        user_id: user_id.trim().to_string(),
        page: page.max(1),
        limit,
        has_next_page,
        total_returned,
        fetched_at: Utc::now().to_rfc3339(),
        items,
        raw: if include_raw { Some(data.clone()) } else { None },
    }
}

pub fn normalize_favorites(
    favor_type: &str,
    page: u32,
    limit: u32,
    raw_response: &Value,
    include_raw: bool,
) -> NormalizedFavoritesResponse {
    let data = raw_response.get("data").unwrap_or(raw_response);
    let mut items = Vec::new();

    if let Some(arr) = data.get("items").and_then(|v| v.as_array()) {
        for it in arr {
            if items.len() >= limit as usize {
                break;
            }
            let Some(item_id) = str_at(it, &["id"]).or_else(|| str_at(it, &["longItemId"])) else {
                continue;
            };
            let title = str_at(it, &["title"]).unwrap_or_default();
            let area = match (str_at(it, &["province"]), str_at(it, &["city"])) {
                (Some(p), Some(c)) if p != c => Some(format!("{} {}", p, c)),
                (Some(p), _) => Some(p),
                (None, Some(c)) => Some(c),
                _ => str_at(it, &["area"]),
            };
            let item_url = format!("https://www.goofish.com/item?id={}", item_id);
            items.push(FavoriteItem {
                item_id,
                title,
                price: str_at(it, &["price"]),
                original_price: str_at(it, &["originalPrice"]),
                reduce_price: str_at(it, &["reducePrice"]),
                area,
                seller_nick: str_at(it, &["userNick"]),
                seller_id: str_at(it, &["userId"]),
                zhima_level: i64_at(it, &["zhimaLevel"]),
                want_count: i64_at(it, &["wantUv"]),
                free_ship: bool_at(it, &["freeShip"]),
                bargain: bool_at(it, &["bargain"]),
                item_status: i64_at(it, &["itemStatus"]),
                favor_time: str_at(it, &["favorTime"]),
                main_image_url: str_at(it, &["picUrl"]).map(normalize_url),
                item_url,
            });
        }
    }

    let has_next_page = bool_at(data, &["nextPage"]).unwrap_or(false);
    let total_count = i64_at(data, &["totalCount"]);
    let total_returned = items.len();
    NormalizedFavoritesResponse {
        favor_type: favor_type.to_ascii_uppercase(),
        page: page.max(1),
        limit,
        has_next_page,
        total_count,
        total_returned,
        fetched_at: Utc::now().to_rfc3339(),
        items,
        raw: if include_raw { Some(data.clone()) } else { None },
    }
}

pub fn normalize_orders(
    order_status: &str,
    page: u32,
    raw_response: &Value,
    include_raw: bool,
) -> NormalizedOrdersResponse {
    let data = raw_response.get("data").unwrap_or(raw_response);
    let mut orders = Vec::new();

    if let Some(arr) = data.get("items").and_then(|v| v.as_array()) {
        for o in arr {
            let common = o.get("commonData").unwrap_or(&Value::Null);
            let head = o.get("head").and_then(|h| h.get("data")).unwrap_or(&Value::Null);
            let content = o.get("content").and_then(|c| c.get("data")).unwrap_or(&Value::Null);
            let detail = content.get("detailInfo").unwrap_or(&Value::Null);
            let price_info = content.get("priceInfo").unwrap_or(&Value::Null);
            let user_info = head.get("userInfo").unwrap_or(&Value::Null);

            let Some(order_id) = str_at(common, &["orderIdStr"]).or_else(|| str_at(common, &["orderId"])) else {
                continue;
            };
            let item_id = str_at(common, &["itemId"]);
            let item_url = item_id
                .as_ref()
                .map(|id| format!("https://www.goofish.com/item?id={}", id));

            orders.push(BoughtOrderSummary {
                order_id,
                item_id,
                title: str_at(detail, &["auctionTitle"]),
                price: str_at(price_info, &["price"])
                    .or_else(|| str_at(price_info, &["auctionPriceDesc"])),
                buy_amount: str_at(price_info, &["buyAmount"]),
                status_text: str_at(head, &["statusViewMsg"]),
                trade_status_enum: str_at(common, &["tradeStatusEnum"]),
                create_time: str_at(head, &["createTime"]),
                seller_nick: str_at(user_info, &["userNick"]),
                seller_id: str_at(user_info, &["userId"])
                    .or_else(|| str_at(common, &["peerUserId"])),
                main_image_url: str_at(detail, &["auctionPic"]).map(normalize_url),
                item_url,
            });
        }
    }

    let has_next_page = bool_at(data, &["nextPage"])
        .or_else(|| str_at(data, &["nextPage"]).map(|s| s.eq_ignore_ascii_case("true")))
        .unwrap_or(false);
    let total_count = i64_at(data, &["totalCount"]);
    let total_returned = orders.len();
    NormalizedOrdersResponse {
        order_status: order_status.to_ascii_uppercase(),
        page: page.max(1),
        has_next_page,
        total_count,
        total_returned,
        fetched_at: Utc::now().to_rfc3339(),
        orders,
        raw: if include_raw { Some(data.clone()) } else { None },
    }
}

pub fn json_schema_value() -> Value {
    let schema = schemars::schema_for!(NormalizedItem);
    serde_json::to_value(schema).expect("failed to serialize JSON schema")
}

pub fn search_json_schema_value() -> Value {
    let schema = schemars::schema_for!(NormalizedSearchResponse);
    serde_json::to_value(schema).expect("failed to serialize search JSON schema")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mtop::SearchSort;
    use serde_json::json;

    #[test]
    fn test_parse_want_count() {
        assert_eq!(parse_want_count("15人想要"), Some(15));
        assert_eq!(parse_want_count("1.2万人想要"), Some(12000));
        assert_eq!(parse_want_count("0人想要"), Some(0));
        assert_eq!(parse_want_count(""), None);
    }

    #[test]
    fn test_normalize_search_results_filters_ads_and_dedups() {
        let q = SearchQuery {
            query: "N100 ITX".to_string(),
            page: 1,
            limit: 5,
            sort: SearchSort::Default,
            min_price: None,
            max_price: None,
            personal_only: false,
            free_shipping: false,
            publish_days: None,
            quick_filters: vec![],
        };
        let raw = json!({
            "data": {
                "resultInfo": { "hasNextPage": true },
                "resultList": [
                    {
                        "data": {
                            "item": {
                                "main": {
                                    "clickParam": { "args": { "biz_type": "item", "wantNum": "23" } },
                                    "exContent": {
                                        "itemId": "111222333",
                                        "title": "N100 ITX 软路由主板 自用",
                                        "price": [{ "text": "¥" }, { "text": "499" }],
                                        "area": "浙江 杭州",
                                        "userNickName": "个人卖家A",
                                        "picUrl": "//img.alicdn.com/bao/uploaded/i1/test.jpg",
                                        "isAliMaMaAD": false,
                                        "fishTags": {
                                            "r1": { "tagList": [{ "data": { "content": "包邮" } }] },
                                            "r3": { "tagList": [{ "data": { "content": "芝麻信用极好" } }] }
                                        }
                                    }
                                }
                            }
                        }
                    },
                    {
                        "data": {
                            "item": {
                                "main": {
                                    "clickParam": { "args": { "biz_type": "item" } },
                                    "exContent": {
                                        "itemId": "999888777",
                                        "title": "广告推广",
                                        "price": [{ "text": "99" }],
                                        "isAliMaMaAD": true
                                    }
                                }
                            }
                        }
                    },
                    {
                        "data": {
                            "item": {
                                "main": {
                                    "clickParam": { "args": { "biz_type": "item" } },
                                    "exContent": {
                                        "itemId": "111222333",
                                        "title": "重复项",
                                        "price": [{ "text": "499" }]
                                    }
                                }
                            }
                        }
                    }
                ]
            }
        });

        let norm = normalize_search_results(&q, &raw, false);
        assert_eq!(norm.total_returned, 1);
        assert!(norm.has_next_page);
        let item = &norm.items[0];
        assert_eq!(item.item_id, "111222333");
        assert_eq!(item.price.as_deref(), Some("499"));
        assert_eq!(item.want_count, Some(23));
        assert_eq!(item.area.as_deref(), Some("浙江 杭州"));
        assert_eq!(item.seller_nick.as_deref(), Some("个人卖家A"));
        assert_eq!(item.seller_tags, vec!["包邮", "芝麻信用极好"]);
        assert_eq!(
            item.main_image_url.as_deref(),
            Some("https://img.alicdn.com/bao/uploaded/i1/test.jpg")
        );
        assert_eq!(item.item_url, "https://www.goofish.com/item?id=111222333");
    }
}
