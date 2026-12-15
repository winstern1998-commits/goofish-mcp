use chrono::Utc;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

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
            if let Some(mut url) = str_at(img, &["url"]) {
                if url.starts_with("//") {
                    url = format!("https:{}", url);
                }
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
            portrait_url: str_at(seller_do, &["portraitUrl"]).map(|u| {
                if u.starts_with("//") {
                    format!("https:{}", u)
                } else {
                    u
                }
            }),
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

pub fn json_schema_value() -> Value {
    let schema = schemars::schema_for!(NormalizedItem);
    serde_json::to_value(schema).expect("failed to serialize JSON schema")
}
