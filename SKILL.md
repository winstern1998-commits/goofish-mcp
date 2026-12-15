---
name: goofish-item-parser
description: 闲鱼（Goofish）商品搜索与分享链接解析工具：支持关键词搜索精简候选列表，以及解析分享文案、m.tb.cn 短链、商品 URL 或商品 ID 获取结构化商品详情（标题、正文、价格/多规格 SKU、高清图片 URL、热度及卖家信用）。
---

# Goofish 闲鱼搜索与商品解析 Skill

当用户希望在闲鱼上找货/比价，或提供闲鱼分享口令（如 `【闲鱼】https://m.tb.cn/...`）、商品链接、商品 ID 要求查看商品详情、价格、卖家信用或分析性价比时，使用本工具。

## 推荐两段式选品工作流（重要）

为控制上下文体积并避免触发闲鱼风控，**请始终遵循以下两段式流程**：

1. **第一段：轻量搜索与初筛（`search_xianyu_items` / `goofish search`）**
   - 先拉 **1–2 页**（单次默认 20 条，硬上限 30 条，禁止无限翻页）。
   - 根据返回的轻量候选字段（`title`、`price`、`area`、`want_count`、`seller_nick`、`seller_tags`）快速剔除：
     - 引流帖、回收帖、求购帖、定金/补差价/标价 1 元等异常低价帖；
     - 明显批量铺货的商家号/搬砖号（如非必要，可传 `personal_only: true`）。
   - 初筛保留 **5–8 个**高匹配候选 `item_id`。
2. **第二段：逐一深度解析与决策（`parse_xianyu_item` / `goofish parse`）**
   - **仅对初筛出的 5–8 个候选逐一串行调用** `parse_xianyu_item`（传入 `item_id`），查看完整正文描述、多规格 SKU、高清图片 URL、卖家注册天数/历史已售/24h 回复率/芝麻信用与验货宝信息。
   - 服务端已内置全局异步串行限速门控（两次 MTOP 请求间隔 1.5–3.0 秒随机抖动），请勿并发轰炸。
   - 汇总输出**排序推荐 + 价格/成色对比 + 避坑提示**。

## 调用方式

### 方式 1：MCP 工具（优先）
- **搜索工具**：`search_xianyu_items`
  - `query`（必填，string）：搜索关键词，如 `"N100 ITX"`。
  - `page`（可选，integer，默认 `1`）：页码，建议 1–2 页。
  - `limit`（可选，integer，默认 `20`，硬上限 `30`）：返回条数。
  - `sort`（可选，string，默认 `"default"`）：`default`（综合）| `latest`（最新）| `price_asc`（价格升序）| `price_desc`（价格降序）| `credit_desc`（信用降序）。
  - `min_price` / `max_price`（可选，number）：价格区间（元）。
  - `personal_only`（可选，boolean，默认 `false`）：仅看个人闲置（`filterPersonal`）。
  - `free_shipping`（可选，boolean，默认 `false`）：仅看包邮（`filterFreePostage`）。
  - `publish_days`（可选，integer）：发布天数筛选（`1` / `3` / `7` / `14`）。
  - `quick_filters`（可选，string[]）：额外快速筛选透传（如 `filterAppraise`、`filterNew`）。
- **详情解析工具**：`parse_xianyu_item`
  - `input`（必填，string）：分享文案、短链、URL 或纯数字 `itemId`。
  - `include_raw`（可选，boolean，默认 `false`）：仅排错时开启。
- **认证检查工具**：`goofish_auth_status`

### 方式 2：本地 CLI
```bash
# 1. 搜索候选列表
goofish search "N100 ITX" --limit 20 --sort price_asc --min-price 200 --max-price 600 --personal-only

# 2. 解析候选商品详情
goofish parse "<itemId 或 闲鱼分享文案/短链>"
```
常用可选参数：
- `goofish search`：`--page`、`--limit`、`--sort`、`--min-price`、`--max-price`、`--personal-only`、`--free-shipping`、`--publish-days`、`--quick-filter`、`--raw`。
- `goofish parse`：`--raw`、`--download-images <DIR>`（默认仅返回高清图片 URL，不返回 base64）。

## 输出结构（JSON Schema）
- 商品详情 Schema：`schemas/item.schema.json`（`goofish schema`）
- 搜索结果 Schema：`schemas/search.schema.json`（`goofish schema --kind search`）

## 错误处理与风控熔断
- 若返回 `AUTH_REQUIRED`、`CAPTCHA_REQUIRED` 或 `RATE_LIMITED`，说明登录态失效、触发滑块验证（如 `RGV587_ERROR`）或上游限流，服务端已立即熔断：
  - **严禁循环重试**；
  - 将返回中的 `/auth/qr` 扫码/Cookie 更新页面提示给用户处理后再继续。
