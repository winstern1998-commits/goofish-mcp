---
name: goofish-item-parser
description: 解析闲鱼（Goofish）商品分享文案、m.tb.cn 短链、商品 URL 或商品 ID，获取结构化商品详情（标题、正文、价格/多规格 SKU、高清图片 URL、热度及卖家信用）。
---

# Goofish 商品解析 Skill

当用户提供闲鱼分享口令（如 `【闲鱼】https://m.tb.cn/...`）、闲鱼商品链接或商品 ID，并希望查看商品详情、价格、卖家信用或分析性价比时，使用本工具。

## 调用方式

### 方式 1：MCP 工具（优先）
- 工具名：`parse_xianyu_item`
- 参数：
  - `input`（必填，string）：直接传入用户粘贴的整段分享文案、短链、URL 或纯数字 `itemId`。
  - `include_raw`（可选，boolean，默认 `false`）：仅在需要排查上游缺失字段时设为 `true`。
- 认证检查工具：`goofish_auth_status`

### 方式 2：本地 CLI
```bash
goofish parse "<闲鱼分享文案或短链>"
```
常用可选参数：
- `--raw`：附带上游原始 MTOP `data` JSON。
- `--download-images <DIR>`：仅在需要本地查看图片文件时下载商品图；默认只返回高清图片 URL 列表，不返回 base64。

## 输出结构（JSON Schema）
完整的机器可读输出字段定义位于 `schemas/item.schema.json`（也可运行 `goofish schema` 获取）。

## 错误处理
- 若返回 `AUTH_REQUIRED` 或 `RISK_CONTROL`，说明闲鱼登录态过期或触发滑块验证：直接将返回中的 `/auth/qr` 扫码页面链接提示给用户，让用户扫码或粘贴浏览器 Cookie 后重试，不要循环重试以免加剧风控。
