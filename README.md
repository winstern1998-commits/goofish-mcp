# Goofish Agent Tool (Rust)

面向 Agent 的闲鱼（Goofish）商品分享短链解析工具，单二进制同时提供 **CLI / Skill** 与 **Streamable HTTP MCP Server**，内置两层 Cookie 持久化、扫码登录 Web 页以及拟人化后台保活调度。

## 核心能力

- **全格式输入解析**：直接丢入整段闲鱼分享口令（含 `m.tb.cn` JS 跳转短链）、`goofish.com` 商品链接或纯数字 `itemId`，自动提取 `itemId` 并拉取 `mtop.taobao.idle.pc.detail`。
- **双形态接入**：
  - **CLI + `SKILL.md`**：`goofish parse "<分享文本>"` 输出标准化 JSON。
  - **Streamable HTTP MCP**：`POST /mcp` 暴露 `parse_xianyu_item` 与 `goofish_auth_status`。
- **图片轻量返回**：默认只返回高清 CDN 图片 URL 列表（含主图标记与宽高），避免 base64 撑爆上下文；CLI 可按需加 `--download-images <dir>`。
- **两层 Cookie 自动续期 + 拟人化保活**：
  - `_m_h5_tk` 过期自动静默刷新并重试一次；
  - 后台按 `Asia/Shanghai` 作息（深夜 `00:30–07:30` 静默，日间早/午/晚随机 1–3 次，若 2.5 小时内已有真实查询则自动跳过）执行 `hasLogin.do` + `loginuser.get` 保活；
  - 失效时提供 `/auth/qr` 扫码页（以及滑块兜底的手动 Cookie 粘贴）。

## 常用输出字段速查（仅供参考）

> **注意**：闲鱼上游 MTOP 非官方接口的返回结构不固定，部分字段会因商品类型、卖家设置或平台改版而缺失或变化。以下为清洗后的核心字段概览，完整机器可读定义以 `schemas/item.schema.json`（或 `goofish schema`）为准，排错时可加 `--raw` 查看原包。

| 分类 | 核心字段 | 说明 |
| :--- | :--- | :--- |
| 商品基础 | `item_id`, `canonical_url`, `title`, `description`, `item_status`, `labels` | 标题、正文、状态、成色/包邮等标签 |
| 价格与规格 | `price.current`, `price.original`, `price.transport_fee`, `price.skus[]` | 当前标价、原价、运费、多规格 SKU（含 `price_in_cent` 与规格属性） |
| 图片 | `images[].url`, `images[].is_major`, `images[].width/height` | 高清图片 URL 列表（无 base64） |
| 热度 | `engagement.browse_count`, `want_count`, `collect_count` | 浏览量、想要人数、收藏数 |
| 卖家 | `seller.nick`, `city`, `user_reg_days`, `has_sold_count`, `reply_ratio_24h`, `zhima_level` | 卖家地区、注册天数、已售数、回复率、芝麻信用 |

## 快速开始

```bash
# 1. 编译（target-dir 已配置到 WSL 原生 ext4 缓存目录）
cargo build --release

# 2. 终端扫码登录（或启动服务后打开 /auth/qr 页面扫码）
/home/lee/.cache/cargo-target/goofish/release/goofish auth qr

# 3. 解析商品分享口令
/home/lee/.cache/cargo-target/goofish/release/goofish parse "【闲鱼】https://m.tb.cn/h.jF5FZ7Q?tk=FB436NdUwZx MF287 「快来捡漏【N100处理器itx主板】」"

# 4. 启动 MCP + 扫码认证 + 拟人化保活服务
/home/lee/.cache/cargo-target/goofish/release/goofish serve --host 127.0.0.1 --port 8780 --public-url https://goofish.winstern.uk:2096
```

## 部署拓扑

`外部 Agent / 客户端` → `https://goofish.winstern.uk:2096`（Cloudflare 橙云 + VPS Caddy）→ `frps` (`:7000`) ↔ 本机 WSL `frpc` → `127.0.0.1:8780`（`goofish serve`）。未来迁移到 24h NAS 时，仅需将单二进制和 `frpc` 移至 NAS 并映射同一个远端端口。
