# Goofish Agent Tool (Rust)

面向 Agent 的闲鱼（Goofish）商品搜索与分享短链解析工具，单二进制同时提供 **CLI / Skill** 与 **Streamable HTTP MCP Server**，内置两层 Cookie 持久化、全局防风控串行限速门控、扫码登录 Web 页以及拟人化后台保活调度。

## 核心能力

- **轻量关键词搜索**：封装 PC 端 `mtop.taobao.idlemtopsearch.pc.search`，支持分页（不做自动无限翻页）、条数硬上限（默认 20 / 上限 30）、多维排序（综合 / 最新 / 价格升序 / 价格降序 / 信用降序）、价格区间及个人闲置/包邮/发布天数/验货宝等快速筛选，自动过滤广告与重复卡片并输出精简候选结构。
- **全格式详情解析**：直接丢入整段闲鱼分享口令（含 `m.tb.cn` JS 跳转短链）、`goofish.com` 商品链接或纯数字 `itemId`，自动提取 `itemId` 并拉取 `mtop.taobao.idle.pc.detail`。
- **双形态接入**：
  - **CLI + `SKILL.md`**：`goofish search`、`goofish parse`、`goofish seller profile|items`、`goofish favorites`、`goofish orders`、`goofish chats list|messages` 均输出标准化 JSON。
  - **Streamable HTTP MCP & REST**：`POST /mcp` 共暴露 9 个工具（`search_xianyu_items`、`parse_xianyu_item`、`goofish_auth_status`、`get_xianyu_seller_profile`、`list_xianyu_seller_items`、`list_my_favorites`、`list_my_orders`、`list_xianyu_chats`、`get_xianyu_chat_messages`）；REST 同步提供 `/api/search`、`/api/parse`、`/api/seller/profile`、`/api/seller/items`、`/api/favorites`、`/api/orders`、`/api/chats`、`/api/chats/messages`（均受 OAuth 2.1 / Bearer Token 鉴权）。
- **只读私聊查看（按需短连接 IM）**：
  - 通过 `mtop.taobao.idlemessage.pc.login.token` 获取临时 IM Token，按需连接 `wss://wss-goofish.dingtalk.com/` 拉取会话列表（`/r/Conversation/listNewestPagination`）或历史消息（`/r/MessageManager/listUserMessages`），完成后立即关闭连接并由全局异步互斥锁串行化；不常驻连接、不抢占手机/网页端在线态、**严格只读不发消息**。
- **服务端防并发风控护栏**：
  - **全局异步串行限速门控**：`MtopClient` 内部通过异步互斥锁将所有 MTOP 请求严格串行化，两次请求间强制插入 **1.5–3.0 秒随机抖动间隔**，防止外部 Agent 并发轰炸详情接口。
  - **风控立即熔断**：识别 `RGV587_ERROR`、滑块/人机验证页、HTTP 403/429 及上游限流码，命中即刻熔断并返回结构化错误 `CAPTCHA_REQUIRED` / `RATE_LIMITED`，禁止死循环重试。
- **两层 Cookie 自动续期 + 拟人化保活 + 生命周期控制台**：
  - `_m_h5_tk` 过期自动静默刷新并重试一次；
  - 后台按 `Asia/Shanghai` 作息（深夜 `00:30–07:30` 静默，日间早/午/晚随机 1–3 次，若 2.5 小时内已有真实查询则自动跳过）执行 `hasLogin.do` + `loginuser.get` 保活；
  - `/auth/qr` 升级为 **4 层 Token 状态与全生命周期时间线控制台**（记录于 `~/.local/share/goofish/auth_history.jsonl`，无明文凭据；CLI 可用 `goofish auth history` 查看）；
  - **免感知 Token 访问**：MCP `goofish_auth_status` 与 `AUTH_REQUIRED` 报错自动签发 **10 分钟一次性免密链接**（`/auth/qr?ticket=...`），首次点击即在浏览器种下 90 天 `HttpOnly` 安全管理 Cookie，后续直接点书签访问 `/auth/qr` 即可。

## 推荐两段式选品工作流

1. **拉取候选（1–2 页）**：调用 `search_xianyu_items`（或 `goofish search`）获取精简候选列表（`item_id`、`title`、`price`、`area`、`want_count`、`seller_nick`、`seller_tags`、`main_image_url`、`item_url`）。
2. **规则初筛（5–8 个）**：剔除引流/回收/求购/定金帖和明显批量商家号，保留 5–8 个高价值候选。
3. **逐一精读详情**：仅对初筛候选逐一调用 `parse_xianyu_item`（或 `goofish parse`）获取完整描述、多规格 SKU、卖家画像与高清图 URL。
4. **综合输出**：输出排序推荐、成色/价格对比与避坑提示。

## 常用输出字段速查（仅供参考）

> **注意**：闲鱼上游 MTOP 非官方接口的返回结构不固定，完整机器可读定义以 `schemas/item.schema.json`（`goofish schema`）与 `schemas/search.schema.json`（`goofish schema --kind search`）为准，排错时可加 `--raw` 查看原包。

### 搜索候选字段（`search_xianyu_items` / `goofish search`）

| 字段 | 说明 |
| :--- | :--- |
| `item_id` | 商品数字 ID（可直接传给 `parse_xianyu_item`） |
| `title` | 商品标题 |
| `price` | 标价（人民币元） |
| `area` | 卖家地区 |
| `want_count` | 想要人数（整数） |
| `seller_nick` | 卖家昵称 |
| `seller_tags` | 卖家/商品关键标签（如芝麻信用、包邮、个人闲置等） |
| `main_image_url` | 主图 URL（无 base64） |
| `item_url` | 规范商品链接 `https://www.goofish.com/item?id=<item_id>` |

### 商品详情字段（`parse_xianyu_item` / `goofish parse`）

| 分类 | 核心字段 | 说明 |
| :--- | :--- | :--- |
| 商品基础 | `item_id`, `canonical_url`, `title`, `description`, `item_status`, `labels` | 标题、正文、状态、成色/包邮等标签 |
| 价格与规格 | `price.current`, `price.original`, `price.transport_fee`, `price.skus[]` | 当前标价、原价、运费、多规格 SKU（含 `price_in_cent` 与规格属性） |
| 图片 | `images[].url`, `images[].is_major`, `images[].width/height` | 高清图片 URL 列表（无 base64） |
| 热度 | `engagement.browse_count`, `want_count`, `collect_count` | 浏览量、想要人数、收藏数 |
| 卖家 | `seller.nick`, `city`, `user_reg_days`, `has_sold_count`, `reply_ratio_24h`, `zhima_level` | 卖家地区、注册天数、已售数、回复率、芝麻信用 |

## 快速开始

```bash
# 1. 运行测试与编译（target-dir 已配置到 WSL 原生 ext4 缓存目录）
cargo test
cargo build --release

# 2. 终端扫码登录（或启动服务后打开 /auth/qr 页面扫码）
goofish auth qr

# 3. 搜索候选商品
goofish search "N100 ITX" --limit 5 --sort price_asc --min-price 200 --max-price 800

# 4. 解析商品详情（支持 itemId、分享口令或短链）
goofish parse "<itemId 或 闲鱼分享口令>"

# 5. 导出 JSON Schema
goofish schema > schemas/item.schema.json
goofish schema --kind search > schemas/search.schema.json

# 6. 启动 MCP + 扫码认证 + 拟人化保活服务
goofish serve --host 127.0.0.1 --port 8780 --public-url https://goofish.winstern.uk:2096
```

## 部署拓扑

`外部 Agent / 客户端` → `https://goofish.winstern.uk:2096`（Cloudflare 橙云 + VPS Caddy）→ `frps` (`:7000`) ↔ 本机 WSL `frpc` → `127.0.0.1:8780`（`goofish serve`）。未来迁移到 24h NAS 时，仅需将单二进制和 `frpc` 移至 NAS 并映射同一个远端端口。

## Gemini 网页端 Custom MCP 接入（OAuth 2.1）

服务已实现 MCP Remote Authorization 规范（RFC 9728 / RFC 8414 / RFC 7591 动态客户端注册 + PKCE S256 + Refresh Token 轮换，状态持久化至 `~/.local/share/goofish/oauth_state.json`，同时完全兼容原有静态 Bearer Token）：

- **Connector URL**：`https://goofish.winstern.uk:2096/mcp`
- **认证方式**：
  - **动态注册（推荐）**：在 Gemini 网页端 `Connectors → + Custom` 填入上述 URL，点击连接后自动完成 DCR 并跳转 `/oauth/authorize` 页面，输入本机 `~/.local/share/goofish/token.txt` 中的 Token 确认授权即可。
  - **静态 Client（可选）**：若客户端表单要求手动填写凭证，可使用预置 `client_id = goofish-mcp`、`client_secret = <token.txt>`。
