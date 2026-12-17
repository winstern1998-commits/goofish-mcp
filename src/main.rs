mod auth_history;
mod cookie;
mod im;
mod keepalive;
mod mtop;
mod oauth;
mod qr;
mod resolver;
mod schema;
mod server;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use cookie::{default_cookie_path, default_data_dir, CookieStore};
use mtop::{MtopClient, SearchQuery, SearchSort, SEARCH_LIMIT_DEFAULT};
use oauth::OAuthStore;
use rand::Rng;
use reqwest::Client;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "goofish", version, about = "面向 Agent 的闲鱼商品搜索、分享链接解析 CLI 与 OAuth 2.1 Streamable HTTP MCP 服务")]
struct Cli {
    /// Cookie JSON 存储路径（默认 ~/.local/share/goofish/cookies.json）
    #[arg(long, env = "GOOFISH_COOKIE_FILE")]
    cookie_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum SchemaKind {
    Item,
    Search,
}

#[derive(Subcommand)]
enum Commands {
    /// 搜索闲鱼商品，返回精简候选列表（单次硬上限 30 条，不做自动无限翻页）
    Search {
        /// 搜索关键词
        query: String,
        /// 页码（默认 1）
        #[arg(long, default_value_t = 1)]
        page: u32,
        /// 返回条数（默认 20，硬上限 30）
        #[arg(long, default_value_t = SEARCH_LIMIT_DEFAULT)]
        limit: u32,
        /// 排序方式：default(综合) | latest(最新) | price_asc(价格升序) | price_desc(价格降序) | credit_desc(信用降序)
        #[arg(long, default_value = "default")]
        sort: String,
        /// 最低价格（元）
        #[arg(long)]
        min_price: Option<f64>,
        /// 最高价格（元）
        #[arg(long)]
        max_price: Option<f64>,
        /// 仅看个人闲置（透传 filterPersonal）
        #[arg(long)]
        personal_only: bool,
        /// 仅看包邮（透传 filterFreePostage）
        #[arg(long)]
        free_shipping: bool,
        /// 发布天数筛选（可选: 1, 3, 7, 14）
        #[arg(long)]
        publish_days: Option<u8>,
        /// 额外快速筛选标签透传（可多次传入，如 filterAppraise, filterNew）
        #[arg(long = "quick-filter")]
        quick_filters: Vec<String>,
        /// 附带上游原始 MTOP data JSON
        #[arg(long)]
        raw: bool,
    },
    /// 解析闲鱼分享文案、短链、URL 或商品 ID，输出结构化 JSON
    Parse {
        /// 闲鱼分享文案、m.tb.cn 短链、goofish.com 链接或纯数字 itemId
        input: String,
        /// 附带上游原始 MTOP data JSON
        #[arg(long)]
        raw: bool,
        /// 可选：将商品图片下载到指定目录（默认不下载，仅返回图片 URL）
        #[arg(long)]
        download_images: Option<PathBuf>,
    },
    /// 输出标准化的 JSON Schema（默认 item，可指定 --kind search）
    Schema {
        #[arg(long, value_enum, default_value_t = SchemaKind::Item)]
        kind: SchemaKind,
    },
    /// 查询卖家主页画像或在售宝贝列表
    Seller {
        #[command(subcommand)]
        action: SellerCommands,
    },
    /// 获取我的收藏/降价宝贝列表
    Favorites {
        /// 收藏类型：DEFAULT(全部) | REDUCE(降价) | VALID(有效) | INVALID(失效)
        #[arg(long = "type", default_value = "DEFAULT")]
        favor_type: String,
        #[arg(long, default_value_t = 1)]
        page: u32,
        #[arg(long, default_value_t = SEARCH_LIMIT_DEFAULT)]
        limit: u32,
        #[arg(long)]
        raw: bool,
    },
    /// 获取我买到的订单列表
    Orders {
        /// 订单状态：ALL | NOT_PAY | NOT_SHIP | SHIPPED | NOT_RATE | REFUND
        #[arg(long, default_value = "ALL")]
        status: String,
        #[arg(long, default_value_t = 1)]
        page: u32,
        #[arg(long)]
        raw: bool,
    },
    /// 【只读】查看与卖家的私聊会话列表及历史消息
    Chats {
        #[command(subcommand)]
        action: ChatCommands,
    },
    /// 管理闲鱼登录态与 Cookie
    Auth {
        #[command(subcommand)]
        action: AuthCommands,
    },
    /// 启动 Streamable HTTP MCP + OAuth 2.1 + 扫码认证 + 拟人化保活服务
    Serve {
        #[arg(long, default_value = "127.0.0.1", env = "GOOFISH_HOST")]
        host: String,
        #[arg(long, default_value_t = 8780, env = "GOOFISH_PORT")]
        port: u16,
        /// Bearer 鉴权 Token（不传则自动生成并持久化到 ~/.local/share/goofish/token.txt）
        #[arg(long, env = "GOOFISH_TOKEN")]
        token: Option<String>,
        /// 对外公网访问地址（用于 OAuth 2.1 元数据与扫码登录链接）
        #[arg(long, default_value = "https://goofish.winstern.uk:2096", env = "GOOFISH_PUBLIC_URL")]
        public_url: String,
        /// OAuth 2.1 状态持久化路径（默认 ~/.local/share/goofish/oauth_state.json）
        #[arg(long, env = "GOOFISH_OAUTH_STATE_FILE")]
        oauth_state_file: Option<PathBuf>,
        /// 可选预置静态 OAuth Client ID（默认 goofish-mcp）
        #[arg(long, env = "GOOFISH_OAUTH_CLIENT_ID")]
        oauth_client_id: Option<String>,
        /// 可选预置静态 OAuth Client Secret（默认复用 Bearer Token）
        #[arg(long, env = "GOOFISH_OAUTH_CLIENT_SECRET")]
        oauth_client_secret: Option<String>,
        /// 关闭后台拟人化保活协程
        #[arg(long)]
        no_keepalive: bool,
    },
}

#[derive(Subcommand)]
enum SellerCommands {
    /// 查询卖家（或本人）的主页画像与信用信息
    Profile {
        /// 卖家数字 userId（留空则查询本人）
        #[arg(long)]
        user_id: Option<String>,
        #[arg(long)]
        raw: bool,
    },
    /// 列出卖家的在售商品（上限 30 条）
    Items {
        /// 卖家数字 userId
        user_id: String,
        #[arg(long, default_value_t = 1)]
        page: u32,
        #[arg(long, default_value_t = SEARCH_LIMIT_DEFAULT)]
        limit: u32,
        #[arg(long)]
        raw: bool,
    },
}

#[derive(Subcommand)]
enum ChatCommands {
    /// 列出最近的私聊会话（只读）
    List {
        #[arg(long, default_value_t = 20)]
        limit: u32,
        #[arg(long)]
        cursor: Option<i64>,
    },
    /// 拉取指定会话的历史消息（只读）
    Messages {
        /// 会话 ID（从 chats list 的 cid 获取）
        cid: String,
        #[arg(long, default_value_t = 20)]
        limit: u32,
        #[arg(long)]
        cursor: Option<i64>,
    },
}

#[derive(Subcommand)]
enum AuthCommands {
    /// 在终端展示二维码并等待手机闲鱼 App 扫码登录
    Qr,
    /// 直接写入浏览器导出的 Cookie 字符串
    Set { cookie: String },
    /// 检查当前 Cookie 与闲鱼在线登录状态
    Status,
    /// 查看历次登录态生效起点、续期、失效与存活时长历史
    History {
        /// 返回最近多少条生命周期事件
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    /// 手动执行一次保活与 _m_h5_tk 续期
    Keepalive,
}

fn load_or_create_token(explicit: Option<String>) -> Result<String> {
    if let Some(t) = explicit {
        if !t.trim().is_empty() {
            return Ok(t.trim().to_string());
        }
    }
    let dir = default_data_dir();
    fs::create_dir_all(&dir)?;
    let path = dir.join("token.txt");
    if path.exists() {
        let existing = fs::read_to_string(&path)?.trim().to_string();
        if !existing.is_empty() {
            return Ok(existing);
        }
    }
    let mut rng = rand::thread_rng();
    let bytes: [u8; 24] = rng.gen();
    let token: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
    fs::write(&path, &token)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(token)
}

async fn download_item_images(
    client: &Client,
    item_id: &str,
    urls: &[schema::ImageInfo],
    dir: &PathBuf,
) -> Result<Vec<String>> {
    fs::create_dir_all(dir)?;
    let mut saved = Vec::new();
    for (idx, img) in urls.iter().enumerate() {
        let ext = img
            .url
            .split('?')
            .next()
            .and_then(|u| u.rsplit('.').next())
            .filter(|e| e.len() <= 5 && e.chars().all(|c| c.is_ascii_alphanumeric()))
            .unwrap_or("jpg");
        let file_path = dir.join(format!("{}_{:02}.{}", item_id, idx + 1, ext));
        let resp = client.get(&img.url).send().await?;
        let bytes = resp.bytes().await?;
        fs::write(&file_path, &bytes)?;
        saved.push(file_path.to_string_lossy().to_string());
    }
    Ok(saved)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let cookie_path = cli.cookie_file.unwrap_or_else(default_cookie_path);
    let store = Arc::new(CookieStore::load(cookie_path)?);
    let http = Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::limited(8))
        .build()
        .context("初始化 HTTP 客户端失败")?;
    let mtop = Arc::new(MtopClient::new(http, store));

    match cli.command {
        Commands::Schema { kind } => {
            let val = match kind {
                SchemaKind::Item => schema::json_schema_value(),
                SchemaKind::Search => schema::search_json_schema_value(),
            };
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Commands::Search {
            query,
            page,
            limit,
            sort,
            min_price,
            max_price,
            personal_only,
            free_shipping,
            publish_days,
            quick_filters,
            raw,
        } => {
            let parsed_sort = match SearchSort::parse_str(&sort) {
                Ok(s) => s,
                Err(msg) => {
                    let err_json = serde_json::json!({
                        "error": "INVALID_ARGUMENT",
                        "message": msg,
                    });
                    eprintln!("{}", serde_json::to_string_pretty(&err_json)?);
                    std::process::exit(1);
                }
            };
            let q = SearchQuery {
                query,
                page,
                limit,
                sort: parsed_sort,
                min_price,
                max_price,
                personal_only,
                free_shipping,
                publish_days,
                quick_filters,
            };
            match server::search_items_core(&mtop, &q, raw).await {
                Ok(res) => {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                Err((code, msg)) => {
                    let err_json = serde_json::json!({
                        "error": code,
                        "message": msg,
                    });
                    eprintln!("{}", serde_json::to_string_pretty(&err_json)?);
                    std::process::exit(1);
                }
            }
        }
        Commands::Parse {
            input,
            raw,
            download_images,
        } => match server::parse_item_core(&mtop, &input, raw).await {
            Ok(mut item) => {
                if let Some(dir) = download_images {
                    let paths =
                        download_item_images(mtop.http(), &item.item_id, &item.images, &dir)
                            .await?;
                    item.downloaded_images = Some(paths);
                }
                println!("{}", serde_json::to_string_pretty(&item)?);
            }
            Err((code, msg)) => {
                let err_json = serde_json::json!({
                    "error": code,
                    "message": msg,
                });
                eprintln!("{}", serde_json::to_string_pretty(&err_json)?);
                std::process::exit(1);
            }
        },
        Commands::Seller { action } => match action {
            SellerCommands::Profile { user_id, raw } => {
                match server::seller_profile_core(&mtop, user_id.as_deref(), raw).await {
                    Ok(res) => println!("{}", serde_json::to_string_pretty(&res)?),
                    Err((code, msg)) => {
                        eprintln!("{}", serde_json::to_string_pretty(&serde_json::json!({"error": code, "message": msg}))?);
                        std::process::exit(1);
                    }
                }
            }
            SellerCommands::Items { user_id, page, limit, raw } => {
                match server::seller_items_core(&mtop, &user_id, page, limit, raw).await {
                    Ok(res) => println!("{}", serde_json::to_string_pretty(&res)?),
                    Err((code, msg)) => {
                        eprintln!("{}", serde_json::to_string_pretty(&serde_json::json!({"error": code, "message": msg}))?);
                        std::process::exit(1);
                    }
                }
            }
        },
        Commands::Favorites { favor_type, page, limit, raw } => {
            match server::favorites_core(&mtop, &favor_type, page, limit, raw).await {
                Ok(res) => println!("{}", serde_json::to_string_pretty(&res)?),
                Err((code, msg)) => {
                    eprintln!("{}", serde_json::to_string_pretty(&serde_json::json!({"error": code, "message": msg}))?);
                    std::process::exit(1);
                }
            }
        }
        Commands::Orders { status, page, raw } => {
            match server::orders_core(&mtop, &status, page, raw).await {
                Ok(res) => println!("{}", serde_json::to_string_pretty(&res)?),
                Err((code, msg)) => {
                    eprintln!("{}", serde_json::to_string_pretty(&serde_json::json!({"error": code, "message": msg}))?);
                    std::process::exit(1);
                }
            }
        }
        Commands::Chats { action } => match action {
            ChatCommands::List { limit, cursor } => {
                match server::chats_list_core(&mtop, limit, cursor).await {
                    Ok(res) => println!("{}", serde_json::to_string_pretty(&res)?),
                    Err((code, msg)) => {
                        eprintln!("{}", serde_json::to_string_pretty(&serde_json::json!({"error": code, "message": msg}))?);
                        std::process::exit(1);
                    }
                }
            }
            ChatCommands::Messages { cid, limit, cursor } => {
                match server::chat_messages_core(&mtop, &cid, limit, cursor).await {
                    Ok(res) => println!("{}", serde_json::to_string_pretty(&res)?),
                    Err((code, msg)) => {
                        eprintln!("{}", serde_json::to_string_pretty(&serde_json::json!({"error": code, "message": msg}))?);
                        std::process::exit(1);
                    }
                }
            }
        },
        Commands::Auth { action } => match action {
            AuthCommands::Set { cookie } => {
                let count = mtop.cookies().replace_from_string(&cookie).await?;
                auth_history::record(
                    "login_cookie_import",
                    "main_cookie",
                    true,
                    format!("CLI 手动导入 {} 项 Cookie", count),
                );
                let _ = mtop.refresh_mtop_token().await;
                let ok = mtop.check_has_login().await.unwrap_or(false);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "cookie_file": mtop.cookies().path(),
                        "cookie_count": count,
                        "logged_in": ok,
                        "has_m_h5_tk": mtop.cookies().m_h5_tk_token().await.is_some()
                    }))?
                );
            }
            AuthCommands::Status => {
                let snap = mtop.cookies().snapshot().await;
                let ok = mtop.check_has_login().await.unwrap_or(false);
                let lifecycle = auth_history::summarize(10, snap.updated_at, Some(ok));
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "cookie_file": mtop.cookies().path(),
                        "logged_in": ok,
                        "cookie_count": snap.cookies.len(),
                        "has_m_h5_tk": mtop.cookies().m_h5_tk_token().await.is_some(),
                        "updated_at": snap.updated_at,
                        "last_active_at": snap.last_active_at,
                        "last_keepalive_at": snap.last_keepalive_at,
                        "last_keepalive_ok": snap.last_keepalive_ok,
                        "last_error": snap.last_error,
                        "current_session": lifecycle.current_session,
                    }))?
                );
            }
            AuthCommands::History { limit } => {
                let snap = mtop.cookies().snapshot().await;
                let summary = auth_history::summarize(limit.clamp(1, 200), snap.updated_at, None);
                println!("{}", serde_json::to_string_pretty(&summary)?);
            }
            AuthCommands::Keepalive => match keepalive::run_once(&mtop).await {
                Ok(()) => println!(
                    r#"{{"ok": true, "message": "保活成功，Cookie 与 _m_h5_tk 已更新"}}"#
                ),
                Err(e) => {
                    eprintln!("{}", serde_json::json!({"ok": false, "error": e}));
                    std::process::exit(1);
                }
            },
            AuthCommands::Qr => {
                let session = qr::generate_qr(&mtop).await?;
                let ascii = qr::render_qr_terminal(&session.code_content)?;
                println!("{}\n请打开手机闲鱼 App 扫描上方二维码...", ascii);
                loop {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    let res = qr::poll_qr(&mtop, &session.t, &session.ck).await?;
                    eprintln!("[{}] {}", res.status, res.message);
                    if res.logged_in {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "ok": true,
                                "cookie_file": mtop.cookies().path(),
                                "has_m_h5_tk": mtop.cookies().m_h5_tk_token().await.is_some()
                            }))?
                        );
                        break;
                    }
                    if res.status == "EXPIRED" || res.status == "CANCELED" {
                        std::process::exit(1);
                    }
                }
            }
        },
        Commands::Serve {
            host,
            port,
            token,
            public_url,
            oauth_state_file,
            oauth_client_id,
            oauth_client_secret,
            no_keepalive,
        } => {
            let bearer_token = load_or_create_token(token)?;
            let oauth_path = oauth_state_file
                .unwrap_or_else(|| default_data_dir().join("oauth_state.json"));
            let oauth_store = Arc::new(OAuthStore::new(
                bearer_token.clone(),
                oauth_client_id,
                oauth_client_secret,
                Some(oauth_path),
            ));
            if !no_keepalive {
                keepalive::spawn_humanized_keepalive(mtop.clone());
            }
            eprintln!("MCP endpoint : {}/mcp", public_url.trim_end_matches('/'));
            eprintln!(
                "OAuth meta   : {}/.well-known/oauth-protected-resource",
                public_url.trim_end_matches('/')
            );
            eprintln!("Auth QR page : {}/auth/qr", public_url.trim_end_matches('/'));
            let state = server::AppState {
                mtop,
                bearer_token,
                public_url,
                oauth: oauth_store,
                qr_tickets: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            };
            server::run_server(&host, port, state).await?;
        }
    }

    Ok(())
}
