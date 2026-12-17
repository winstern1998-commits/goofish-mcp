use crate::mtop::MtopClient;
use chrono::{Duration as ChronoDuration, Timelike, Utc};
use chrono_tz::Asia::Shanghai;
use rand::Rng;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::sleep;
use tracing::{info, warn};

/// Execute a single human-like keepalive sequence:
/// 1) passport hasLogin.do
/// 2) pause 2..6s -> mtop loginuser.get (refreshes _m_h5_tk)
/// 3) optional 40% chance -> pause 3..8s -> mtop user.page.nav
pub async fn run_once(mtop: &MtopClient) -> Result<(), String> {
    if !mtop.cookies().has_login_cookies().await {
        return Err("尚无已保存的登录 Cookie，跳过保活".to_string());
    }

    let has_login = mtop.check_has_login().await.map_err(|e| e.to_string())?;
    if !has_login {
        let msg = "hasLogin.do 显示会话已失效，需重新扫码或更新 Cookie".to_string();
        mtop.cookies().mark_keepalive(false, Some(msg.clone())).await;
        crate::auth_history::record("keepalive_fail", "main_cookie", false, &msg);
        crate::auth_history::record("session_expired", "main_cookie", false, "hasLogin.do 返回未登录");
        return Err(msg);
    }

    let pause1 = {
        let mut rng = rand::thread_rng();
        rng.gen_range(2..=6)
    };
    sleep(Duration::from_secs(pause1)).await;

    mtop.refresh_mtop_token().await.map_err(|e| {
        let s = e.to_string();
        crate::auth_history::record("keepalive_fail", "main_cookie", false, &s);
        s
    })?;

    let do_nav = {
        let mut rng = rand::thread_rng();
        rng.gen_bool(0.4)
    };
    if do_nav {
        let pause2 = {
            let mut rng = rand::thread_rng();
            rng.gen_range(3..=8)
        };
        sleep(Duration::from_secs(pause2)).await;
        if let Err(e) = mtop.get_user_nav().await {
            warn!("保活附带 user.page.nav 失败（不影响主会话）: {}", e);
        }
    }

    mtop.cookies().mark_keepalive(true, None).await;
    crate::auth_history::record("keepalive_ok", "main_cookie", true, "拟人化保活成功，Cookie 已静默续期");
    Ok(())
}

/// Compute next human-like wake delay in Asia/Shanghai time:
/// - Never schedules between 00:30 and 07:30 (night sleep window)
/// - Targets natural active windows: morning (08:00-10:30), noon (12:00-14:30), evening (19:00-23:30)
/// - Adds random jitter and occasional window skipping (~15%) for 1-3 daily touches.
fn next_humanized_delay() -> Duration {
    let now_cn = Utc::now().with_timezone(&Shanghai);
    let mins = now_cn.hour() * 60 + now_cn.minute();
    let mut rng = rand::thread_rng();

    // Candidate active windows in minutes since midnight:
    // Morning: 08:00..10:30 (480..630)
    // Noon:    12:00..14:30 (720..870)
    // Evening: 19:00..23:30 (1140..1410)
    let windows: &[(u32, u32)] = &[(480, 630), (720, 870), (1140, 1410)];

    // Find next window starting after (now + 90 min) so we don't fire back-to-back
    let min_target = mins + 90;
    for &(start, end) in windows {
        if min_target < end {
            // 15% chance to skip this window (mimics a busy day)
            if rng.gen_bool(0.15) {
                continue;
            }
            let low = start.max(min_target);
            let target_min = rng.gen_range(low..=end);
            let wait_mins = target_min - mins;
            let jitter_secs = rng.gen_range(0..60);
            return Duration::from_secs((wait_mins as u64) * 60 + jitter_secs);
        }
    }

    // Otherwise sleep until tomorrow morning's window (08:00..10:30)
    let target_tomorrow = rng.gen_range(480..=630);
    let wait_mins = (24 * 60 - mins) + target_tomorrow;
    let jitter_secs = rng.gen_range(0..60);
    Duration::from_secs((wait_mins as u64) * 60 + jitter_secs)
}

pub fn spawn_humanized_keepalive(mtop: Arc<MtopClient>) {
    tokio::spawn(async move {
        loop {
            let delay = next_humanized_delay();
            let wake_at = (Utc::now() + ChronoDuration::from_std(delay).unwrap_or_default())
                .with_timezone(&Shanghai);
            info!(
                "拟人化保活调度器：下次计划保活时间 {} (Asia/Shanghai)",
                wake_at.format("%Y-%m-%d %H:%M:%S")
            );
            sleep(delay).await;

            // Skip if a real user query already refreshed the session within the last 2.5 hours
            let snap = mtop.cookies().snapshot().await;
            if let Some(last_active) = snap.last_active_at {
                if Utc::now().signed_duration_since(last_active) < ChronoDuration::minutes(150) {
                    info!("拟人化保活：过去 2.5 小时内已有真实请求，跳过本次保活");
                    continue;
                }
            }

            match run_once(&mtop).await {
                Ok(()) => info!("拟人化保活成功，Cookie 已静默续期"),
                Err(e) => warn!("拟人化保活未成功: {}", e),
            }
        }
    });
}
