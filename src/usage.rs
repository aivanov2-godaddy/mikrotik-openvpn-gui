//! Conservative sampled accounting. Unobserved intervals are never estimated.
use super::*;

const INTERVAL: u64 = 30;
const MAX_GAP: i64 = 90;
const NOTE: &str = "Measured OpenVPN interface deltas, sampled every 30 seconds; 180-day retention. First samples, reconnects, counter resets, ambiguous/missing counters and collection gaps are excluded. Multi-session users are excluded when counters cannot be attributed uniquely. UTC daily totals assign each measured interval to its ending day. These are observed totals, not billing-grade accounting.";

#[derive(Deserialize)]
pub(super) struct UsageQuery {
    days: Option<u16>,
    period: Option<String>,
    username: Option<String>,
}

#[derive(Serialize)]
pub(super) struct UsageResponse {
    days: u16,
    users: Vec<UserTotal>,
    daily: Vec<DailyTotal>,
    last_sample_at: Option<i64>,
    sampling_interval_seconds: u64,
    coverage_note: &'static str,
}

#[derive(Serialize)]
struct UserTotal {
    username: String,
    upload_bytes: String,
    download_bytes: String,
}

#[derive(Serialize)]
struct DailyTotal {
    day: String,
    username: String,
    upload_bytes: String,
    download_bytes: String,
}

#[derive(FromRow)]
struct UsageRow {
    day: String,
    username: String,
    upload_bytes: i64,
    download_bytes: i64,
}

pub(super) async fn history(
    State(state): State<AppState>,
    session: Session,
    Query(query): Query<UsageQuery>,
) -> Result<Json<UsageResponse>, (StatusCode, Json<ApiError>)> {
    require_admin_read(&session).await?;
    if query.period.as_deref().is_some_and(|p| p != "month") {
        return Err(api_error(StatusCode::BAD_REQUEST, "usage_filter_invalid"));
    }
    let month = query.period.as_deref() == Some("month");
    let days = if month {
        u16::from(time::OffsetDateTime::now_utc().day())
    } else {
        query.days.unwrap_or(30)
    };
    if !month && !matches!(days, 7 | 30 | 90) {
        return Err(api_error(StatusCode::BAD_REQUEST, "usage_filter_invalid"));
    }
    let username = query.username.filter(|v| !v.is_empty());
    if username.as_deref().is_some_and(|v| !valid_vpn_username(v)) {
        return Err(api_error(StatusCode::BAD_REQUEST, "usage_filter_invalid"));
    }
    // Join account_id, not name: a replacement account never inherits usage.
    let rows = sqlx::query_as::<_, UsageRow>(
        "SELECT d.day,a.username,d.upload_bytes,d.download_bytes FROM vpn_usage_daily d
         JOIN vpn_account a ON a.account_id=d.account_id
         WHERE d.day >= date('now', ?) AND d.day <= date('now') AND (? IS NULL OR a.username=?)
         ORDER BY d.day,a.username",
    )
    .bind(if month {
        "start of month".to_owned()
    } else {
        format!("-{} days", days - 1)
    })
    .bind(username.as_deref())
    .bind(username.as_deref())
    .fetch_all(&state.database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "usage_unavailable"))?;
    let mut totals = std::collections::BTreeMap::<String, (u128, u128)>::new();
    let mut daily = Vec::new();
    for row in rows {
        let total = totals.entry(row.username.clone()).or_default();
        total.0 += row.upload_bytes as u128;
        total.1 += row.download_bytes as u128;
        daily.push(DailyTotal {
            day: row.day,
            username: row.username,
            upload_bytes: row.upload_bytes.to_string(),
            download_bytes: row.download_bytes.to_string(),
        });
    }
    let last_sample_at = sqlx::query_scalar::<_, Option<i64>>(
        "SELECT last_sample_at FROM vpn_usage_collection WHERE id=1",
    )
    .fetch_one(&state.database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "usage_unavailable"))?;
    Ok(Json(UsageResponse {
        days,
        users: totals
            .into_iter()
            .map(|(username, (upload, download))| UserTotal {
                username,
                upload_bytes: upload.to_string(),
                download_bytes: download.to_string(),
            })
            .collect(),
        daily,
        last_sample_at,
        sampling_interval_seconds: INTERVAL,
        coverage_note: NOTE,
    }))
}

#[derive(FromRow)]
struct Baseline {
    identity: String,
    upload_bytes: String,
    download_bytes: String,
    router_uptime: i64,
    session_uptime: i64,
    sampled_at: i64,
}

struct Sample {
    account_id: String,
    username: String,
    identity: String,
    upload: u64,
    download: u64,
    session_uptime: i64,
}

fn delta(old: &Baseline, sample: &Sample, uptime: i64, now: i64) -> Option<(i64, i64)> {
    let elapsed = now.checked_sub(old.sampled_at)?;
    if !(1..=MAX_GAP).contains(&elapsed)
        || old.identity != sample.identity
        || uptime < old.router_uptime
        || sample.session_uptime < old.session_uptime
    {
        return None;
    }
    let router_drift = uptime
        .checked_sub(old.router_uptime)?
        .checked_sub(elapsed)?
        .checked_abs()?;
    let session_drift = sample
        .session_uptime
        .checked_sub(old.session_uptime)?
        .checked_sub(elapsed)?
        .checked_abs()?;
    if router_drift > 5 || session_drift > 5 {
        return None;
    }
    let upload = sample.upload.checked_sub(old.upload_bytes.parse().ok()?)?;
    let download = sample
        .download
        .checked_sub(old.download_bytes.parse().ok()?)?;
    Some((i64::try_from(upload).ok()?, i64::try_from(download).ok()?))
}

// RouterOS compact time (1w2d3h4m5s) or clock suffix (1d03:04:05).
pub(super) fn uptime_seconds(value: &str) -> Option<i64> {
    if value.is_empty() || value.len() > 64 {
        return None;
    }
    let mut total = 0i64;
    let mut rest = value;
    for (unit, multiplier) in [
        ('w', 604800),
        ('d', 86400),
        ('h', 3600),
        ('m', 60),
        ('s', 1),
    ] {
        if let Some(position) = rest.find(unit) {
            let number: i64 = rest[..position].parse().ok()?;
            if number < 0 {
                return None;
            }
            total = total.checked_add(number.checked_mul(multiplier)?)?;
            rest = &rest[position + 1..];
        }
    }
    if !rest.is_empty() {
        let clock: Vec<_> = rest.split(':').collect();
        if clock.len() != 3 {
            return None;
        }
        let hours: i64 = clock[0].parse().ok()?;
        let minutes: i64 = clock[1].parse().ok()?;
        let seconds: i64 = clock[2].parse().ok()?;
        if hours < 0 || !(0..60).contains(&minutes) || !(0..60).contains(&seconds) {
            return None;
        }
        total = total
            .checked_add(hours.checked_mul(3600)?)?
            .checked_add(minutes * 60 + seconds)?;
    }
    Some(total)
}

async fn persist(
    database: &SqlitePool,
    samples: &[Sample],
    uptime: i64,
    now: i64,
) -> Result<(), sqlx::Error> {
    let mut tx = database.begin().await?;
    let day: String = sqlx::query_scalar("SELECT date(?, 'unixepoch')")
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
    // Remove missing/ambiguous sessions so their next sample always rebases.
    let present: HashSet<_> = samples.iter().map(|s| s.account_id.as_str()).collect();
    for id in sqlx::query_scalar::<_, String>("SELECT account_id FROM vpn_usage_baseline")
        .fetch_all(&mut *tx)
        .await?
    {
        if !present.contains(id.as_str()) {
            sqlx::query("DELETE FROM vpn_usage_baseline WHERE account_id=?")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
    }
    for sample in samples {
        let old = sqlx::query_as::<_, Baseline>("SELECT identity,upload_bytes,download_bytes,router_uptime,session_uptime,sampled_at FROM vpn_usage_baseline WHERE account_id=?")
            .bind(&sample.account_id).fetch_optional(&mut *tx).await?;
        if let Some((upload, download)) = old.and_then(|b| delta(&b, sample, uptime, now)) {
            // SQLite promotes overflow to REAL; the guard rolls back instead.
            let inserted = sqlx::query("INSERT INTO vpn_usage_daily (account_id,username,day,upload_bytes,download_bytes) VALUES (?,?,?,?,?)
                ON CONFLICT(account_id,day) DO UPDATE SET upload_bytes=upload_bytes+excluded.upload_bytes,download_bytes=download_bytes+excluded.download_bytes
                WHERE upload_bytes <= 9223372036854775807-excluded.upload_bytes AND download_bytes <= 9223372036854775807-excluded.download_bytes")
                .bind(&sample.account_id).bind(&sample.username).bind(&day).bind(upload).bind(download).execute(&mut *tx).await?;
            if inserted.rows_affected() != 1 {
                return Err(sqlx::Error::Protocol("usage total overflow".into()));
            }
        }
        sqlx::query("INSERT INTO vpn_usage_baseline (account_id,identity,upload_bytes,download_bytes,router_uptime,session_uptime,sampled_at) VALUES (?,?,?,?,?,?,?)
            ON CONFLICT(account_id) DO UPDATE SET identity=excluded.identity,upload_bytes=excluded.upload_bytes,download_bytes=excluded.download_bytes,router_uptime=excluded.router_uptime,session_uptime=excluded.session_uptime,sampled_at=excluded.sampled_at")
            .bind(&sample.account_id).bind(&sample.identity).bind(sample.upload.to_string()).bind(sample.download.to_string()).bind(uptime).bind(sample.session_uptime).bind(now).execute(&mut *tx).await?;
    }
    sqlx::query("DELETE FROM vpn_usage_daily WHERE day < date(?,'unixepoch','-179 days')")
        .bind(now)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE vpn_usage_collection SET last_sample_at=? WHERE id=1")
        .bind(now)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

pub(super) async fn collect(state: &AppState) -> Result<(), ()> {
    let Some(router) = &state.routeros else {
        return Ok(());
    };
    let _guard = state.account_lifecycle_lock.lock().await;
    let (resource, mut sessions, interfaces, counters, secrets) = tokio::try_join!(
        router.get_single_json::<RouterResource>("system/resource", "uptime"),
        router.read_active_sessions(),
        router
            .get_json::<Vec<RouterOpenVpnInterface>>("interface/ovpn-server", "name,user,running"),
        router.get_json::<Vec<RouterInterfaceCounters>>("interface", "name,tx-byte,rx-byte"),
        router.get_json::<Vec<RouterPppSecret>>("ppp/secret", ".id,name,service,comment")
    )?;
    let uptime = uptime_seconds(resource.uptime.as_deref().ok_or(())?).ok_or(())?;
    // Do not trust optional PPP bytes: only uniquely bound interface counters.
    for session in &mut sessions {
        session.bytes = None;
    }
    bind_session_counters(&mut sessions, &interfaces, &counters);
    let accounts = sqlx::query_as::<_, PortalAccountLink>(
        "SELECT account_id,username,routeros_id,expires_at FROM vpn_account WHERE status='active'",
    )
    .fetch_all(&state.database)
    .await
    .map_err(|_| ())?;
    let mut samples = Vec::new();
    // A portal suspension can deliberately leave an existing tunnel connected.
    // Observe all still-bound accounts, while preserving active-only usage rules.
    let history_accounts = sqlx::query_as::<_, PortalAccountLink>(
        "SELECT account_id,username,routeros_id,expires_at FROM vpn_account",
    )
    .fetch_all(&state.database)
    .await
    .map_err(|_| ())?;
    connection_history::observe(
        &state.database,
        &history_accounts,
        &secrets,
        &sessions,
        &interfaces,
        uptime,
        time::OffsetDateTime::now_utc().unix_timestamp(),
    )
    .await
    .map_err(|_| ())?;
    for account in accounts {
        let marker = format!("vpn-portal-managed:{}", account.account_id);
        if !secrets.iter().any(|s| {
            s.id.as_deref() == Some(&account.routeros_id)
                && s.name.as_deref() == Some(&account.username)
                && s.comment.as_deref() == Some(&marker)
                && is_openvpn_secret_service(s.service.as_deref())
        }) {
            continue;
        }
        let Some(session) = sessions.iter().find(|s| {
            s.name.as_deref() == Some(&account.username)
                && is_openvpn_active(s.service.as_deref())
                && s.bytes.is_some()
        }) else {
            continue;
        };
        let Some(interface) = interfaces
            .iter()
            .find(|i| {
                i.user.as_deref() == Some(&account.username)
                    && i.running.as_deref().and_then(parse_routeros_bool) == Some(true)
            })
            .and_then(|i| i.name.as_deref())
        else {
            continue;
        };
        let Some((tx, rx)) = session.bytes.as_deref().and_then(|s| s.split_once('/')) else {
            continue;
        };
        let (Ok(download), Ok(upload), Some(session_uptime), Some(id)) = (
            tx.parse::<u64>(),
            rx.parse::<u64>(),
            session.uptime.as_deref().and_then(uptime_seconds),
            session.id.as_deref(),
        ) else {
            continue;
        };
        samples.push(Sample {
            account_id: account.account_id,
            username: account.username,
            identity: serde_json::to_string(&(id, interface, &session.address, &session.caller_id))
                .map_err(|_| ())?,
            upload,
            download,
            session_uptime,
        });
    }
    persist(
        &state.database,
        &samples,
        uptime,
        time::OffsetDateTime::now_utc().unix_timestamp(),
    )
    .await
    .map_err(|_| ())
}

pub(super) fn start(state: AppState) -> task::JoinHandle<()> {
    task::spawn(async move {
        // A process restart creates an observation boundary, even if it is brief.
        loop {
            if connection_history::break_collection(&state.database, "collector_restart")
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_secs(INTERVAL)).await;
        }
        let mut interval = tokio::time::interval(Duration::from_secs(INTERVAL));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if collect(&state).await.is_err() {
                tracing::warn!(
                    "usage collection unavailable; interval excluded until a valid baseline resumes"
                );
                // A failed observation breaks continuity even within MAX_GAP.
                if connection_history::break_collection(&state.database, "observation_gap")
                    .await
                    .is_err()
                {
                    tokio::time::sleep(Duration::from_secs((MAX_GAP + 1) as u64)).await;
                }
                if sqlx::query("DELETE FROM vpn_usage_baseline")
                    .execute(&state.database)
                    .await
                    .is_err()
                {
                    // Fail closed on DB outage: wait longer than MAX_GAP before retry.
                    tokio::time::sleep(Duration::from_secs((MAX_GAP + 1) as u64)).await;
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Sample {
        Sample {
            account_id: "id1".into(),
            username: "user".into(),
            identity: "session1".into(),
            upload: 150,
            download: 300,
            session_uptime: 130,
        }
    }
    fn baseline() -> Baseline {
        Baseline {
            identity: "session1".into(),
            upload_bytes: "100".into(),
            download_bytes: "200".into(),
            router_uptime: 1000,
            session_uptime: 100,
            sampled_at: 1000,
        }
    }
    #[test]
    fn deltas_exclude_resets_reconnects_reboots_and_gaps() {
        assert_eq!(delta(&baseline(), &sample(), 1030, 1030), Some((50, 100)));
        assert_eq!(delta(&baseline(), &sample(), 1030, 1000), None);
        assert_eq!(delta(&baseline(), &sample(), 1030, 1200), None);
        assert_eq!(delta(&baseline(), &sample(), 500, 1030), None);
        let mut s = sample();
        s.upload = 1;
        assert_eq!(delta(&baseline(), &s, 1030, 1030), None);
        s = sample();
        s.identity = "new".into();
        assert_eq!(delta(&baseline(), &s, 1030, 1030), None);
        s = sample();
        s.session_uptime = 1;
        assert_eq!(delta(&baseline(), &s, 1030, 1030), None);
    }
    #[test]
    fn uptime_formats_and_large_decimal_counters() {
        assert_eq!(uptime_seconds("1w2d03:04:05"), Some(788645));
        assert_eq!(uptime_seconds("1d3h4m5s"), Some(97445));
        for value in ["", "broken", "-1s", "1:60:00", "9223372036854775807w"] {
            assert_eq!(uptime_seconds(value), None);
        }
        let mut b = baseline();
        b.upload_bytes = "18446744073709551500".into();
        let mut s = sample();
        s.upload = 18446744073709551600;
        assert_eq!(delta(&b, &s, 1030, 1030), Some((100, 100)));
    }
    #[tokio::test]
    async fn persistence_replay_gap_missing_session_and_account_reuse() {
        let db = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::raw_sql(include_str!("../migrations/0010_usage_accounting.sql"))
            .execute(&db)
            .await
            .unwrap();
        let mut s = sample();
        s.session_uptime = 100;
        persist(&db, &[s], 1000, 1000).await.unwrap();
        persist(&db, &[sample()], 1030, 1030).await.unwrap();
        persist(&db, &[sample()], 1030, 1030).await.unwrap();
        let total: i64 = sqlx::query_scalar("SELECT sum(upload_bytes) FROM vpn_usage_daily")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(total, 0);
        // First baseline was already 150, so repeated absolute counters add zero.
        let mut s = sample();
        s.upload = 200;
        s.download = 500;
        s.session_uptime = 160;
        persist(&db, &[s], 1060, 1060).await.unwrap();
        let total: i64 = sqlx::query_scalar("SELECT sum(upload_bytes) FROM vpn_usage_daily")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(total, 50);
        persist(&db, &[], 1090, 1090).await.unwrap();
        let mut s = sample();
        s.upload = 900;
        s.session_uptime = 190;
        persist(&db, &[s], 1120, 1120).await.unwrap();
        let total: i64 = sqlx::query_scalar("SELECT sum(upload_bytes) FROM vpn_usage_daily")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(total, 50);
        let mut s = sample();
        s.account_id = "replacement".into();
        persist(&db, &[s], 1150, 1150).await.unwrap();
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM vpn_usage_daily WHERE account_id='replacement'"
            )
            .fetch_one(&db)
            .await
            .unwrap(),
            0
        );
    }
    #[tokio::test]
    async fn overflow_rolls_back_baseline_and_daily_total_together() {
        let db = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::raw_sql(include_str!("../migrations/0010_usage_accounting.sql"))
            .execute(&db)
            .await
            .unwrap();
        let mut first = sample();
        first.session_uptime = 100;
        persist(&db, &[first], 1000, 1000).await.unwrap();
        sqlx::query("INSERT INTO vpn_usage_daily(account_id,username,day,upload_bytes,download_bytes) VALUES ('id1','user',date(1000,'unixepoch'),9223372036854775807,0)").execute(&db).await.unwrap();
        let mut next = sample();
        next.upload = 151;
        assert!(persist(&db, &[next], 1030, 1030).await.is_err());
        assert_eq!(
            sqlx::query_scalar::<_, String>(
                "SELECT upload_bytes FROM vpn_usage_baseline WHERE account_id='id1'"
            )
            .fetch_one(&db)
            .await
            .unwrap(),
            "150"
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT last_sample_at FROM vpn_usage_collection")
                .fetch_one(&db)
                .await
                .unwrap(),
            1000
        );
    }
}
