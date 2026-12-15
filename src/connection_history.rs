//! Bounded session observations from the existing usage snapshot. No router writes.
use super::*;

const MAX_GAP: i64 = 90;
const MAX_ROWS: i64 = 20_000;
const MAX_SESSIONS: usize = 10_000;
const NOTE: &str = "Observed portal-managed OpenVPN sessions, sampled every 30 seconds. Not an authoritative connection log: sessions between polls can be missed. First/last seen are observations; an end observation is not the exact disconnect time. Start time and uptime are router estimates. Restarts, gaps and changed session identity split observations. Traffic includes only continuous, uniquely attributable interface counter deltas; missing, ambiguous or reset counters are excluded. Retained for up to 180 days or the latest 20,000 observations. Deleting a portal account deletes its connection history.";

#[derive(Default, Deserialize)]
pub(super) struct HistoryQuery {
    username: Option<String>,
    state: Option<String>,
    days: Option<i64>,
    before: Option<i64>,
    limit: Option<i64>,
}

#[derive(Serialize, FromRow)]
pub(super) struct Observation {
    id: i64,
    username: String,
    source_ip: Option<String>,
    assigned_ip: Option<String>,
    first_seen_at: i64,
    last_seen_at: i64,
    estimated_started_at: Option<i64>,
    router_reported_uptime_seconds: Option<i64>,
    ended_observed_at: Option<i64>,
    end_reason: Option<String>,
    upload_bytes: String,
    download_bytes: String,
    measured_intervals: i64,
    excluded_intervals: i64,
}

#[derive(Serialize)]
pub(super) struct HistoryResponse {
    observations: Vec<Observation>,
    next_before: Option<i64>,
    last_sample_at: Option<i64>,
    collection_available: bool,
    sampling_interval_seconds: u64,
    coverage_note: &'static str,
}

fn unavailable() -> (StatusCode, Json<ApiError>) {
    api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "connection_history_unavailable",
    )
}

pub(super) async fn history(
    State(state): State<AppState>,
    session: Session,
    Query(query): Query<HistoryQuery>,
) -> Result<Json<HistoryResponse>, (StatusCode, Json<ApiError>)> {
    require_admin_read(&session).await?;
    let days = query.days.unwrap_or(30);
    let limit = query.limit.unwrap_or(50);
    let username = query.username.filter(|v| !v.is_empty());
    let filter = query.state.filter(|v| !v.is_empty());
    if !matches!(days, 1 | 7 | 30 | 90 | 180)
        || !(1..=100).contains(&limit)
        || query.before.is_some_and(|v| v < 1)
        || username.as_deref().is_some_and(|v| !valid_vpn_username(v))
        || filter
            .as_deref()
            .is_some_and(|v| !matches!(v, "observed" | "ended" | "uncertain"))
    {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "connection_history_filter_invalid",
        ));
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let collection: (Option<i64>, bool) =
        sqlx::query_as("SELECT last_sample_at,available FROM vpn_connection_collection WHERE id=1")
            .fetch_one(&state.database)
            .await
            .map_err(|_| unavailable())?;
    let available = collection.1
        && collection
            .0
            .is_some_and(|t| (0..=MAX_GAP).contains(&(now - t)));
    let mut observations = sqlx::query_as::<_, Observation>(
        "SELECT o.id,a.username,o.source_ip,o.assigned_ip,o.first_seen_at,o.last_seen_at,o.estimated_started_at,o.router_reported_uptime_seconds,o.ended_observed_at,o.end_reason,CAST(o.upload_bytes AS TEXT) AS upload_bytes,CAST(o.download_bytes AS TEXT) AS download_bytes,o.measured_intervals,o.excluded_intervals
         FROM vpn_connection_observation o JOIN vpn_account a ON a.account_id=o.account_id
         WHERE o.last_seen_at>=? AND (? IS NULL OR a.username=? COLLATE NOCASE) AND (? IS NULL OR o.id<?)
         AND (? IS NULL OR (?='observed' AND o.ended_observed_at IS NULL AND ?=1)
              OR (?='ended' AND o.end_reason='not_observed')
              OR (?='uncertain' AND (o.end_reason IS NOT NULL AND o.end_reason!='not_observed' OR o.ended_observed_at IS NULL AND ?=0)))
         ORDER BY o.id DESC LIMIT ?",
    ).bind(now-days*86400).bind(username.as_deref()).bind(username.as_deref())
        .bind(query.before).bind(query.before).bind(filter.as_deref()).bind(filter.as_deref()).bind(available)
        .bind(filter.as_deref()).bind(filter.as_deref()).bind(available).bind(limit+1)
        .fetch_all(&state.database).await.map_err(|_| unavailable())?;
    let next_before = if observations.len() > limit as usize {
        observations.truncate(limit as usize);
        observations.last().map(|row| row.id)
    } else {
        None
    };
    Ok(Json(HistoryResponse {
        observations,
        next_before,
        last_sample_at: collection.0,
        collection_available: available,
        sampling_interval_seconds: 30,
        coverage_note: NOTE,
    }))
}

#[derive(FromRow)]
struct Current {
    id: i64,
    account_id: String,
    session_key: String,
    last_seen_at: i64,
    router_reported_uptime_seconds: Option<i64>,
    baseline_interface: Option<String>,
    baseline_upload: Option<String>,
    baseline_download: Option<String>,
    router_uptime: i64,
}

struct Sample {
    account_id: String,
    key: String,
    source_ip: Option<String>,
    assigned_ip: Option<String>,
    uptime: Option<i64>,
    counters: Option<(u64, u64)>,
    interface: Option<String>,
}

fn ip(value: Option<&str>) -> Option<String> {
    value?
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|v| v.to_string())
}

fn continuous(old: &Current, sample: &Sample, uptime: i64, now: i64) -> bool {
    let elapsed = now - old.last_seen_at;
    if !(1..=MAX_GAP).contains(&elapsed) {
        return false;
    }
    let (Some(old_session), Some(new_session)) =
        (old.router_reported_uptime_seconds, sample.uptime)
    else {
        return false;
    };
    [
        uptime.checked_sub(old.router_uptime),
        new_session.checked_sub(old_session),
    ]
    .into_iter()
    .all(|v| {
        v.is_some_and(|v| {
            v >= 0
                && v.checked_sub(elapsed)
                    .and_then(i64::checked_abs)
                    .is_some_and(|d| d <= 5)
        })
    })
}

async fn close(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    id: i64,
    now: i64,
    reason: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE vpn_connection_observation SET ended_observed_at=?,end_reason=?,baseline_upload=NULL,baseline_download=NULL WHERE id=? AND ended_observed_at IS NULL")
        .bind(now).bind(reason).bind(id).execute(&mut **tx).await?;
    Ok(())
}

/// A failed observation is not a disconnect. Existing segments become uncertain.
pub(super) async fn break_collection(
    database: &SqlitePool,
    reason: &str,
) -> Result<(), sqlx::Error> {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    break_collection_at(database, reason, now).await
}

async fn break_collection_at(
    database: &SqlitePool,
    reason: &str,
    now: i64,
) -> Result<(), sqlx::Error> {
    let mut tx = database.begin().await?;
    sqlx::query("UPDATE vpn_connection_observation SET ended_observed_at=?,end_reason=?,baseline_upload=NULL,baseline_download=NULL WHERE ended_observed_at IS NULL")
        .bind(now).bind(reason).execute(&mut *tx).await?;
    sqlx::query("UPDATE vpn_connection_collection SET available=0 WHERE id=1")
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

pub(super) async fn observe(
    database: &SqlitePool,
    accounts: &[PortalAccountLink],
    secrets: &[RouterPppSecret],
    sessions: &[RouterActiveVpnSession],
    interfaces: &[RouterOpenVpnInterface],
    uptime: i64,
    now: i64,
) -> Result<(), sqlx::Error> {
    if sessions.len() > MAX_SESSIONS || uptime < 0 || now < 0 {
        return Err(sqlx::Error::Protocol(
            "connection observation bounds".into(),
        ));
    }
    let mut samples = Vec::new();
    let mut bound_accounts = HashSet::new();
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
        bound_accounts.insert(account.account_id.as_str());
        for session in sessions.iter().filter(|s| {
            s.name.as_deref() == Some(&account.username) && is_openvpn_active(s.service.as_deref())
        }) {
            let Some(id) = session.id.as_deref().filter(|v| valid_routeros_id(v)) else {
                continue;
            };
            // Only already uniquely-bound interface counters are accepted. PPP
            // aggregate bytes were deliberately cleared by the usage collector.
            let matching: Vec<_> = interfaces
                .iter()
                .filter(|i| {
                    i.user.as_deref() == Some(&account.username)
                        && i.running.as_deref().and_then(parse_routeros_bool) == Some(true)
                })
                .collect();
            let interface = if matching.len() == 1 {
                matching[0].name.clone()
            } else {
                None
            };
            let counters = session
                .bytes
                .as_deref()
                .and_then(|v| v.split_once('/'))
                .and_then(|(tx, rx)| Some((rx.parse().ok()?, tx.parse().ok()?)));
            let source_ip = ip(session.caller_id.as_deref());
            let assigned_ip = ip(session.address.as_deref());
            let key = serde_json::to_string(&(id, &assigned_ip, &source_ip))
                .map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
            samples.push(Sample {
                account_id: account.account_id.clone(),
                key,
                source_ip,
                assigned_ip,
                uptime: session.uptime.as_deref().and_then(usage::uptime_seconds),
                counters: counters.filter(|_| interface.is_some()),
                interface,
            });
        }
    }
    // Duplicate identities cannot be correlated to physical sessions safely.
    let mut keys = HashSet::new();
    if samples
        .iter()
        .any(|s| !keys.insert((&s.account_id, &s.key)))
    {
        return Err(sqlx::Error::Protocol(
            "ambiguous connection identity".into(),
        ));
    }
    persist(database, &samples, &bound_accounts, uptime, now).await
}

async fn persist(
    database: &SqlitePool,
    samples: &[Sample],
    bound_accounts: &HashSet<&str>,
    uptime: i64,
    now: i64,
) -> Result<(), sqlx::Error> {
    let mut tx = database.begin().await?;
    let collection: (Option<i64>, Option<i64>, bool) = sqlx::query_as(
        "SELECT last_sample_at,router_uptime,available FROM vpn_connection_collection WHERE id=1",
    )
    .fetch_one(&mut *tx)
    .await?;
    if collection.0 == Some(now) && collection.1 == Some(uptime) && collection.2 {
        return Ok(());
    }
    let gap = !collection.2
        || collection
            .0
            .is_none_or(|t| !(1..=MAX_GAP).contains(&(now - t)));
    let reboot = collection.0.zip(collection.1).is_some_and(|(t, u)| {
        uptime.checked_sub(u).is_none_or(|d| {
            d < 0
                || d.checked_sub(now - t)
                    .and_then(i64::checked_abs)
                    .is_none_or(|drift| drift > 5)
        })
    });
    let current = sqlx::query_as::<_,Current>("SELECT id,account_id,session_key,last_seen_at,router_reported_uptime_seconds,baseline_interface,baseline_upload,baseline_download,router_uptime FROM vpn_connection_observation WHERE ended_observed_at IS NULL")
        .fetch_all(&mut *tx).await?;
    let mut continuing = std::collections::HashMap::new();
    let by_key: std::collections::HashMap<_, _> = samples
        .iter()
        .map(|s| ((s.account_id.as_str(), s.key.as_str()), s))
        .collect();
    let present_accounts: HashSet<_> = samples.iter().map(|s| s.account_id.as_str()).collect();
    for old in current {
        let sample = by_key.get(&(old.account_id.as_str(), old.session_key.as_str()));
        let reason = if !bound_accounts.contains(old.account_id.as_str()) {
            Some("account_unbound")
        } else if gap {
            Some("observation_gap")
        } else if reboot {
            Some("router_restarted")
        } else if let Some(sample) = sample {
            if continuous(&old, sample, uptime, now) {
                None
            } else {
                Some("session_changed")
            }
        } else if present_accounts.contains(old.account_id.as_str()) {
            Some("session_changed")
        } else {
            Some("not_observed")
        };
        if let Some(reason) = reason {
            close(&mut tx, old.id, now, reason).await?;
        } else {
            continuing.insert((old.account_id.clone(), old.session_key.clone()), old);
        }
    }
    for sample in samples {
        let (baseline_upload, baseline_download) =
            sample.counters.map_or((None, None), |(u, d)| {
                (Some(u.to_string()), Some(d.to_string()))
            });
        if let Some(old) = continuing.get(&(sample.account_id.clone(), sample.key.clone())) {
            let delta = sample
                .counters
                .filter(|_| {
                    sample.interface.is_some() && sample.interface == old.baseline_interface
                })
                .and_then(|(u, d)| {
                    Some((
                        u.checked_sub(old.baseline_upload.as_deref()?.parse().ok()?)?,
                        d.checked_sub(old.baseline_download.as_deref()?.parse().ok()?)?,
                    ))
                })
                .and_then(|(u, d)| Some((i64::try_from(u).ok()?, i64::try_from(d).ok()?)));
            let (upload, download) = delta.unwrap_or((0, 0));
            let changed=sqlx::query("UPDATE vpn_connection_observation SET last_seen_at=?,router_reported_uptime_seconds=?,router_uptime=?,baseline_interface=?,baseline_upload=?,baseline_download=?,upload_bytes=upload_bytes+?,download_bytes=download_bytes+?,measured_intervals=measured_intervals+?,excluded_intervals=excluded_intervals+? WHERE id=? AND upload_bytes<=9223372036854775807-? AND download_bytes<=9223372036854775807-?")
                .bind(now).bind(sample.uptime).bind(uptime).bind(&sample.interface).bind(&baseline_upload).bind(&baseline_download)
                .bind(upload).bind(download).bind(i64::from(delta.is_some())).bind(i64::from(delta.is_none())).bind(old.id).bind(upload).bind(download).execute(&mut *tx).await?;
            if changed.rows_affected() != 1 {
                return Err(sqlx::Error::Protocol("connection counters overflow".into()));
            }
        } else {
            sqlx::query("INSERT INTO vpn_connection_observation(account_id,session_key,source_ip,assigned_ip,first_seen_at,last_seen_at,estimated_started_at,router_reported_uptime_seconds,baseline_interface,baseline_upload,baseline_download,router_uptime) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)")
                .bind(&sample.account_id).bind(&sample.key).bind(&sample.source_ip).bind(&sample.assigned_ip).bind(now).bind(now)
                .bind(sample.uptime.and_then(|u|now.checked_sub(u)).filter(|t|*t>=0)).bind(sample.uptime).bind(&sample.interface).bind(baseline_upload).bind(baseline_download).bind(uptime).execute(&mut *tx).await?;
        }
    }
    sqlx::query("DELETE FROM vpn_connection_observation WHERE last_seen_at<?")
        .bind(now - 180 * 86400)
        .execute(&mut *tx)
        .await?;
    // Prefer pruning closed observations; collection and response sizes stay bounded.
    sqlx::query("DELETE FROM vpn_connection_observation WHERE id IN (SELECT id FROM vpn_connection_observation ORDER BY (ended_observed_at IS NULL),last_seen_at,id LIMIT max(0,(SELECT count(*) FROM vpn_connection_observation)-?))")
        .bind(MAX_ROWS).execute(&mut *tx).await?;
    sqlx::query("UPDATE vpn_connection_collection SET last_sample_at=?,router_uptime=?,available=1 WHERE id=1").bind(now).bind(uptime).execute(&mut *tx).await?;
    tx.commit().await
}

#[cfg(test)]
#[path = "connection_history_tests.rs"]
mod tests;
