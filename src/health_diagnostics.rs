//! Read-only, authenticated diagnostics. Never serialize configuration or raw errors.
use super::*;
use axum::Extension;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::future::Future;

const CACHE_SECONDS: u64 = 15;
const PROBE_SECONDS: u64 = 4;
const MAX_CERTIFICATE_BYTES: u64 = 256 * 1024;

pub(super) struct Diagnostics {
    certificate_path: Option<PathBuf>,
    cache: Mutex<Option<(Instant, HealthReport)>>,
}

impl Diagnostics {
    pub(super) fn from_env() -> Self {
        Self {
            certificate_path: optional_env("TLS_CERT_FILE").map(PathBuf::from),
            cache: Mutex::new(None),
        }
    }
}

#[derive(Clone, Serialize)]
pub(super) struct HealthReport {
    checked_at: i64,
    cache_seconds: u64,
    read_only: bool,
    checks: Vec<Check>,
}

#[derive(Clone, Serialize)]
struct Check {
    component: &'static str,
    status: &'static str,
    summary: &'static str,
    guidance: &'static str,
    latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    free_bytes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    total_bytes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate_expires_at: Option<i64>,
}

impl Check {
    fn new(
        component: &'static str,
        status: &'static str,
        summary: &'static str,
        guidance: &'static str,
    ) -> Self {
        Self {
            component,
            status,
            summary,
            guidance,
            latency_ms: None,
            free_bytes: None,
            total_bytes: None,
            certificate_expires_at: None,
        }
    }

    fn unavailable(component: &'static str) -> Self {
        let guidance = match component {
            "routeros" => {
                "Check RouterOS REST permissions, HTTPS trust, network access and the configured management hostname. No router changes were made."
            }
            "redis" => {
                "Check that the private Redis container is running and reachable with the configured session-storage credentials."
            }
            "database" => {
                "Check the persistent data mount, database permissions and migration logs. Diagnostics do not repair or restore the database."
            }
            "storage" => {
                "Check the portal data mount and filesystem capacity. No write test or cleanup was performed."
            }
            _ => {
                "Check the configured portal certificate file and its renewal process. The private-key file is never opened by diagnostics."
            }
        };
        Self::new(
            component,
            "unavailable",
            "The check could not be completed.",
            guidance,
        )
    }
}

/// A separate route extension keeps probe state private to this application.
pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/health-diagnostics", get(report))
        .layer(Extension(Arc::new(Diagnostics::from_env())))
}

async fn bounded<F>(component: &'static str, probe: F) -> Check
where
    F: Future<Output = Check>,
{
    bounded_for(component, Duration::from_secs(PROBE_SECONDS), probe).await
}

async fn bounded_for<F>(component: &'static str, timeout: Duration, probe: F) -> Check
where
    F: Future<Output = Check>,
{
    let start = Instant::now();
    let mut result = tokio::time::timeout(timeout, probe)
        .await
        .unwrap_or_else(|_| Check::unavailable(component));
    result.latency_ms = Some(start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64);
    result
}

pub(super) async fn report(
    State(state): State<AppState>,
    session: Session,
    Extension(diagnostics): Extension<Arc<Diagnostics>>,
) -> Result<Json<HealthReport>, (StatusCode, Json<ApiError>)> {
    require_admin_read(&session).await?;
    // Serialize callers and cache failures too, bounding repeated management probes.
    let mut cache = diagnostics.cache.lock().await;
    if let Some((at, report)) = cache.as_ref()
        && at.elapsed() < Duration::from_secs(CACHE_SECONDS)
    {
        return Ok(Json(report.clone()));
    }
    let (routeros, redis, database, storage, certificate) = tokio::join!(
        bounded("routeros", routeros_check(&state)),
        bounded("redis", redis_check(&state)),
        bounded("database", database_check(&state.database)),
        bounded("storage", storage_check(&state.database)),
        bounded(
            "certificate",
            certificate_check(diagnostics.certificate_path.as_deref())
        ),
    );
    let report = HealthReport {
        checked_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        cache_seconds: CACHE_SECONDS,
        read_only: true,
        checks: vec![routeros, redis, database, storage, certificate],
    };
    *cache = Some((Instant::now(), report.clone()));
    Ok(Json(report))
}

async fn routeros_check(state: &AppState) -> Check {
    let Some(routeros) = &state.routeros else {
        return Check::new(
            "routeros",
            "not_configured",
            "RouterOS management is not configured.",
            "Configure the RouterOS HTTPS origin, service credentials and trusted CA before managing VPN users.",
        );
    };
    // Successful reads use the existing HTTPS-only client with certificate and
    // hostname verification. A failure is not mislabelled as a certificate error.
    match routeros
        .get_single_json::<RouterResource>("system/resource", "board-name")
        .await
    {
        Ok(resource)
            if resource
                .model
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()) =>
        {
            Check::new(
                "routeros",
                "ok",
                "RouterOS REST responded over verified HTTPS.",
                "Transport trust and this read succeeded. Other RouterOS write permissions and VPN certificate expiry are not tested.",
            )
        }
        _ => Check::unavailable("routeros"),
    }
}

async fn redis_check(state: &AppState) -> Check {
    let Some(redis) = &state.redis else {
        return Check::new(
            "redis",
            "not_configured",
            "Redis session storage is not configured.",
            "Production sign-in requires a private Redis service. Diagnostics never expose its connection string.",
        );
    };
    match redis.ping::<String>(None).await {
        Ok(reply) if reply == "PONG" => Check::new(
            "redis",
            "ok",
            "Redis answered the session-storage ping.",
            "This is a reachability check; session persistence and backup recovery are not tested.",
        ),
        _ => Check::unavailable("redis"),
    }
}

async fn database_check(database: &SqlitePool) -> Check {
    let expected: Vec<(i64, Vec<u8>)> = sqlx::migrate!()
        .iter()
        .filter(|m| !m.migration_type.is_down_migration())
        .map(|m| (m.version, m.checksum.to_vec()))
        .collect();
    let result = sqlx::query_as::<_, (i64, i64, Vec<u8>)>(
        "SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version LIMIT ?",
    )
    .bind(expected.len() as i64 + 1)
    .fetch_all(database)
    .await;
    match result {
        Ok(rows)
            if rows.len() == expected.len()
                && rows.iter().zip(expected).all(
                    |((version, success, checksum), (expected, expected_checksum))| {
                        *version == expected && *success == 1 && *checksum == expected_checksum
                    },
                ) =>
        {
            Check::new(
                "database",
                "ok",
                "SQLite responds and recorded migrations match this build.",
                "This lightweight read is not an integrity scan, write test or backup verification.",
            )
        }
        Ok(_) => Check::new(
            "database",
            "warning",
            "The migration state does not match this build.",
            "Review startup migration logs and deploy the matching application build. No migration or repair was attempted.",
        ),
        Err(_) => Check::unavailable("database"),
    }
}

async fn storage_check(database: &SqlitePool) -> Check {
    let files = sqlx::query_as::<_, (i64, String, String)>("PRAGMA database_list")
        .fetch_all(database)
        .await;
    let path = match files {
        Ok(files) => files
            .into_iter()
            .find(|(_, name, _)| name == "main")
            .map(|(_, _, file)| file)
            .filter(|file| !file.is_empty()),
        Err(_) => None,
    };
    let Some(path) = path else {
        return Check::new(
            "storage",
            "unknown",
            "Persistent database filesystem capacity is unavailable.",
            "An in-memory database or unavailable data mount cannot provide persistent-storage capacity.",
        );
    };
    match tokio::task::spawn_blocking(move || filesystem_capacity(&PathBuf::from(path))).await {
        Ok(Some((free, total))) => storage_capacity(free, total),
        _ => Check::unavailable("storage"),
    }
}

fn storage_capacity(free: u64, total: u64) -> Check {
    let low = free < 64 * 1024 * 1024 || u128::from(free) * 100 < u128::from(total) * 5;
    let mut check = if low {
        Check::new(
            "storage",
            "warning",
            "The database filesystem has little free space.",
            "Review storage use before updates or new data. No files were removed. Capacity is filesystem-wide, not a deployment-fit or quota guarantee.",
        )
    } else {
        Check::new(
            "storage",
            "ok",
            "The database filesystem reports available space.",
            "Capacity is filesystem-wide and excludes deployment size, quotas and write verification. No files were created or removed.",
        )
    };
    check.free_bytes = Some(free.to_string());
    check.total_bytes = Some(total.to_string());
    check
}

#[cfg(unix)]
fn filesystem_capacity(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: CString is NUL terminated and stat points to writable memory for
    // exactly one statvfs. The struct is read only after a successful call.
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return None;
    }
    let stat = unsafe { stat.assume_init() };
    let block = u64::try_from(u128::from(stat.f_frsize)).ok()?;
    let free = u64::try_from(u128::from(stat.f_bavail))
        .ok()?
        .checked_mul(block)?;
    let total = u64::try_from(u128::from(stat.f_blocks))
        .ok()?
        .checked_mul(block)?;
    Some((free, total))
}

#[cfg(not(unix))]
fn filesystem_capacity(_: &std::path::Path) -> Option<(u64, u64)> {
    None
}

async fn certificate_check(path: Option<&std::path::Path>) -> Check {
    let Some(path) = path else {
        return Check::new(
            "certificate",
            "not_configured",
            "The portal does not terminate TLS with a configured certificate file.",
            "If HTTPS terminates elsewhere, check renewal there. Public certificate trust and expiry cannot be inferred by this local check.",
        );
    };
    use tokio::io::AsyncReadExt;
    let result = async {
        let file = tokio::fs::File::open(path).await.map_err(|_| ())?;
        let mut bytes = Vec::new();
        file.take(MAX_CERTIFICATE_BYTES + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| ())?;
        if bytes.len() as u64 > MAX_CERTIFICATE_BYTES {
            return Err(());
        }
        certificate_metadata(&bytes, time::OffsetDateTime::now_utc().unix_timestamp())
    }
    .await;
    result.unwrap_or_else(|_| Check::unavailable("certificate"))
}

fn certificate_metadata(pem: &[u8], now: i64) -> Result<Check, ()> {
    let der = CertificateDer::from_pem_slice(pem).map_err(|_| ())?;
    let (rest, certificate) = x509_parser::parse_x509_certificate(&der).map_err(|_| ())?;
    if !rest.is_empty() {
        return Err(());
    }
    let validity = certificate.validity();
    let before = validity.not_before.timestamp();
    let after = validity.not_after.timestamp();
    let mut check = if now < before {
        Check::new(
            "certificate",
            "warning",
            "The configured portal leaf certificate is not valid yet.",
            "Check the system clock and certificate activation time. This does not verify public trust or the certificate currently served by a proxy.",
        )
    } else if now >= after {
        Check::new(
            "certificate",
            "warning",
            "The configured portal leaf certificate has expired.",
            "Renew the portal certificate and restart the TLS listener with the renewed files. Diagnostics do not change certificates.",
        )
    } else if after.saturating_sub(now) <= 30 * 86400 {
        Check::new(
            "certificate",
            "warning",
            "The configured portal leaf certificate expires within 30 days.",
            "Check renewal before expiry. This reads the configured file; public trust, key matching and the active listener are not revalidated.",
        )
    } else {
        Check::new(
            "certificate",
            "ok",
            "The configured portal leaf certificate is within its validity period.",
            "This reads the configured file; public trust, hostname, full chain, key matching and the active listener are not revalidated.",
        )
    };
    check.certificate_expires_at = Some(after);
    Ok(check)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn timeouts_are_bounded_and_do_not_serialize_errors() {
        let check = bounded_for("routeros", Duration::from_millis(5), async {
            std::future::pending::<Check>().await
        })
        .await;
        assert_eq!(check.status, "unavailable");
        let serialized = serde_json::to_string(&check).unwrap();
        assert!(!serialized.contains("password"));
        assert!(!serialized.contains("https://"));
        assert!(check.latency_ms.is_some());
    }

    #[test]
    fn storage_units_and_thresholds_do_not_overflow() {
        let check = storage_capacity(u64::MAX - 1, u64::MAX);
        assert_eq!(check.status, "ok");
        assert_eq!(check.free_bytes.as_deref(), Some("18446744073709551614"));
        assert_eq!(
            storage_capacity(20 * 1024 * 1024, 1024 * 1024 * 1024).status,
            "warning"
        );
        assert_eq!(
            storage_capacity(100 * 1024 * 1024, 10 * 1024 * 1024 * 1024).status,
            "warning"
        );
    }

    #[tokio::test]
    async fn database_and_certificate_failures_are_independent_and_sanitized() {
        let database = SqlitePool::connect("sqlite::memory:").await.unwrap();
        let (database, certificate) =
            tokio::join!(database_check(&database), certificate_check(None));
        assert_eq!(database.status, "unavailable");
        assert_eq!(certificate.status, "not_configured");
        let serialized = serde_json::to_string(&vec![database, certificate]).unwrap();
        assert!(!serialized.contains("_sqlx_migrations"));
        assert!(!serialized.contains("sqlite::memory"));
    }

    #[tokio::test]
    async fn migrated_database_read_passes_and_missing_migration_warns() {
        let database = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!().run(&database).await.unwrap();
        assert_eq!(database_check(&database).await.status, "ok");
        sqlx::query("UPDATE _sqlx_migrations SET checksum = X'00' WHERE version=1")
            .execute(&database)
            .await
            .unwrap();
        assert_eq!(database_check(&database).await.status, "warning");
        sqlx::query("DELETE FROM _sqlx_migrations WHERE version=1")
            .execute(&database)
            .await
            .unwrap();
        assert_eq!(database_check(&database).await.status, "warning");
    }

    #[test]
    fn certificate_validity_warns_for_expired_future_and_renewal_window() {
        let cert = rcgen::generate_simple_self_signed(vec!["fixture.example.test".into()]).unwrap();
        let pem = cert.cert.pem();
        let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(&der).unwrap();
        let before = parsed.validity().not_before.timestamp();
        let after = parsed.validity().not_after.timestamp();
        assert_eq!(
            certificate_metadata(pem.as_bytes(), before - 1)
                .unwrap()
                .status,
            "warning"
        );
        assert_eq!(
            certificate_metadata(pem.as_bytes(), before + 86400)
                .unwrap()
                .status,
            "ok"
        );
        assert_eq!(
            certificate_metadata(pem.as_bytes(), after - 86400)
                .unwrap()
                .status,
            "warning"
        );
        assert_eq!(
            certificate_metadata(pem.as_bytes(), after).unwrap().status,
            "warning"
        );
        assert!(certificate_metadata(b"private fixture invalid certificate", before).is_err());
    }

    fn test_state(database: SqlitePool) -> AppState {
        AppState {
            database,
            redis: None,
            routeros: None,
            owner_email: "private-owner@fixture.example.test".into(),
            owner_security: None,
            openvpn_public_host: "private-vpn.fixture.example.test".into(),
            profile_vault: None,
            device_backend: None,
            openvpn_setup: None,
            setup_token: Arc::new(Mutex::new(None)),
            account_lifecycle_lock: Arc::new(Mutex::new(())),
            routeros_setup_lock: Arc::new(Mutex::new(())),
            readiness: Arc::new(Mutex::new(None)),
            dummy_password_hash: String::new(),
        }
    }

    #[tokio::test]
    async fn authentication_precedes_probes_and_cached_failures_are_safe() {
        let database = SqlitePool::connect("sqlite::memory:").await.unwrap();
        let state = test_state(database.clone());
        database.close().await;
        let diagnostics = Arc::new(Diagnostics {
            certificate_path: Some("/private/fixture/never-serialize.pem".into()),
            cache: Mutex::new(None),
        });
        for role in [None, Some("client"), Some("unsupported")] {
            let session =
                Session::new(None, Arc::new(tower_sessions::MemoryStore::default()), None);
            if let Some(role) = role {
                session.insert(SESSION_ROLE, role).await.unwrap();
            }
            let error = report(
                State(state.clone()),
                session,
                Extension(diagnostics.clone()),
            )
            .await
            .err()
            .unwrap();
            assert_eq!(
                error.0,
                if role.is_none() {
                    StatusCode::UNAUTHORIZED
                } else {
                    StatusCode::FORBIDDEN
                }
            );
            assert!(diagnostics.cache.lock().await.is_none());
        }
        let session = Session::new(None, Arc::new(tower_sessions::MemoryStore::default()), None);
        session.insert(SESSION_ROLE, "owner").await.unwrap();
        let first = report(
            State(state.clone()),
            session.clone(),
            Extension(diagnostics.clone()),
        )
        .await
        .ok()
        .expect("authorized health report")
        .0;
        let second = report(State(state), session, Extension(diagnostics))
            .await
            .ok()
            .expect("authorized cached health report")
            .0;
        assert_eq!(first.checked_at, second.checked_at);
        assert_eq!(first.checks.len(), 5);
        assert_eq!(first.checks[0].status, "not_configured");
        assert_eq!(first.checks[2].status, "unavailable");
        let json = serde_json::to_string(&first).unwrap();
        for private in [
            "private-owner",
            "private-vpn",
            "/private/fixture",
            "never-serialize",
            "sqlite::memory",
        ] {
            assert!(!json.contains(private));
        }
    }
}
