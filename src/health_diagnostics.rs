//! Read-only, authenticated diagnostics. Never serialize configuration or raw errors.
use super::*;
use axum::Extension;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::future::Future;
use tokio::sync::Semaphore;

const CACHE_SECONDS: u64 = 15;
const PROBE_SECONDS: u64 = 4;
const ROUTEROS_PROBE_SECONDS: u64 = 9;
const MAX_CERTIFICATE_BYTES: u64 = 256 * 1024;

pub(super) struct Diagnostics {
    certificate_path: Option<PathBuf>,
    storage_worker: Arc<Semaphore>,
    certificate_worker: Arc<Semaphore>,
    cache: Mutex<Option<(Instant, HealthReport)>>,
}

impl Diagnostics {
    pub(super) fn from_env() -> Self {
        Self {
            certificate_path: optional_env("TLS_CERT_FILE").map(PathBuf::from),
            storage_worker: Arc::new(Semaphore::new(1)),
            certificate_worker: Arc::new(Semaphore::new(1)),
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

/// Cancellation cannot stop a blocking syscall. The owned permit stays inside
/// the queued/running worker after its async caller times out, preventing a
/// fresh worker from accumulating on every cache refresh.
async fn blocking_probe<F, T>(gate: Arc<Semaphore>, work: F) -> Result<T, ()>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let permit = gate.try_acquire_owned().map_err(|_| ())?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|_| ())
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
        bounded_for(
            "routeros",
            Duration::from_secs(ROUTEROS_PROBE_SECONDS),
            routeros_check(&state)
        ),
        bounded("redis", redis_check(&state)),
        bounded("database", database_check(&state.database)),
        bounded(
            "storage",
            storage_check(&state.database, diagnostics.storage_worker.clone())
        ),
        bounded(
            "certificate",
            certificate_check(
                diagnostics.certificate_path.as_deref(),
                diagnostics.certificate_worker.clone()
            )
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

/// Internal observations for the notification worker. Reuses the bounded probes
/// and keeps certificate/storage worker permits alive through blocking syscalls.
pub(super) async fn notification_observations(
    state: &AppState,
    diagnostics: &Diagnostics,
) -> (Option<bool>, Option<u64>, Option<i64>) {
    let (router, storage, certificate) = tokio::join!(
        bounded_for(
            "routeros",
            Duration::from_secs(ROUTEROS_PROBE_SECONDS),
            routeros_check(state)
        ),
        bounded(
            "storage",
            storage_check(&state.database, diagnostics.storage_worker.clone())
        ),
        bounded(
            "certificate",
            certificate_check(
                diagnostics.certificate_path.as_deref(),
                diagnostics.certificate_worker.clone()
            )
        ),
    );
    let connected = if state.routeros.is_some() {
        Some(router.status == "ok")
    } else {
        None
    };
    (
        connected,
        storage.free_bytes.and_then(|value| value.parse().ok()),
        certificate.certificate_expires_at,
    )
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
    // The existing HTTPS client still validates the certificate and hostname.
    // Only HTTP status and parsed response shape determine the public guidance;
    // raw transport errors and private endpoint details stay inside the client.
    match routeros.check_connectivity_diagnostic().await {
        Ok(()) => Check::new(
            "routeros",
            "ok",
            "RouterOS REST responded over verified HTTPS.",
            "Transport trust and this read succeeded. Other RouterOS write permissions and VPN certificate expiry are not tested.",
        ),
        Err(RouterReadError::Unauthorized) => Check::new(
            "routeros",
            "unavailable",
            "The RouterOS management endpoint rejected the portal's sign-in.",
            "Check the existing RouterOS service account credentials and whether REST access is allowed from the portal container. No credentials were changed.",
        ),
        Err(RouterReadError::Forbidden) => Check::new(
            "routeros",
            "unavailable",
            "The RouterOS management endpoint denied this read.",
            "Review the existing service account's read, api and rest-api policies and its allowed address. No router permissions were changed.",
        ),
        Err(RouterReadError::RateLimited) => Check::new(
            "routeros",
            "warning",
            "The RouterOS management endpoint is limiting requests.",
            "Wait before retrying and review other clients using the RouterOS management API. The portal does not automatically retry rate-limited reads.",
        ),
        Err(RouterReadError::Server) => Check::new(
            "routeros",
            "unavailable",
            "The RouterOS management endpoint returned a server error after a safe read retry.",
            "Check RouterOS service health and logs. The portal will recheck automatically; no router settings were changed.",
        ),
        Err(RouterReadError::InvalidResponse) => Check::new(
            "routeros",
            "unavailable",
            "The RouterOS management endpoint returned unexpected data.",
            "Check the HTTPS REST routing, RouterOS compatibility and service account read access. No response body or private value was exposed.",
        ),
        Err(RouterReadError::UnexpectedStatus) => Check::new(
            "routeros",
            "unavailable",
            "The RouterOS management endpoint returned an unexpected status.",
            "Check the configured HTTPS management path and RouterOS REST service. No router settings were changed.",
        ),
        Err(RouterReadError::Transport) => Check::new(
            "routeros",
            "unavailable",
            "The secure RouterOS management connection failed after a safe read retry.",
            "Check container-to-router network access, the management hostname, the HTTPS REST listener and certificate trust. A transport failure alone cannot identify which one failed.",
        ),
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

async fn storage_check(database: &SqlitePool, worker: Arc<Semaphore>) -> Check {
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
    match blocking_probe(worker, move || filesystem_capacity(&PathBuf::from(path))).await {
        Ok(Ok(Some((free, total)))) => storage_capacity(free, total),
        Ok(Ok(None)) => unknown_capacity(),
        _ => Check::unavailable("storage"),
    }
}

fn unknown_capacity() -> Check {
    Check::new(
        "storage",
        "unknown",
        "The filesystem did not report usable capacity.",
        "This host or filesystem did not provide consistent capacity values. Check capacity on the container host; no write test or cleanup was performed.",
    )
}

fn storage_capacity(free: u64, total: u64) -> Check {
    if total == 0 || free > total {
        return unknown_capacity();
    }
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

#[cfg(any(unix, test))]
fn capacity_from_blocks(block: u128, free: u128, total: u128) -> Option<(u64, u64)> {
    if block == 0 || total == 0 || free > total {
        return None;
    }
    let free = u64::try_from(free.checked_mul(block)?).ok()?;
    let total = u64::try_from(total.checked_mul(block)?).ok()?;
    Some((free, total))
}

#[cfg(unix)]
fn filesystem_capacity(path: &std::path::Path) -> Result<Option<(u64, u64)>, ()> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| ())?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: CString is NUL terminated and stat points to writable memory for
    // exactly one statvfs. The struct is read only after a successful call.
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(());
    }
    // SAFETY: statvfs returned success and initialized the whole structure.
    let stat = unsafe { stat.assume_init() };
    Ok(capacity_from_blocks(
        u128::from(stat.f_frsize),
        u128::from(stat.f_bavail),
        u128::from(stat.f_blocks),
    ))
}

#[cfg(not(unix))]
fn filesystem_capacity(_: &std::path::Path) -> Result<Option<(u64, u64)>, ()> {
    Ok(None)
}

async fn certificate_check(path: Option<&std::path::Path>, worker: Arc<Semaphore>) -> Check {
    let Some(path) = path else {
        return Check::new(
            "certificate",
            "not_configured",
            "The portal does not terminate TLS with a configured certificate file.",
            "If HTTPS terminates elsewhere, check renewal there. Public certificate trust and expiry cannot be inferred by this local check.",
        );
    };
    let path = path.to_owned();
    match blocking_probe(worker, move || {
        let bytes = read_bounded_certificate(&path)?;
        certificate_metadata(&bytes, time::OffsetDateTime::now_utc().unix_timestamp())
    })
    .await
    {
        Ok(Ok(check)) => check,
        _ => Check::unavailable("certificate"),
    }
}

fn read_bounded_certificate(path: &std::path::Path) -> Result<Vec<u8>, ()> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A FIFO/device must not block open before we can inspect its fstat.
        options.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(|_| ())?;
    // Inspect the opened object, following legitimate certificate-file symlinks.
    // Never read a pipe, device, directory or a certificate over the size limit.
    let metadata = file.metadata().map_err(|_| ())?;
    if !metadata.is_file() || metadata.len() > MAX_CERTIFICATE_BYTES {
        return Err(());
    }
    let mut bytes = Vec::new();
    file.take(MAX_CERTIFICATE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() as u64 > MAX_CERTIFICATE_BYTES {
        return Err(());
    }
    Ok(bytes)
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
        for (free, total) in [(0, 0), (1, 0), (11, 10)] {
            let check = storage_capacity(free, total);
            assert_eq!(check.status, "unknown");
            assert!(check.free_bytes.is_none());
            assert!(check.total_bytes.is_none());
        }
        assert_eq!(capacity_from_blocks(0, 5, 10), None);
        assert_eq!(capacity_from_blocks(4096, 0, 0), None);
        assert_eq!(capacity_from_blocks(4096, 11, 10), None);
        assert_eq!(capacity_from_blocks(u128::MAX, 1, 2), None);
        assert_eq!(capacity_from_blocks(4096, 5, 10), Some((20480, 40960)));
    }

    #[tokio::test]
    async fn timed_out_blocking_worker_retains_its_only_permit_until_it_finishes() {
        let worker = Arc::new(Semaphore::new(1));
        let gate = worker.clone();
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (entered, started) = tokio::sync::oneshot::channel();
        let probe = tokio::spawn(async move {
            bounded_for("storage", Duration::from_millis(30), async {
                let _ = blocking_probe(gate, move || {
                    let _ = entered.send(());
                    let _ = wait.recv();
                })
                .await;
                Check::new("storage", "ok", "Finished", "Fixture")
            })
            .await
        });
        tokio::time::timeout(Duration::from_secs(5), started)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(probe.await.unwrap().status, "unavailable");
        assert_eq!(worker.available_permits(), 0);
        // A refresh while the old syscall is still running may not queue another.
        assert!(
            blocking_probe(worker.clone(), || panic!("second worker must not run"))
                .await
                .is_err()
        );
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while worker.available_permits() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(blocking_probe(worker, || 7).await, Ok(7));
    }

    #[test]
    fn certificate_reader_accepts_only_regular_bounded_files() {
        let path =
            std::env::temp_dir().join(format!("portal-health-cert-{}", uuid::Uuid::new_v4()));
        std::fs::write(&path, b"public certificate fixture").unwrap();
        assert_eq!(
            read_bounded_certificate(&path),
            Ok(b"public certificate fixture".to_vec())
        );
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(MAX_CERTIFICATE_BYTES + 1).unwrap();
        drop(file);
        assert!(read_bounded_certificate(&path).is_err());
        std::fs::remove_file(path).unwrap();
        assert!(read_bounded_certificate(&std::env::temp_dir()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn certificate_reader_follows_regular_symlinks_and_rejects_fifo_and_device() {
        use std::os::unix::{ffi::OsStrExt, fs::symlink};
        let root =
            std::env::temp_dir().join(format!("portal-health-cert-types-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let certificate = root.join("leaf.pem");
        let link = root.join("current.pem");
        let fifo = root.join("not-a-certificate.pipe");
        std::fs::write(&certificate, b"public certificate fixture").unwrap();
        symlink(&certificate, &link).unwrap();
        assert_eq!(
            read_bounded_certificate(&link),
            Ok(b"public certificate fixture".to_vec())
        );
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: c_fifo is a valid NUL-terminated path in this test's new directory.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        assert!(read_bounded_certificate(&fifo).is_err());
        assert!(read_bounded_certificate(std::path::Path::new("/dev/null")).is_err());
        std::fs::remove_file(fifo).unwrap();
        std::fs::remove_file(link).unwrap();
        std::fs::remove_file(certificate).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[tokio::test]
    async fn database_and_certificate_failures_are_independent_and_sanitized() {
        let database = SqlitePool::connect("sqlite::memory:").await.unwrap();
        let (database, certificate) = tokio::join!(
            database_check(&database),
            certificate_check(None, Arc::new(Semaphore::new(1)))
        );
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
            telegram: Arc::new(crate::telegram_notifications::Notifications::disabled()),
            api_access: Arc::new(crate::management_api::ApiAccess::default()),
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
            storage_worker: Arc::new(Semaphore::new(1)),
            certificate_worker: Arc::new(Semaphore::new(1)),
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
