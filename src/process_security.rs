//! Limit routine HTTP logs and ordinary Linux process/core inspection exposure.
//!
//! This does not protect secrets from a compromised portal, privileged host/router
//! administrators or kernel crash collection outside the process boundary.

use axum::{body::Body, extract::MatchedPath, http::Request};
use tracing::Span;

#[derive(Debug, thiserror::Error)]
#[error("process exposure protection could not be enforced")]
pub(super) struct HardeningError;

#[cfg(any(target_os = "linux", test))]
fn enforce_dumpability(
    set: impl FnOnce() -> i32,
    get: impl FnOnce() -> i32,
) -> Result<(), HardeningError> {
    if set() == 0 && get() == 0 {
        Ok(())
    } else {
        Err(HardeningError)
    }
}

#[cfg(target_os = "linux")]
pub(super) fn harden_process() -> Result<(), HardeningError> {
    // prctl is variadic: use explicitly sized unsigned-long arguments.
    enforce_dumpability(
        || unsafe {
            libc::prctl(
                libc::PR_SET_DUMPABLE,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        },
        || unsafe {
            libc::prctl(
                libc::PR_GET_DUMPABLE,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        },
    )?;
    // Direct binary startup should have the same private creation mask as the
    // image entrypoint, including files SQLite creates after startup.
    unsafe {
        libc::umask(0o077);
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn harden_process() -> Result<(), HardeningError> {
    // Development on other platforms does not claim Linux dump/ptrace protection.
    #[cfg(unix)]
    unsafe {
        libc::umask(0o077);
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn protect_database(path: &std::path::Path) -> Result<(), HardeningError> {
    use std::{
        fs::{File, OpenOptions, Permissions},
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
    };

    fn protect(path: &std::path::Path) -> Result<(), HardeningError> {
        // Missing files remain missing: SQLite mode=rw must not silently create
        // a new database. New mode=rwc files use the process's private umask and
        // are checked again before migrations or application credentials exist.
        // O_NOFOLLOW rejects symlinks and NONBLOCK prevents a swapped FIFO from
        // hanging startup. Only descriptor-verified regular files are chmodded.
        let file: File = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(HardeningError),
        };
        if !file.metadata().map_err(|_| HardeningError)?.is_file() {
            return Err(HardeningError);
        }
        file.set_permissions(Permissions::from_mode(0o600))
            .map_err(|_| HardeningError)?;
        if file
            .metadata()
            .map_err(|_| HardeningError)?
            .permissions()
            .mode()
            & 0o777
            != 0o600
        {
            return Err(HardeningError);
        }
        Ok(())
    }

    protect(path)?;
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        protect(std::path::Path::new(&sidecar))?;
    }
    // Parent directories remain operator-managed. A privileged/concurrent host
    // actor can still replace paths between this guard and SQLite's own open.
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn protect_database(_path: &std::path::Path) -> Result<(), HardeningError> {
    Ok(())
}

pub(super) fn request_span(request: &Request<Body>) -> Span {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str)
        .unwrap_or("<unmatched>");
    let method = match request.method().as_str() {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "OPTIONS" => "OPTIONS",
        "CONNECT" => "CONNECT",
        "TRACE" => "TRACE",
        _ => "OTHER",
    };
    // Never log a concrete URI/path/query, headers, cookies or request/response
    // bodies. MatchedPath is the static route template, not the account name.
    tracing::debug_span!("request", method, route)
}

pub(super) fn diagnostic_event_allowed(metadata: &tracing::Metadata<'_>) -> bool {
    // Keep application and sanitized HTTP diagnostics configurable through
    // RUST_LOG. Do not let a broad debug/trace setting opt dependencies into
    // verbose protocol/connection/session diagnostics. Current Fred features do
    // not enable raw frame logging; this ceiling is defense in depth.
    *metadata.level() <= tracing::Level::INFO
        || metadata.target() == "vpn_portal"
        || metadata.target().starts_with("vpn_portal::")
        || metadata.target().starts_with("tower_http::trace::")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, http::header, routing::get};
    use std::{
        io::Write,
        sync::{Arc, Mutex},
    };
    use tower::ServiceExt;
    use tower_http::trace::TraceLayer;
    use tracing::instrument::WithSubscriber;

    #[derive(Clone)]
    struct Logs(Arc<Mutex<Vec<u8>>>);
    impl Write for Logs {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Logs {
        type Writer = Self;
        fn make_writer(&'a self) -> Self {
            self.clone()
        }
    }

    #[test]
    fn hardening_fails_closed_when_set_or_readback_fails() {
        assert!(enforce_dumpability(|| 0, || 0).is_ok());
        assert!(enforce_dumpability(|| -1, || 0).is_err());
        assert!(enforce_dumpability(|| 0, || 1).is_err());
        assert!(enforce_dumpability(|| 0, || -1).is_err());
    }

    #[tokio::test]
    async fn debug_http_logs_include_route_template_and_exclude_request_values() {
        let output = Logs(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(output.clone())
            .finish();
        let app = Router::new()
            .route("/api/vpn-users/{username}", get(|| async { "ok" }))
            .layer(TraceLayer::new_for_http().make_span_with(request_span));
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/vpn-users/private-account-marker?password=query-secret-marker")
                    .header(header::AUTHORIZATION, "Bearer header-secret-marker")
                    .header(header::COOKIE, "session=cookie-secret-marker")
                    .body(Body::from("body-secret-marker"))
                    .unwrap(),
            )
            .with_subscriber(subscriber)
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert!(
            logs.contains("/api/vpn-users/{username}"),
            "safe route span must be emitted"
        );
        for marker in [
            "private-account-marker",
            "query-secret-marker",
            "header-secret-marker",
            "cookie-secret-marker",
            "body-secret-marker",
        ] {
            assert!(
                !logs.contains(marker),
                "raw request value appeared in routine HTTP logs"
            );
        }
    }

    #[test]
    fn broad_trace_setting_cannot_enable_verbose_dependency_targets() {
        use tracing_subscriber::{EnvFilter, layer::SubscriberExt};
        let output = Logs(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::registry()
            .with(EnvFilter::new("trace,fred::protocol=trace"))
            .with(tracing_subscriber::filter::filter_fn(
                diagnostic_event_allowed,
            ))
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(output.clone()),
            );
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!(target:"vpn_portal::safe_probe", "safe application debug retained");
            tracing::debug!(target:"tower_http::trace::on_request", "safe HTTP debug retained");
            tracing::trace!(target:"fred::protocol", "synthetic dependency-secret-marker");
            tracing::debug!(target:"h2::codec", "synthetic dependency-header-marker");
            tracing::warn!(target:"fred::router", "safe dependency warning retained");
        });
        let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("safe application debug retained"));
        assert!(logs.contains("safe HTTP debug retained"));
        assert!(logs.contains("safe dependency warning retained"));
        assert!(!logs.contains("dependency-secret-marker"));
        assert!(!logs.contains("dependency-header-marker"));
    }

    #[cfg(unix)]
    struct Scratch(std::path::PathBuf);
    #[cfg(unix)]
    impl Scratch {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("vpn-file-protection-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    #[cfg(unix)]
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn existing_sqlite_files_become_private_without_changing_bytes() {
        use std::{fs, os::unix::fs::PermissionsExt};
        let scratch = Scratch::new();
        let database = scratch.0.join("portal.sqlite");
        for suffix in ["", "-wal", "-shm"] {
            let path = scratch.0.join(format!("portal.sqlite{suffix}"));
            fs::write(&path, format!("synthetic-private-bytes{suffix}")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        }
        protect_database(&database).unwrap();
        for suffix in ["", "-wal", "-shm"] {
            let path = scratch.0.join(format!("portal.sqlite{suffix}"));
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::read_to_string(path).unwrap(),
                format!("synthetic-private-bytes{suffix}")
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn database_creation_preserves_sqlite_modes_and_is_protected_before_writes() {
        use std::{fs, os::unix::fs::PermissionsExt};
        let scratch = Scratch::new();
        let database = scratch.0.join("portal.sqlite");
        protect_database(&database).unwrap();
        assert!(
            !database.exists(),
            "the guard must not create mode=rw databases"
        );
        let rw = format!("sqlite://{}?mode=rw", database.display());
        assert!(sqlx::SqlitePool::connect(&rw).await.is_err());
        assert!(!database.exists());
        let rwc = format!("sqlite://{}?mode=rwc", database.display());
        let pool = sqlx::SqlitePool::connect(&rwc).await.unwrap();
        protect_database(&database).unwrap();
        assert_eq!(
            fs::metadata(&database).unwrap().permissions().mode() & 0o777,
            0o600
        );
        sqlx::query("CREATE TABLE fixture (value TEXT)")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
    }

    #[cfg(unix)]
    #[test]
    fn sqlite_guards_refuse_symlinks_and_non_regular_files() {
        use std::{
            fs,
            os::unix::fs::{PermissionsExt, symlink},
        };
        let scratch = Scratch::new();
        let target = scratch.0.join("untouched");
        fs::write(&target, "must-not-change").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        let database = scratch.0.join("portal.sqlite");
        symlink(&target, &database).unwrap();
        assert!(protect_database(&database).is_err());
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "must-not-change");
        fs::remove_file(&database).unwrap();
        symlink(&target, scratch.0.join("portal.sqlite-wal")).unwrap();
        assert!(protect_database(&database).is_err());
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o644
        );
        fs::remove_file(scratch.0.join("portal.sqlite-wal")).unwrap();
        fs::create_dir(scratch.0.join("portal.sqlite-shm")).unwrap();
        assert!(protect_database(&database).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn sqlite_fifo_is_rejected_without_blocking_startup() {
        use std::{
            ffi::CString,
            os::unix::ffi::OsStrExt,
            time::{Duration, Instant},
        };
        let scratch = Scratch::new();
        let database = scratch.0.join("portal.sqlite");
        let cpath = CString::new(database.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "process_security::tests::sqlite_fifo_probe",
                "--ignored",
            ])
            .env("VPN_SQLITE_FIFO_PROBE_PATH", &database)
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("SQLite special-file guard blocked startup");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "invoked only by the isolated special-file parent test"]
    fn sqlite_fifo_probe() {
        let path = std::env::var_os("VPN_SQLITE_FIFO_PROBE_PATH")
            .expect("parent-provided synthetic FIFO path");
        assert!(protect_database(std::path::Path::new(&path)).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_dumpability_is_enforced_in_an_isolated_process() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "process_security::tests::linux_dumpability_probe",
                "--ignored",
            ])
            .env("VPN_PROCESS_HARDENING_PROBE", "1")
            .status()
            .unwrap();
        assert!(status.success(), "Linux process hardening probe failed");
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "invoked only by the isolated Linux parent test"]
    fn linux_dumpability_probe() {
        assert_eq!(
            std::env::var("VPN_PROCESS_HARDENING_PROBE").as_deref(),
            Ok("1")
        );
        harden_process().unwrap();
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let scratch = Scratch::new();
        let private = scratch.0.join("new-private-file");
        let file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o666)
            .open(private)
            .unwrap();
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        // harden_process checks PR_GET_DUMPABLE == 0 after applying it.
    }
}
