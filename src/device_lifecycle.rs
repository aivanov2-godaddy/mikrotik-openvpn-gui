//! Compare-and-swap transitions for persisted VPN device issuance and revocation.
//!
//! The caller must still serialize account operations with the account lifecycle
//! lock and verify remote RouterOS effects before advancing a row. The SQL
//! predicates make retries safe across processes and reject stale operations.

use sqlx::SqlitePool;
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceStatus {
    Pending,
    Active,
    Revoking,
    Revoked,
}

impl DeviceStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Revoking => "revoking",
            Self::Revoked => "revoked",
        }
    }
}

#[derive(Debug, Error)]
pub enum DeviceTransitionError {
    #[error("device lifecycle transition is not allowed")]
    InvalidTransition,
    #[error("device lifecycle operation identifier is invalid")]
    InvalidOperationId,
    #[error("this device transition requires a complete certificate identity")]
    CertificateIdentityRequired,
    #[error("certificate identity can only be attached during a pending transition")]
    UnexpectedCertificateIdentity,
    #[error("certificate identity fields must be provided together")]
    IncompleteCertificateIdentity,
    #[error("certificate identity is invalid")]
    InvalidCertificateIdentity,
    #[error("device identity or display name is invalid")]
    InvalidDeviceInput,
    #[error("database transition failed")]
    Database(#[from] sqlx::Error),
}

#[derive(Clone, Debug)]
pub struct DeviceTransition {
    pub account_id: String,
    pub device_id: String,
    pub expected_status: DeviceStatus,
    pub expected_operation_id: Option<String>,
    pub next_status: DeviceStatus,
    pub next_operation_id: String,
    pub certificate_id: Option<String>,
    pub certificate_fingerprint: Option<String>,
}

/// Apply one verified transition if the stored row still matches its expected
/// account, status, operation, and certificate identity. Returns `false` when a
/// concurrent request already changed the row or the row does not exist.
pub async fn transition_device(
    database: &SqlitePool,
    transition: &DeviceTransition,
) -> Result<bool, DeviceTransitionError> {
    validate_transition(transition)?;

    let result = sqlx::query(
        "UPDATE vpn_device \
         SET status = ?, operation_id = ?, \
             certificate_id = COALESCE(certificate_id, ?), \
             certificate_fingerprint = COALESCE(certificate_fingerprint, ?), \
             revoked_at = CASE WHEN ? = 'revoked' THEN CURRENT_TIMESTAMP ELSE NULL END, \
             updated_at = CURRENT_TIMESTAMP \
         WHERE id = ? AND account_id = ? AND status = ? AND operation_id IS ? \
           AND (? IS NULL OR certificate_id IS NULL \
                OR (certificate_id = ? AND certificate_fingerprint = ?))",
    )
    .bind(transition.next_status.as_str())
    .bind(&transition.next_operation_id)
    .bind(transition.certificate_id.as_deref())
    .bind(transition.certificate_fingerprint.as_deref())
    .bind(transition.next_status.as_str())
    .bind(&transition.device_id)
    .bind(&transition.account_id)
    .bind(transition.expected_status.as_str())
    .bind(transition.expected_operation_id.as_deref())
    .bind(transition.certificate_id.as_deref())
    .bind(transition.certificate_id.as_deref())
    .bind(transition.certificate_fingerprint.as_deref())
    .execute(database)
    .await?;

    Ok(result.rows_affected() == 1)
}

/// Reserve a pending device only while its owning account is active.
/// The `INSERT ... SELECT` makes the account-state check atomic with reservation.
pub async fn reserve_pending_device(
    database: &SqlitePool,
    account_id: &str,
    device_id: &str,
    device_name: &str,
    operation_id: &str,
) -> Result<bool, DeviceTransitionError> {
    if !valid_operation_id(device_id)
        || account_id.is_empty()
        || device_name.trim().is_empty()
        || device_name.len() > 64
        || device_name.chars().any(char::is_control)
    {
        return Err(DeviceTransitionError::InvalidDeviceInput);
    }
    if !valid_operation_id(operation_id) {
        return Err(DeviceTransitionError::InvalidOperationId);
    }

    let result = sqlx::query(
        "INSERT INTO vpn_device \
            (id, account_id, device_name, certificate_id, certificate_fingerprint, status, operation_id) \
         SELECT ?, account_id, ?, NULL, NULL, 'pending', ? \
         FROM vpn_account WHERE account_id = ? AND status = 'active'",
    )
    .bind(device_id)
    .bind(device_name.trim())
    .bind(operation_id)
    .bind(account_id)
    .execute(database)
    .await?;

    Ok(result.rows_affected() == 1)
}

/// Attach the RouterOS-issued certificate identity to a pending operation
/// before storing its profile or activating the device. This is a one-time
/// compare-and-swap from an unissued reservation; retries must read back and
/// compare the existing identity before continuing.
pub async fn attach_pending_certificate_identity(
    database: &SqlitePool,
    account_id: &str,
    device_id: &str,
    operation_id: &str,
    certificate_id: &str,
    certificate_fingerprint: &str,
) -> Result<bool, DeviceTransitionError> {
    if account_id.is_empty() || account_id.len() > 128 || account_id.chars().any(char::is_control) {
        return Err(DeviceTransitionError::InvalidDeviceInput);
    }
    if !valid_operation_id(device_id) || !valid_operation_id(operation_id) {
        return Err(DeviceTransitionError::InvalidOperationId);
    }
    if certificate_id.is_empty()
        || certificate_id.len() > 256
        || certificate_id.chars().any(char::is_control)
        || certificate_fingerprint.is_empty()
        || certificate_fingerprint.len() > 256
        || certificate_fingerprint.chars().any(char::is_control)
    {
        return Err(DeviceTransitionError::InvalidCertificateIdentity);
    }

    let result = sqlx::query(
        "UPDATE vpn_device \
         SET certificate_id = ?, certificate_fingerprint = ?, updated_at = CURRENT_TIMESTAMP \
         WHERE id = ? AND account_id = ? AND status = 'pending' AND operation_id = ? \
           AND certificate_id IS NULL AND certificate_fingerprint IS NULL",
    )
    .bind(certificate_id)
    .bind(certificate_fingerprint)
    .bind(device_id)
    .bind(account_id)
    .bind(operation_id)
    .execute(database)
    .await?;

    Ok(result.rows_affected() == 1)
}

/// Atomically put an account into `revoking` only when it has no non-revoked
/// device rows. Pending reservations use the same active-account predicate, so
/// SQLite serializes the competing writes across application processes.
pub async fn begin_account_revocation_if_clear(
    database: &SqlitePool,
    account_id: &str,
) -> Result<bool, DeviceTransitionError> {
    if account_id.is_empty() {
        return Err(DeviceTransitionError::InvalidDeviceInput);
    }

    let result = sqlx::query(
        "UPDATE vpn_account SET status = 'revoking', updated_at = CURRENT_TIMESTAMP \
         WHERE account_id = ? AND status = 'active' \
           AND NOT EXISTS (SELECT 1 FROM vpn_device \
                           WHERE account_id = ? AND status <> 'revoked')",
    )
    .bind(account_id)
    .bind(account_id)
    .execute(database)
    .await?;

    Ok(result.rows_affected() == 1)
}

/// Remove a pending row only when no RouterOS certificate has been recorded.
/// If certificate issuance may have succeeded, keep the row for reconciliation.
pub async fn delete_unissued_pending_device(
    database: &SqlitePool,
    account_id: &str,
    device_id: &str,
    operation_id: &str,
) -> Result<bool, DeviceTransitionError> {
    if !valid_operation_id(operation_id) {
        return Err(DeviceTransitionError::InvalidOperationId);
    }

    let result = sqlx::query(
        "DELETE FROM vpn_device \
         WHERE id = ? AND account_id = ? AND status = 'pending' \
           AND operation_id = ? AND certificate_id IS NULL \
           AND certificate_fingerprint IS NULL \
           AND NOT EXISTS (SELECT 1 FROM vpn_device_issuance_material AS material \
                           WHERE material.device_id = vpn_device.id \
                             AND material.operation_id = vpn_device.operation_id \
                             AND material.sign_requested = 1)",
    )
    .bind(device_id)
    .bind(account_id)
    .bind(operation_id)
    .execute(database)
    .await?;

    Ok(result.rows_affected() == 1)
}

fn validate_transition(transition: &DeviceTransition) -> Result<(), DeviceTransitionError> {
    let allowed = matches!(
        (transition.expected_status, transition.next_status),
        (DeviceStatus::Pending, DeviceStatus::Active)
            | (DeviceStatus::Pending, DeviceStatus::Revoking)
            | (DeviceStatus::Active, DeviceStatus::Revoking)
            | (DeviceStatus::Revoking, DeviceStatus::Revoked)
    );
    if !allowed {
        return Err(DeviceTransitionError::InvalidTransition);
    }

    if !valid_operation_id(&transition.next_operation_id)
        || transition
            .expected_operation_id
            .as_deref()
            .is_some_and(|id| !valid_operation_id(id))
    {
        return Err(DeviceTransitionError::InvalidOperationId);
    }

    let same_operation =
        transition.expected_operation_id.as_deref() == Some(transition.next_operation_id.as_str());
    match (transition.expected_status, transition.next_status) {
        (DeviceStatus::Pending, DeviceStatus::Active)
        | (DeviceStatus::Pending, DeviceStatus::Revoking)
        | (DeviceStatus::Revoking, DeviceStatus::Revoked)
            if !same_operation =>
        {
            return Err(DeviceTransitionError::InvalidOperationId);
        }
        (DeviceStatus::Active, DeviceStatus::Revoking) if same_operation => {
            return Err(DeviceTransitionError::InvalidOperationId);
        }
        _ => {}
    }

    let certificate_required = matches!(
        (transition.expected_status, transition.next_status),
        (DeviceStatus::Pending, DeviceStatus::Active)
            | (DeviceStatus::Pending, DeviceStatus::Revoking)
    );
    match (
        transition.certificate_id.as_deref(),
        transition.certificate_fingerprint.as_deref(),
    ) {
        (Some(id), Some(fingerprint)) if id.is_empty() || fingerprint.is_empty() => {
            return Err(DeviceTransitionError::IncompleteCertificateIdentity);
        }
        (Some(_), Some(_)) => {
            if !certificate_required {
                return Err(DeviceTransitionError::UnexpectedCertificateIdentity);
            }
        }
        (None, None) => {
            if certificate_required {
                return Err(DeviceTransitionError::CertificateIdentityRequired);
            }
        }
        _ => return Err(DeviceTransitionError::IncompleteCertificateIdentity),
    }

    Ok(())
}

fn valid_operation_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::{
        DeviceStatus, DeviceTransition, DeviceTransitionError, attach_pending_certificate_identity,
        begin_account_revocation_if_clear, delete_unissued_pending_device, reserve_pending_device,
        transition_device,
    };
    use std::{path::PathBuf, time::Duration};

    use sqlx::{
        SqlitePool,
        sqlite::{SqliteConnectOptions, SqlitePoolOptions},
    };
    use tokio::sync::Barrier;

    async fn database() -> SqlitePool {
        let database = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("in-memory database");
        initialize_database(&database).await;
        database
    }

    async fn initialize_database(database: &SqlitePool) {
        sqlx::query(
            "CREATE TABLE vpn_account (\
                account_id TEXT PRIMARY KEY, status TEXT NOT NULL, \
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP \
            )",
        )
        .execute(database)
        .await
        .expect("account table");
        sqlx::query(
            "INSERT INTO vpn_account (account_id, status) VALUES ('account-one', 'active')",
        )
        .execute(database)
        .await
        .expect("test account");
        sqlx::query(
            "CREATE TABLE vpn_device (\
                id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES vpn_account(account_id) ON DELETE CASCADE, \
                device_name TEXT NOT NULL, status TEXT NOT NULL, \
                operation_id TEXT UNIQUE, certificate_id TEXT, certificate_fingerprint TEXT, \
                revoked_at TEXT, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, \
                CHECK ((certificate_id IS NULL) = (certificate_fingerprint IS NULL)), \
                CHECK (status = 'pending' OR certificate_id IS NOT NULL), \
                CHECK (status <> 'pending' OR operation_id IS NOT NULL), \
                CHECK ((status = 'revoked' AND revoked_at IS NOT NULL) \
                    OR (status <> 'revoked' AND revoked_at IS NULL)) \
            )",
        )
        .execute(database)
        .await
        .expect("device table");
        sqlx::query(
            "CREATE TABLE vpn_device_issuance_material (\
                device_id TEXT PRIMARY KEY NOT NULL REFERENCES vpn_device(id) ON DELETE CASCADE, \
                operation_id TEXT NOT NULL, sign_requested INTEGER NOT NULL DEFAULT 0 \
            )",
        )
        .execute(database)
        .await
        .expect("issuance material table");
    }

    async fn shared_file_databases() -> (SqlitePool, SqlitePool, PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "vpn-portal-lifecycle-{}.sqlite",
            uuid::Uuid::new_v4()
        ));
        let options = SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(true)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));
        let first = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options.clone())
            .await
            .expect("first shared SQLite pool");
        initialize_database(&first).await;
        let second = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .expect("second shared SQLite pool");
        (first, second, path)
    }

    async fn insert_device(
        database: &SqlitePool,
        status: &str,
        operation_id: Option<&str>,
        certificate_id: Option<&str>,
        certificate_fingerprint: Option<&str>,
    ) {
        sqlx::query(
            "INSERT INTO vpn_device \
                (id, account_id, device_name, status, operation_id, certificate_id, certificate_fingerprint) \
             VALUES ('device-one', 'account-one', 'Test device', ?, ?, ?, ?)",
        )
        .bind(status)
        .bind(operation_id)
        .bind(certificate_id)
        .bind(certificate_fingerprint)
        .execute(database)
        .await
        .expect("insert test device");
    }

    #[tokio::test]
    async fn reservation_and_account_revocation_are_mutually_exclusive() {
        let (first_database, second_database, path) = shared_file_databases().await;
        for index in 0..16 {
            let account_id = format!("account-{index}");
            let device_id = format!("device-{index}");
            let operation_id = format!("issue-{index}");
            sqlx::query("INSERT INTO vpn_account (account_id, status) VALUES (?, 'active')")
                .bind(&account_id)
                .execute(&first_database)
                .await
                .unwrap();

            let barrier = std::sync::Arc::new(Barrier::new(2));
            let reserve_barrier = barrier.clone();
            let revoke_barrier = barrier;
            let reserve = async {
                reserve_barrier.wait().await;
                reserve_pending_device(
                    &first_database,
                    &account_id,
                    &device_id,
                    "Test device",
                    &operation_id,
                )
                .await
            };
            let revoke = async {
                revoke_barrier.wait().await;
                begin_account_revocation_if_clear(&second_database, &account_id).await
            };
            let (reserved, revoked) = tokio::join!(reserve, revoke);
            let reserved = reserved.unwrap();
            let revoked = revoked.unwrap();
            assert_ne!(reserved, revoked, "exactly one lifecycle operation wins");

            let state: (String, i64) = sqlx::query_as(
                "SELECT status, (SELECT COUNT(*) FROM vpn_device WHERE account_id = ?) \
                 FROM vpn_account WHERE account_id = ?",
            )
            .bind(&account_id)
            .bind(&account_id)
            .fetch_one(&first_database)
            .await
            .unwrap();
            if reserved {
                assert_eq!(state, ("active".to_owned(), 1));
            } else {
                assert_eq!(state, ("revoking".to_owned(), 0));
            }
        }

        first_database.close().await;
        second_database.close().await;
        std::fs::remove_file(path).expect("remove shared SQLite test database");
    }

    fn transition(
        expected_status: DeviceStatus,
        expected_operation_id: Option<&str>,
        next_status: DeviceStatus,
        next_operation_id: &str,
        certificate_id: Option<&str>,
        certificate_fingerprint: Option<&str>,
    ) -> DeviceTransition {
        DeviceTransition {
            account_id: "account-one".to_owned(),
            device_id: "device-one".to_owned(),
            expected_status,
            expected_operation_id: expected_operation_id.map(str::to_owned),
            next_status,
            next_operation_id: next_operation_id.to_owned(),
            certificate_id: certificate_id.map(str::to_owned),
            certificate_fingerprint: certificate_fingerprint.map(str::to_owned),
        }
    }

    #[tokio::test]
    async fn activation_attaches_a_complete_certificate_pair_with_cas() {
        let database = database().await;
        insert_device(&database, "pending", Some("issue-one"), None, None).await;

        assert!(
            transition_device(
                &database,
                &transition(
                    DeviceStatus::Pending,
                    Some("issue-one"),
                    DeviceStatus::Active,
                    "issue-one",
                    Some("cert-one"),
                    Some("sha256:one"),
                ),
            )
            .await
            .unwrap()
        );

        let row: (String, Option<String>, Option<String>, Option<String>) = sqlx::query_as(
            "SELECT status, certificate_id, certificate_fingerprint, revoked_at \
             FROM vpn_device WHERE id = 'device-one'",
        )
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(
            row,
            (
                "active".to_owned(),
                Some("cert-one".to_owned()),
                Some("sha256:one".to_owned()),
                None
            )
        );
    }

    #[tokio::test]
    async fn pending_certificate_identity_is_attached_once_before_activation() {
        let database = database().await;
        insert_device(&database, "pending", Some("issue-one"), None, None).await;

        assert!(
            attach_pending_certificate_identity(
                &database,
                "account-one",
                "device-one",
                "issue-one",
                "*CAFE",
                "sha256:fingerprint-one",
            )
            .await
            .unwrap()
        );
        assert!(
            !attach_pending_certificate_identity(
                &database,
                "account-one",
                "device-one",
                "issue-one",
                "*CAFE",
                "sha256:fingerprint-one",
            )
            .await
            .unwrap()
        );
        assert!(
            !attach_pending_certificate_identity(
                &database,
                "account-one",
                "device-one",
                "stale-operation",
                "*BEEF",
                "sha256:fingerprint-two",
            )
            .await
            .unwrap()
        );

        let row: (String, String, String) = sqlx::query_as(
            "SELECT status, certificate_id, certificate_fingerprint \
             FROM vpn_device WHERE id = 'device-one'",
        )
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(
            row,
            (
                "pending".to_owned(),
                "*CAFE".to_owned(),
                "sha256:fingerprint-one".to_owned()
            )
        );
    }

    #[tokio::test]
    async fn concurrent_certificate_identity_attachments_can_only_win_once() {
        let (first_database, second_database, path) = shared_file_databases().await;
        insert_device(&first_database, "pending", Some("issue-one"), None, None).await;

        let barrier = std::sync::Arc::new(Barrier::new(2));
        let first_barrier = barrier.clone();
        let second_barrier = barrier;
        let first = async {
            first_barrier.wait().await;
            attach_pending_certificate_identity(
                &first_database,
                "account-one",
                "device-one",
                "issue-one",
                "*CAFE",
                "sha256:fingerprint-one",
            )
            .await
        };
        let second = async {
            second_barrier.wait().await;
            attach_pending_certificate_identity(
                &second_database,
                "account-one",
                "device-one",
                "issue-one",
                "*BEEF",
                "sha256:fingerprint-two",
            )
            .await
        };
        let (first_result, second_result) = tokio::join!(first, second);
        let first_won = first_result.unwrap();
        let second_won = second_result.unwrap();
        assert_ne!(
            first_won, second_won,
            "exactly one certificate identity wins"
        );

        let row: (String, String) = sqlx::query_as(
            "SELECT certificate_id, certificate_fingerprint \
             FROM vpn_device WHERE id = 'device-one'",
        )
        .fetch_one(&first_database)
        .await
        .unwrap();
        assert!(
            row == ("*CAFE".to_owned(), "sha256:fingerprint-one".to_owned())
                || row == ("*BEEF".to_owned(), "sha256:fingerprint-two".to_owned())
        );

        first_database.close().await;
        second_database.close().await;
        std::fs::remove_file(path).expect("remove shared SQLite test database");
    }

    #[tokio::test]
    async fn stale_status_or_operation_cannot_advance_a_device() {
        let database = database().await;
        insert_device(&database, "pending", Some("issue-one"), None, None).await;

        assert!(
            !transition_device(
                &database,
                &transition(
                    DeviceStatus::Pending,
                    Some("stale-operation"),
                    DeviceStatus::Active,
                    "stale-operation",
                    Some("cert-one"),
                    Some("sha256:one"),
                ),
            )
            .await
            .unwrap()
        );

        let mut wrong_account = transition(
            DeviceStatus::Pending,
            Some("issue-one"),
            DeviceStatus::Active,
            "issue-one",
            Some("cert-one"),
            Some("sha256:one"),
        );
        wrong_account.account_id = "account-two".to_owned();
        assert!(!transition_device(&database, &wrong_account).await.unwrap());

        assert!(
            !transition_device(
                &database,
                &transition(
                    DeviceStatus::Active,
                    None,
                    DeviceStatus::Revoking,
                    "revoke-one",
                    None,
                    None,
                ),
            )
            .await
            .unwrap()
        );
    }

    #[tokio::test]
    async fn concurrent_activation_requests_can_only_win_once() {
        let database = database().await;
        insert_device(&database, "pending", Some("issue-one"), None, None).await;

        let first_transition = transition(
            DeviceStatus::Pending,
            Some("issue-one"),
            DeviceStatus::Active,
            "issue-one",
            Some("cert-one"),
            Some("sha256:one"),
        );
        let second_transition = transition(
            DeviceStatus::Pending,
            Some("issue-one"),
            DeviceStatus::Active,
            "issue-one",
            Some("cert-two"),
            Some("sha256:two"),
        );
        let first = transition_device(&database, &first_transition);
        let second = transition_device(&database, &second_transition);
        let (first, second) = tokio::join!(first, second);
        let outcomes = [first.unwrap(), second.unwrap()];
        assert_eq!(outcomes.into_iter().filter(|won| *won).count(), 1);
    }

    #[tokio::test]
    async fn revocation_records_time_only_after_confirmed_final_transition() {
        let database = database().await;
        insert_device(
            &database,
            "active",
            None,
            Some("cert-one"),
            Some("sha256:one"),
        )
        .await;

        assert!(
            transition_device(
                &database,
                &transition(
                    DeviceStatus::Active,
                    None,
                    DeviceStatus::Revoking,
                    "revoke-one",
                    None,
                    None,
                ),
            )
            .await
            .unwrap()
        );
        let revoking_at: Option<String> =
            sqlx::query_scalar("SELECT revoked_at FROM vpn_device WHERE id = 'device-one'")
                .fetch_one(&database)
                .await
                .unwrap();
        assert_eq!(revoking_at, None);

        assert!(
            transition_device(
                &database,
                &transition(
                    DeviceStatus::Revoking,
                    Some("revoke-one"),
                    DeviceStatus::Revoked,
                    "revoke-one",
                    None,
                    None,
                ),
            )
            .await
            .unwrap()
        );
        let revoked_at: Option<String> =
            sqlx::query_scalar("SELECT revoked_at FROM vpn_device WHERE id = 'device-one'")
                .fetch_one(&database)
                .await
                .unwrap();
        assert!(revoked_at.is_some());
    }

    #[tokio::test]
    async fn rejects_invalid_transition_and_incomplete_identity_before_sql() {
        let database = database().await;
        insert_device(&database, "pending", Some("issue-one"), None, None).await;

        assert!(matches!(
            transition_device(
                &database,
                &transition(
                    DeviceStatus::Pending,
                    Some("issue-one"),
                    DeviceStatus::Active,
                    "issue-one",
                    None,
                    None,
                ),
            )
            .await,
            Err(DeviceTransitionError::CertificateIdentityRequired)
        ));
        assert!(matches!(
            transition_device(
                &database,
                &transition(
                    DeviceStatus::Pending,
                    Some("issue-one"),
                    DeviceStatus::Revoking,
                    "issue-one",
                    None,
                    None,
                ),
            )
            .await,
            Err(DeviceTransitionError::CertificateIdentityRequired)
        ));
        assert!(matches!(
            transition_device(
                &database,
                &transition(
                    DeviceStatus::Pending,
                    Some("issue-one"),
                    DeviceStatus::Active,
                    "issue-one",
                    Some("cert-one"),
                    None,
                ),
            )
            .await,
            Err(DeviceTransitionError::IncompleteCertificateIdentity)
        ));
    }

    #[tokio::test]
    async fn pending_cleanup_only_deletes_rows_without_a_certificate() {
        let database = database().await;
        insert_device(&database, "pending", Some("issue-one"), None, None).await;
        assert!(
            delete_unissued_pending_device(&database, "account-one", "device-one", "issue-one",)
                .await
                .unwrap()
        );

        insert_device(
            &database,
            "pending",
            Some("issue-two"),
            Some("cert-two"),
            Some("sha256:two"),
        )
        .await;
        assert!(
            !delete_unissued_pending_device(&database, "account-one", "device-one", "issue-two",)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn pending_with_a_certificate_must_enter_revoking_before_revoked() {
        let database = database().await;
        insert_device(
            &database,
            "pending",
            Some("issue-one"),
            Some("cert-one"),
            Some("sha256:one"),
        )
        .await;

        assert!(
            transition_device(
                &database,
                &transition(
                    DeviceStatus::Pending,
                    Some("issue-one"),
                    DeviceStatus::Revoking,
                    "issue-one",
                    Some("cert-one"),
                    Some("sha256:one"),
                ),
            )
            .await
            .unwrap()
        );
        assert!(matches!(
            transition_device(
                &database,
                &transition(
                    DeviceStatus::Pending,
                    Some("issue-one"),
                    DeviceStatus::Revoked,
                    "issue-one",
                    None,
                    None,
                ),
            )
            .await,
            Err(DeviceTransitionError::InvalidTransition)
        ));
    }
}
