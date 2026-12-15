//! Owner-controlled disconnects and durable, retryable account expiry.
use super::*;

#[derive(Deserialize)]
pub(super) struct ExpiryRequest {
    expires_at: Option<i64>,
}

pub(super) async fn is_expired(
    database: &SqlitePool,
    account_id: &str,
) -> Result<bool, (StatusCode, Json<ApiError>)> {
    sqlx::query_scalar::<_, bool>(
        "SELECT COALESCE(expires_at <= unixepoch(), 0) FROM vpn_account WHERE account_id = ?",
    )
    .bind(account_id)
    .fetch_one(database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_unavailable"))
}

async fn managed_account(
    state: &AppState,
    username: &str,
) -> Result<StoredVpnAccount, (StatusCode, Json<ApiError>)> {
    if !valid_vpn_username(username) {
        return Err(api_error(StatusCode::BAD_REQUEST, "vpn_username_invalid"));
    }
    let account = sqlx::query_as::<_, StoredVpnAccount>(
        "SELECT account_id, username, routeros_id, status FROM vpn_account WHERE username = ? COLLATE NOCASE",
    ).bind(username).fetch_optional(&state.database).await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_unavailable"))?
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "vpn_user_not_found"))?;
    if account.status != "active" {
        return Err(api_error(
            StatusCode::CONFLICT,
            "vpn_user_operation_in_progress",
        ));
    }
    let routeros = state
        .routeros
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let marker = format!("vpn-portal-managed:{}", account.account_id);
    let secrets = routeros
        .read_ppp_secrets()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    if !secrets.iter().any(|secret| {
        is_managed_ppp_secret(secret, &account.routeros_id, &account.username, &marker)
    }) {
        return Err(api_error(
            StatusCode::CONFLICT,
            "vpn_user_routeros_mismatch",
        ));
    }
    Ok(account)
}

pub(super) async fn disconnect_user(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Result<Json<VpnUserMutationResponse>, (StatusCode, Json<ApiError>)> {
    let result = async {
        validate_csrf(&session, &headers).await?;
        require_user_manager(&session).await?;
        let _operation = state.account_lifecycle_lock.lock().await;
        admin_roles::require_current_user_manager(&state, &session).await?;
        let account = managed_account(&state, &username).await?;
        bulk_users::validate_target_header(&headers, &account)?;
        let routeros = state
            .routeros
            .as_ref()
            .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
        if !routeros
            .disconnect_openvpn_sessions(&account.username)
            .await
            .unwrap_or(false)
        {
            return Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "vpn_user_disconnect_unverified",
            ));
        }
        record_session_audit(
            &state.database,
            &session,
            "disconnect_user",
            Some(&account.username),
            "success",
            None,
        )
        .await?;
        Ok(Json(VpnUserMutationResponse {
            username: account.username,
            status: "disconnected",
        }))
    }
    .await;
    if let Err((status, error)) = &result {
        record_failed_owner_action(
            &state.database,
            &session,
            "disconnect_user",
            Some(&username),
            *status,
            error.0.error,
        )
        .await;
    }
    result
}

pub(super) async fn set_expiry(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(request): Json<ExpiryRequest>,
) -> Result<Json<VpnUserMutationResponse>, (StatusCode, Json<ApiError>)> {
    let result = async {
        validate_csrf(&session, &headers).await?;
        require_user_manager(&session).await?;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        if request.expires_at.is_some_and(|value| value <= now || value > 253_402_300_799) {
            return Err(api_error(StatusCode::BAD_REQUEST, "vpn_user_expiry_invalid"));
        }
        let _operation = state.account_lifecycle_lock.lock().await;
        admin_roles::require_current_user_manager(&state, &session).await?;
        let account = managed_account(&state, &username).await?;
        bulk_users::validate_target_header(&headers, &account)?;
        // Clearing/extending expiry only changes the schedule. Re-enabling a suspended
        // RouterOS secret requires a separate explicit Activate action.
        sqlx::query("UPDATE vpn_account SET expires_at = ?, expiry_enforced_at = NULL, updated_at = CURRENT_TIMESTAMP WHERE account_id = ?")
            .bind(request.expires_at).bind(&account.account_id).execute(&state.database).await
            .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_unavailable"))?;
        record_session_audit(&state.database, &session, "set_user_expiry", Some(&account.username), "success", None).await?;
        Ok(Json(VpnUserMutationResponse { username: account.username, status: "expiry_updated" }))
    }.await;
    if let Err((status, error)) = &result {
        record_failed_owner_action(
            &state.database,
            &session,
            "set_user_expiry",
            Some(&username),
            *status,
            error.0.error,
        )
        .await;
    }
    result
}

pub(super) fn start_worker(state: AppState) -> task::JoinHandle<()> {
    task::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if enforce_due(&state).await.is_err() {
                tracing::warn!("account expiry enforcement incomplete; retrying next interval");
            }
        }
    })
}

/// Retry every due account, including already-enforced ones: out-of-band activation
/// must not silently bypass its persisted expiry. Only the first successful pass is
/// audited; a failed/ambiguous remote operation never marks the schedule complete.
pub(super) async fn enforce_due(state: &AppState) -> Result<(), ()> {
    let accounts = sqlx::query_scalar::<_, String>(
        "SELECT account_id FROM vpn_account WHERE status = 'active' AND expires_at <= unixepoch()",
    )
    .fetch_all(&state.database)
    .await
    .map_err(|_| ())?;
    if accounts.is_empty() {
        return Ok(());
    }
    let routeros = state.routeros.as_ref().ok_or(())?;
    let mut incomplete = false;
    for id in accounts {
        // Release between accounts, so one large expiry batch does not monopolize
        // owner operations. Re-read under the lock after a concurrent date edit.
        let _operation = state.account_lifecycle_lock.lock().await;
        let account = sqlx::query_as::<_, StoredVpnAccount>(
            "SELECT account_id, username, routeros_id, status FROM vpn_account WHERE account_id = ? AND status = 'active' AND expires_at <= unixepoch()",
        ).bind(id).fetch_optional(&state.database).await.map_err(|_| ())?;
        if let Some(account) = account
            && enforce_one(state, routeros, &account).await.is_err()
        {
            incomplete = true;
        }
    }
    if incomplete { Err(()) } else { Ok(()) }
}

async fn enforce_one(
    state: &AppState,
    routeros: &RouterOsClient,
    account: &StoredVpnAccount,
) -> Result<(), ()> {
    let marker = format!("vpn-portal-managed:{}", account.account_id);
    let secrets = routeros.read_ppp_secrets().await?;
    let secret = secrets
        .iter()
        .find(|secret| {
            is_managed_ppp_secret(secret, &account.routeros_id, &account.username, &marker)
        })
        .ok_or(())?;
    let disabled = secret
        .disabled
        .as_deref()
        .and_then(parse_routeros_bool)
        .ok_or(())?;
    if !disabled
        && !disable_and_verify_managed_secret(
            routeros,
            &account.routeros_id,
            &account.username,
            &marker,
        )
        .await?
    {
        return Err(());
    }
    if !routeros
        .disconnect_openvpn_sessions(&account.username)
        .await?
    {
        return Err(());
    }
    // The operation lock excludes owner expiry edits/deletion until this transaction
    // commits, keeping the audit and durable completion marker consistent.
    let mut transaction = state.database.begin().await.map_err(|_| ())?;
    let updated = sqlx::query("UPDATE vpn_account SET expiry_enforced_at = unixepoch() WHERE account_id = ? AND expiry_enforced_at IS NULL AND expires_at <= unixepoch()")
        .bind(&account.account_id).execute(&mut *transaction).await.map_err(|_| ())?;
    if updated.rows_affected() == 1 {
        sqlx::query("INSERT INTO portal_audit_event (actor,actor_role,action,target,outcome) VALUES ('portal-scheduler','owner','expire_user',?,'success')")
            .bind(&account.username).execute(&mut *transaction).await.map_err(|_| ())?;
    }
    sqlx::query("DELETE FROM portal_audit_event WHERE id NOT IN (SELECT id FROM portal_audit_event ORDER BY id DESC LIMIT 10000)")
        .execute(&mut *transaction).await.map_err(|_| ())?;
    transaction.commit().await.map_err(|_| ())?;
    Ok(())
}
