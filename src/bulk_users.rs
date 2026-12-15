//! Read-only bulk previews; execution reuses the audited single-user endpoints.
use super::*;

const MAX_ROWS: usize = 25;

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Action {
    Import,
    Suspend,
    Activate,
    Profile,
    Expiry,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Row {
    username: String,
    email: Option<String>,
    password: Option<Zeroizing<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PreviewRequest {
    action: Action,
    rows: Vec<Row>,
    profile: Option<String>,
    expires_at: Option<i64>,
}

#[derive(Serialize)]
pub(super) struct PreviewRow {
    username: String,
    email: Option<String>,
    account_id: Option<String>,
    valid: bool,
    error: Option<&'static str>,
}

#[derive(Serialize)]
pub(super) struct PreviewResponse {
    valid: bool,
    rows: Vec<PreviewRow>,
    maximum_rows: usize,
}

fn import_error(row: &Row, owner: &str) -> Option<&'static str> {
    let request = CreateVpnUserRequest {
        username: row.username.clone(),
        email: row.email.clone().unwrap_or_default(),
        password: row.password.clone().unwrap_or_default(),
        password_confirmation: row.password.clone().unwrap_or_default(),
    };
    if let Err((_, error)) = validate_vpn_user_request(&request, owner) {
        return Some(error.0.error);
    }
    if !request.password.is_ascii()
        || !(12..=127).contains(&request.password.len())
        || request
            .password
            .bytes()
            .any(|byte| !(32..=126).contains(&byte))
    {
        return Some("password_length_invalid");
    }
    None
}

/// A batch selection must never silently mutate an account recreated under the
/// same username. Call only after the lifecycle lock and current account read.
pub(super) fn validate_target_header(
    headers: &HeaderMap,
    account: &StoredVpnAccount,
) -> Result<(), (StatusCode, Json<ApiError>)> {
    if let Some(expected) = headers.get("x-vpn-account-id")
        && expected.to_str().ok() != Some(account.account_id.as_str())
    {
        return Err(api_error(StatusCode::CONFLICT, "bulk_target_changed"));
    }
    Ok(())
}

pub(super) async fn preview(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Json(request): Json<PreviewRequest>,
) -> Result<Json<PreviewResponse>, (StatusCode, Json<ApiError>)> {
    validate_csrf(&session, &headers).await?;
    require_user_manager(&session).await?;
    if request.rows.is_empty() || request.rows.len() > MAX_ROWS {
        return Err(api_error(StatusCode::BAD_REQUEST, "bulk_size_invalid"));
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    if matches!(request.action, Action::Expiry)
        && request
            .expires_at
            .is_some_and(|v| v <= now || v > 253_402_300_799)
    {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "vpn_user_expiry_invalid",
        ));
    }
    if !matches!(request.action, Action::Expiry) && request.expires_at.is_some()
        || !matches!(request.action, Action::Profile) && request.profile.is_some()
    {
        return Err(api_error(StatusCode::BAD_REQUEST, "bulk_fields_invalid"));
    }
    let _operation = state.account_lifecycle_lock.lock().await;
    admin_roles::require_current_user_manager(&state, &session).await?;
    let routeros = state
        .routeros
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let secrets = routeros
        .read_ppp_secrets()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    if matches!(request.action, Action::Profile) {
        let profile = request.profile.as_deref().unwrap_or("");
        if profile.is_empty()
            || profile.len() > 128
            || profile.chars().any(char::is_control)
            || !routeros
                .read_ppp_profiles()
                .await
                .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?
                .iter()
                .any(|p| p == profile)
        {
            return Err(api_error(StatusCode::BAD_REQUEST, "vpn_profile_invalid"));
        }
        access_policies::validate_assignment(&state, profile).await?;
    }
    let mut names = std::collections::HashSet::new();
    let mut emails = std::collections::HashSet::new();
    let mut rows = Vec::new();
    for row in &request.rows {
        let username = row.username.trim().to_owned();
        let mut output = PreviewRow {
            username: username.clone(),
            email: None,
            account_id: None,
            valid: false,
            error: None,
        };
        if !valid_vpn_username(&username) {
            output.error = Some("vpn_username_invalid");
        } else if !names.insert(username.to_ascii_lowercase()) {
            output.error = Some("bulk_duplicate_username");
        }
        if output.error.is_none() && matches!(request.action, Action::Import) {
            output.email = row.email.as_ref().map(|v| v.trim().to_ascii_lowercase());
            output.error = import_error(row, &state.owner_email);
            if output.error.is_none() && !emails.insert(output.email.clone().unwrap_or_default()) {
                output.error = Some("bulk_duplicate_email");
            }
            if output.error.is_none()
                && admin_roles::identity_reserved(
                    &state.database,
                    &username,
                    output.email.as_deref().unwrap_or(""),
                )
                .await?
            {
                output.error = Some("vpn_email_reserved");
            }
            if output.error.is_none() {
                let exists = sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM vpn_account WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE)")
                    .bind(&username).bind(&output.email).fetch_one(&state.database).await
                    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_unavailable"))?;
                if exists
                    || secrets.iter().any(|s| {
                        s.name
                            .as_deref()
                            .is_some_and(|name| name.eq_ignore_ascii_case(&username))
                    })
                {
                    output.error = Some("vpn_user_exists");
                }
            }
        } else if output.error.is_none() {
            if row.email.is_some() || row.password.is_some() {
                output.error = Some("bulk_fields_invalid");
            }
            let account = sqlx::query_as::<_, StoredVpnAccount>("SELECT account_id, username, routeros_id, status FROM vpn_account WHERE username = ? COLLATE NOCASE")
                .bind(&username).fetch_optional(&state.database).await.map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_unavailable"))?;
            if let Some(account) = account {
                let marker = format!("vpn-portal-managed:{}", account.account_id);
                if account.status != "active" {
                    output.error = Some("vpn_user_operation_in_progress");
                } else if !secrets.iter().any(|s| {
                    is_managed_ppp_secret(s, &account.routeros_id, &account.username, &marker)
                }) {
                    output.error = Some("vpn_user_routeros_mismatch");
                } else if matches!(request.action, Action::Activate)
                    && account_expiry::is_expired(&state.database, &account.account_id).await?
                {
                    output.error = Some("vpn_user_expired");
                }
                output.account_id = Some(account.account_id);
                output.username = account.username;
            } else {
                output.error = Some("vpn_user_not_found");
            }
        }
        output.valid = output.error.is_none();
        rows.push(output);
    }
    // No password, payload digest or bulk plan is stored in Redis/SQLite.
    record_session_audit(
        &state.database,
        &session,
        "bulk_preview",
        None,
        "success",
        Some("read_only_preview"),
    )
    .await?;
    Ok(Json(PreviewResponse {
        valid: rows.iter().all(|r| r.valid),
        rows,
        maximum_rows: MAX_ROWS,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn import_rejects_reserved_owner_and_incompatible_profile_passwords() {
        let mut row = Row {
            username: "guest".into(),
            email: Some("owner@example.test".into()),
            password: Some(Zeroizing::new("long-enough-password".into())),
        };
        assert_eq!(
            import_error(&row, "owner@example.test"),
            Some("vpn_email_reserved")
        );
        row.email = Some("guest@example.test".into());
        row.password = Some(Zeroizing::new("long-enough-密碼".into()));
        assert_eq!(
            import_error(&row, "owner@example.test"),
            Some("password_length_invalid")
        );
        row.password = Some(Zeroizing::new("unique-password-123".into()));
        assert_eq!(import_error(&row, "owner@example.test"), None);
    }
    #[test]
    fn identity_guard_rejects_recreated_or_malformed_target() {
        let account = StoredVpnAccount {
            account_id: "new-id".into(),
            username: "guest".into(),
            routeros_id: "*1".into(),
            status: "active".into(),
        };
        let mut headers = HeaderMap::new();
        headers.insert("x-vpn-account-id", HeaderValue::from_static("old-id"));
        assert!(validate_target_header(&headers, &account).is_err());
        headers.insert("x-vpn-account-id", HeaderValue::from_static("new-id"));
        assert!(validate_target_header(&headers, &account).is_ok());
    }
}
