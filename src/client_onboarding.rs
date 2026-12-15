//! Client-only, non-secret profile freshness metadata.
use super::*;

#[derive(Serialize)]
struct OnboardingResponse {
    account_id: String,
    profile_revision: String,
}

/// Hash only an independent random revision and public profile inputs. Never
/// expose a password hash or the session's credential stamp to the browser.
pub(super) async fn revision(
    state: &AppState,
    account_id: &str,
    profile_name: Option<&str>,
    server: &RouterOpenVpnServer,
) -> Result<String, (StatusCode, Json<ApiError>)> {
    let revision = sqlx::query_scalar::<_, String>(
        "SELECT profile_revision FROM vpn_account WHERE account_id = ? AND status = 'active' AND password_update_pending = 0 AND (expires_at IS NULL OR expires_at > unixepoch())",
    ).bind(account_id).fetch_optional(&state.database).await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "profile_metadata_unavailable"))?
        .filter(|value| value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "authentication_required"))?;
    Ok(public_revision(
        &revision,
        &state.openvpn_public_host,
        profile_name,
        server,
    ))
}

fn public_revision(
    random_revision: &str,
    host: &str,
    profile_name: Option<&str>,
    server: &RouterOpenVpnServer,
) -> String {
    let public = serde_json::json!({
        "revision": random_revision,
        "host": host,
        "profile": profile_name,
        "port": server.port,
        "protocol": server.protocol,
        "mode": server.mode,
        "cipher": server.cipher,
        "auth": server.auth,
        "tls": server.tls_version,
        "certificate": server.certificate,
        "requires_client_certificate": server.require_client_certificate,
    });
    let mut result = String::with_capacity(64);
    for byte in Sha256::digest(public.to_string().as_bytes()) {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

pub(super) async fn metadata(
    State(state): State<AppState>,
    session: Session,
) -> Result<Response, (StatusCode, Json<ApiError>)> {
    let (_, role) = session_user(&session).await?;
    match role.as_deref() {
        Some("client") => {}
        Some(_) => return Err(api_error(StatusCode::FORBIDDEN, "client_access_required")),
        None => {
            return Err(api_error(
                StatusCode::UNAUTHORIZED,
                "authentication_required",
            ));
        }
    }
    let _operation = state.account_lifecycle_lock.lock().await;
    let account = current_routeros_client_account(&state, &session).await?;
    let routeros = state
        .routeros
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let secrets = routeros
        .read_ppp_secrets()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let secret = secrets
        .iter()
        .find(|secret| routeros_secret_matches_account(secret, &account))
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "authentication_required"))?;
    let servers = routeros
        .read_ovpn_servers()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let server = select_ovpn_server(&servers)
        .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "ovpn_server_not_ready"))?;
    let profile_revision = revision(
        &state,
        &account.account_id,
        secret.profile.as_deref(),
        server,
    )
    .await?;
    let mut response = Json(OnboardingResponse {
        account_id: account.account_id,
        profile_revision,
    })
    .into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn onboarding_revision_is_random_per_account_and_rotates_only_on_password_change() {
        let database = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!().run(&database).await.unwrap();
        for id in ["one", "two"] {
            sqlx::query("INSERT INTO vpn_account (username,email,password_hash,routeros_id,account_id,status) VALUES (?,?,'initial','*1',?,'active')")
                .bind(id).bind(format!("{id}@example.test")).bind(id).execute(&database).await.unwrap();
        }
        let read = || {
            sqlx::query_scalar::<_, String>(
                "SELECT profile_revision FROM vpn_account WHERE account_id='one'",
            )
        };
        let before = read().fetch_one(&database).await.unwrap();
        let other: String =
            sqlx::query_scalar("SELECT profile_revision FROM vpn_account WHERE account_id='two'")
                .fetch_one(&database)
                .await
                .unwrap();
        assert_eq!(before.len(), 32);
        assert_ne!(before, other);
        sqlx::query("UPDATE vpn_account SET updated_at=CURRENT_TIMESTAMP,password_hash='initial' WHERE account_id='one'").execute(&database).await.unwrap();
        assert_eq!(before, read().fetch_one(&database).await.unwrap());
        sqlx::query("UPDATE vpn_account SET password_hash='replacement' WHERE account_id='one'")
            .execute(&database)
            .await
            .unwrap();
        assert_ne!(before, read().fetch_one(&database).await.unwrap());
    }

    #[test]
    fn onboarding_public_profile_changes_are_distinct_and_do_not_disclose_random_seed() {
        let server: RouterOpenVpnServer = serde_json::from_value(
            serde_json::json!({"protocol":"udp","port":"1194","cipher":"aes128-gcm"}),
        )
        .unwrap();
        let initial = public_revision(
            "random-independent-seed",
            "vpn.example.test",
            Some("standard"),
            &server,
        );
        assert_eq!(initial.len(), 64);
        assert_ne!(
            initial,
            public_revision(
                "random-independent-seed",
                "vpn.example.test",
                Some("guest"),
                &server
            )
        );
        assert_ne!(
            initial,
            public_revision(
                "changed-independent-seed",
                "vpn.example.test",
                Some("standard"),
                &server
            )
        );
        assert_ne!(
            initial,
            public_revision(
                "random-independent-seed",
                "other.example.test",
                Some("standard"),
                &server
            )
        );
        assert!(!initial.contains("random-independent-seed"));
    }
}
