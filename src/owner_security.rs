//! Owner-only authentication and session management. WebAuthn ceremony state is
//! serialized only into the private database and consumed before verification.
use super::*;
use axum::{extract::Request, middleware::Next};
use webauthn_rs::prelude::*;

const OWNER_SESSION: &str = "owner_session_token";
const AUTHENTICATED_AT: &str = "owner_authenticated_at";
const RECENT_SECONDS: i64 = 300;
const CHALLENGE_SECONDS: i64 = 120;
type ApiResult<T> = Result<T, (StatusCode, Json<ApiError>)>;

pub(crate) struct SecurityConfig {
    webauthn: Webauthn,
    origin: String,
}

impl SecurityConfig {
    pub(crate) fn from_env() -> Result<Option<Arc<Self>>, ()> {
        Self::from_values(
            optional_env("OWNER_WEBAUTHN_ORIGIN"),
            optional_env("OWNER_WEBAUTHN_RP_ID"),
        )
        .map(|value| value.map(Arc::new))
    }

    fn from_values(origin: Option<String>, rp_id: Option<String>) -> Result<Option<Self>, ()> {
        let (origin, rp_id) = match (origin, rp_id) {
            (None, None) => return Ok(None),
            (Some(origin), Some(rp_id)) => (origin, rp_id),
            _ => return Err(()),
        };
        let origin = Url::parse(&origin).map_err(|_| ())?;
        if origin.scheme() != "https"
            || origin.domain() != Some(rp_id.as_str())
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
            || !origin.username().is_empty()
            || origin.password().is_some()
        {
            return Err(());
        }
        let webauthn = WebauthnBuilder::new(&rp_id, &origin)
            .map_err(|_| ())?
            .rp_name("VPN Portal owner")
            .allow_subdomains(false)
            .timeout(Duration::from_secs(CHALLENGE_SECONDS as u64))
            .build()
            .map_err(|_| ())?;
        Ok(Some(Self {
            webauthn,
            origin: origin.origin().ascii_serialization(),
        }))
    }
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
fn unavailable() -> (StatusCode, Json<ApiError>) {
    api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "owner_security_unavailable",
    )
}
fn invalid() -> (StatusCode, Json<ApiError>) {
    api_error(StatusCode::UNAUTHORIZED, "credentials_invalid")
}
fn digest(value: &str) -> String {
    Sha256::digest(value.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn config(state: &AppState) -> ApiResult<&SecurityConfig> {
    state
        .owner_security
        .as_deref()
        .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "passkeys_not_configured"))
}

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/owner/security/options", get(options))
        .route("/api/owner/security", get(status))
        .route("/api/owner/security/reauth", post(reauthenticate))
        .route(
            "/api/owner/security/passkeys/register/start",
            post(register_start),
        )
        .route(
            "/api/owner/security/passkeys/register/finish",
            post(register_finish),
        )
        .route("/api/owner/security/passkeys/{id}", delete(remove_passkey))
        .route(
            "/api/owner/security/passkeys/login/start",
            post(authenticate_start),
        )
        .route(
            "/api/owner/security/passkeys/login/finish",
            post(authenticate_finish),
        )
        .route("/api/owner/security/recovery-codes", post(regenerate_codes))
        .route("/api/owner/security/recovery-login", post(recovery_login))
        .route("/api/owner/security/sessions/{id}", delete(revoke_session))
}

async fn options(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({"passkeys_configured": state.owner_security.is_some()}))
}

/// Every owner API request checks the durable revocation index. Session cookies
/// created before this migration intentionally require a fresh owner sign-in.
pub(crate) async fn gate(
    State(state): State<AppState>,
    session: Session,
    request: Request,
    next: Next,
) -> Response {
    // These public GETs disclose no identity and must not mutate a legacy
    // session while the sign-in page concurrently bootstraps /api/session.
    let public_bootstrap = request.method() == Method::GET
        && matches!(
            request.uri().path(),
            "/api/setup"
                | "/api/owner/security/options"
                | "/api/branding"
                | "/api/branding/logo"
                | "/api/branding/font"
        );
    if request.uri().path().starts_with("/api/") && !public_bootstrap {
        let valid = match session_user(&session).await {
            Ok((_, Some(role))) if role == "owner" => {
                valid_owner_session(&state.database, &session).await
            }
            Ok((_, Some(role))) if admin_roles::is_staff(&role) => {
                admin_roles::valid_session(&state, &session, &role).await
            }
            Ok((_, Some(role))) if role != "client" => Ok(false),
            Err(error) => return error.into_response(),
            _ => Ok(true),
        };
        match valid {
            Ok(true) => {}
            Ok(false) => {
                if session.flush().await.is_err() {
                    return unavailable().into_response();
                }
                if request.method() != Method::GET
                    || !matches!(request.uri().path(), "/api/session" | "/api/csrf")
                {
                    return api_error(StatusCode::UNAUTHORIZED, "authentication_required")
                        .into_response();
                }
            }
            Err(error) => return error.into_response(),
        }
    }
    let path = request.uri().path().to_owned();
    let response = next.run(request).await;
    if matches!(
        response.status(),
        StatusCode::UNAUTHORIZED | StatusCode::TOO_MANY_REQUESTS
    ) && (path.contains("/passkeys/login/")
        || path.ends_with("/recovery-login")
        || path.ends_with("/reauth"))
    {
        let action = if path.ends_with("/reauth") {
            "owner_reauthenticate"
        } else {
            "sign_in"
        };
        let outcome = if response.status() == StatusCode::TOO_MANY_REQUESTS {
            "rate_limited"
        } else {
            "failure"
        };
        let _ = record_audit_event(
            &state.database,
            &state.owner_email,
            "owner",
            action,
            Some(&state.owner_email),
            outcome,
            Some("owner_security"),
        )
        .await;
    }
    response
}

async fn valid_owner_session(database: &SqlitePool, session: &Session) -> ApiResult<bool> {
    let Some(token) = session
        .get::<String>(OWNER_SESSION)
        .await
        .map_err(|_| unavailable())?
    else {
        return Ok(false);
    };
    let changed = sqlx::query("UPDATE owner_portal_session SET last_seen_at = ?, expires_at = ? WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ?")
        .bind(now()).bind(now() + 7 * 86400).bind(digest(&token)).bind(now())
        .execute(database).await.map_err(|_| unavailable())?.rows_affected();
    Ok(changed == 1)
}

pub(crate) async fn register_password_session(
    state: &AppState,
    session: &Session,
    headers: &HeaderMap,
) -> ApiResult<()> {
    register_session(state, session, headers, "password", None).await
}

async fn register_session(
    state: &AppState,
    session: &Session,
    headers: &HeaderMap,
    method: &str,
    authenticator: Option<&str>,
) -> ApiResult<()> {
    let token = new_csrf_token();
    let device = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| sanitize_audit_field(value, 160))
        .unwrap_or_else(|| "Unknown browser".to_owned());
    let mut tx = state.database.begin().await.map_err(|_| unavailable())?;
    sqlx::query("DELETE FROM owner_portal_session WHERE expires_at <= ? OR revoked_at IS NOT NULL")
        .bind(now())
        .execute(&mut *tx)
        .await
        .map_err(|_| unavailable())?;
    // Bound dormant-index growth without evicting active sessions silently.
    if let Some(id) = authenticator {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM owner_passkey WHERE id=?)")
                .bind(id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| unavailable())?;
        if !exists {
            return Err(invalid());
        }
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM owner_portal_session")
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| unavailable())?;
    if count >= 100 {
        return Err(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "owner_session_limit",
        ));
    }
    sqlx::query("INSERT INTO owner_portal_session(id,token_hash,device_label,auth_method,authenticator_id,created_at,last_seen_at,expires_at) VALUES(?,?,?,?,?,?,?,?)")
        .bind(new_csrf_token()).bind(digest(&token)).bind(device).bind(method).bind(authenticator)
        .bind(now()).bind(now()).bind(now()+7*86400).execute(&mut *tx).await.map_err(|_| unavailable())?;
    tx.commit().await.map_err(|_| unavailable())?;
    session
        .insert(OWNER_SESSION, token)
        .await
        .map_err(|_| unavailable())?;
    session
        .insert(AUTHENTICATED_AT, now())
        .await
        .map_err(|_| unavailable())?;
    Ok(())
}

pub(crate) async fn retire_session(state: &AppState, session: &Session) -> ApiResult<()> {
    if let Some(token) = session
        .get::<String>(OWNER_SESSION)
        .await
        .map_err(|_| unavailable())?
    {
        sqlx::query("UPDATE owner_portal_session SET revoked_at = ? WHERE token_hash = ?")
            .bind(now())
            .bind(digest(&token))
            .execute(&state.database)
            .await
            .map_err(|_| unavailable())?;
    }
    Ok(())
}

pub(super) async fn require_current_owner(state: &AppState, session: &Session) -> ApiResult<()> {
    require_owner(session).await?;
    if !valid_owner_session(&state.database, session).await? {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
        ));
    }
    Ok(())
}

pub(super) async fn recent(session: &Session) -> ApiResult<()> {
    require_owner(session).await?;
    let timestamp = session
        .get::<i64>(AUTHENTICATED_AT)
        .await
        .map_err(|_| unavailable())?
        .unwrap_or(0);
    if timestamp > now() || timestamp < now() - RECENT_SECONDS {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "owner_reauthentication_required",
        ));
    }
    Ok(())
}

async fn status(
    State(state): State<AppState>,
    session: Session,
) -> ApiResult<Json<serde_json::Value>> {
    require_owner(&session).await?;
    let current = session
        .get::<String>(OWNER_SESSION)
        .await
        .map_err(|_| unavailable())?
        .map(|value| digest(&value));
    let keys = sqlx::query_as::<_, (String, String, i64, Option<i64>)>(
        "SELECT id,name,created_at,last_used_at FROM owner_passkey ORDER BY created_at,id",
    )
    .fetch_all(&state.database)
    .await
    .map_err(|_| unavailable())?;
    let sessions = sqlx::query_as::<_, (String,String,String,i64,i64,String)>("SELECT id,device_label,auth_method,created_at,last_seen_at,token_hash FROM owner_portal_session WHERE revoked_at IS NULL AND expires_at > ? ORDER BY last_seen_at DESC LIMIT 100")
        .bind(now()).fetch_all(&state.database).await.map_err(|_| unavailable())?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM owner_recovery_code")
        .fetch_one(&state.database)
        .await
        .map_err(|_| unavailable())?;
    Ok(Json(serde_json::json!({
        "passkeys_configured":state.owner_security.is_some(), "recently_authenticated":recent(&session).await.is_ok(),
        "recovery_codes_remaining":count,
        "passkeys":keys.into_iter().map(|(id,name,created,last)|serde_json::json!({"id":id,"name":name,"created_at":created,"last_used_at":last})).collect::<Vec<_>>(),
        "sessions":sessions.into_iter().map(|(id,device,method,created,last,token)|serde_json::json!({"id":id,"device":device,"method":method,"created_at":created,"last_seen_at":last,"current":current.as_deref()==Some(&token)})).collect::<Vec<_>>()
    })))
}

#[derive(Deserialize)]
struct Reauthentication {
    password: Zeroizing<String>,
}
async fn rate_limit(state: &AppState, peer: SocketAddr) -> ApiResult<()> {
    let source = count_login_attempt(state.redis.as_ref(), &login_source_rate_limit_key(peer))
        .await
        .map_err(|_| unavailable())?;
    let identity = count_login_attempt(
        state.redis.as_ref(),
        &login_rate_limit_key(&state.owner_email),
    )
    .await
    .map_err(|_| unavailable())?;
    if login_attempt_limit_exceeded(identity, source) {
        return Err(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_attempts",
        ));
    }
    Ok(())
}
async fn reauthenticate(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    session: Session,
    headers: HeaderMap,
    Json(body): Json<Reauthentication>,
) -> ApiResult<StatusCode> {
    require_owner(&session).await?;
    validate_csrf(&session, &headers).await?;
    rate_limit(&state, peer).await?;
    if body.password.len() > 1024 {
        return Err(invalid());
    }
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM owner_account WHERE id=1")
        .fetch_one(&state.database)
        .await
        .map_err(|_| unavailable())?;
    if !verify_password(hash, body.password).await {
        return Err(invalid());
    }
    session
        .insert(AUTHENTICATED_AT, now())
        .await
        .map_err(|_| unavailable())?;
    clear_login_attempts(
        state.redis.as_ref(),
        &login_rate_limit_key(&state.owner_email),
    )
    .await
    .map_err(|_| unavailable())?;
    record_session_audit(
        &state.database,
        &session,
        "owner_reauthenticate",
        None,
        "success",
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn binding(session: &Session) -> ApiResult<String> {
    Ok(digest(&ensure_csrf(session).await?))
}
async fn save_challenge(
    state: &AppState,
    session: &Session,
    purpose: &str,
    payload: serde_json::Value,
) -> ApiResult<String> {
    let id = new_csrf_token();
    let bind = binding(session).await?;
    let mut tx = state.database.begin().await.map_err(|_| unavailable())?;
    sqlx::query("DELETE FROM owner_security_challenge WHERE expires_at <= ? OR (binding_hash=? AND purpose=?)").bind(now()).bind(&bind).bind(purpose).execute(&mut *tx).await.map_err(|_| unavailable())?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM owner_security_challenge")
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| unavailable())?;
    if count >= 128 {
        return Err(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_attempts",
        ));
    }
    sqlx::query("INSERT INTO owner_security_challenge(id,binding_hash,purpose,payload,expires_at) VALUES(?,?,?,?,?)")
        .bind(&id).bind(bind).bind(purpose).bind(payload.to_string()).bind(now()+CHALLENGE_SECONDS).execute(&mut *tx).await.map_err(|_| unavailable())?;
    tx.commit().await.map_err(|_| unavailable())?;
    Ok(id)
}
async fn take_challenge(
    database: &SqlitePool,
    id: &str,
    bind: &str,
    purpose: &str,
) -> ApiResult<serde_json::Value> {
    if id.len() != 32 {
        return Err(invalid());
    }
    let payload:Option<String>=sqlx::query_scalar("DELETE FROM owner_security_challenge WHERE id=? AND binding_hash=? AND purpose=? AND expires_at>? RETURNING payload")
        .bind(id).bind(bind).bind(purpose).bind(now()).fetch_optional(database).await.map_err(|_| unavailable())?;
    serde_json::from_str(&payload.ok_or_else(invalid)?).map_err(|_| unavailable())
}

#[derive(Deserialize)]
struct RegisterStart {
    name: String,
}
async fn register_start(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Json(body): Json<RegisterStart>,
) -> ApiResult<Json<serde_json::Value>> {
    validate_csrf(&session, &headers).await?;
    recent(&session).await?;
    let config = config(&state)?;
    let name = sanitize_audit_field(&body.name, 64)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "passkey_name_invalid"))?;
    let keys = load_passkeys(&state.database).await?;
    if keys.len() >= 10 {
        return Err(api_error(StatusCode::CONFLICT, "passkey_limit"));
    }
    let user_id = Uuid::from_u128(1);
    let (options, registration) = config
        .webauthn
        .start_passkey_registration(
            user_id,
            &state.owner_email,
            "Portal owner",
            Some(keys.iter().map(|(_, key)| key.cred_id().clone()).collect()),
        )
        .map_err(|_| unavailable())?;
    let id = save_challenge(
        &state,
        &session,
        "register",
        serde_json::json!({"origin":config.origin,"name":name,"state":registration}),
    )
    .await?;
    Ok(Json(
        serde_json::json!({"challenge_id":id,"options":options}),
    ))
}

#[derive(Deserialize)]
struct RegisterFinish {
    challenge_id: String,
    credential: RegisterPublicKeyCredential,
}
async fn register_finish(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Json(body): Json<RegisterFinish>,
) -> ApiResult<StatusCode> {
    validate_csrf(&session, &headers).await?;
    recent(&session).await?;
    let config = config(&state)?;
    let payload = take_challenge(
        &state.database,
        &body.challenge_id,
        &binding(&session).await?,
        "register",
    )
    .await?;
    if payload["origin"].as_str() != Some(&config.origin) {
        return Err(invalid());
    }
    let registration: PasskeyRegistration =
        serde_json::from_value(payload["state"].clone()).map_err(|_| unavailable())?;
    let key = config
        .webauthn
        .finish_passkey_registration(&body.credential, &registration)
        .map_err(|_| invalid())?;
    let id = new_csrf_token();
    let credential_id = serde_json::to_string(key.cred_id()).map_err(|_| unavailable())?;
    save_passkey(
        &state.database,
        &id,
        &credential_id,
        payload["name"].as_str().ok_or_else(unavailable)?,
        &serde_json::to_string(&key).map_err(|_| unavailable())?,
    )
    .await?;
    record_session_audit(
        &state.database,
        &session,
        "register_owner_passkey",
        Some(&id),
        "success",
        None,
    )
    .await?;
    Ok(StatusCode::CREATED)
}

async fn save_passkey(
    database: &SqlitePool,
    id: &str,
    credential_id: &str,
    name: &str,
    json: &str,
) -> ApiResult<()> {
    // One write statement makes the cap atomic across different owner sessions.
    let changed = sqlx::query("INSERT INTO owner_passkey(id,credential_id,name,passkey_json,created_at) SELECT ?,?,?,?,? WHERE (SELECT count(*) FROM owner_passkey) < 10")
        .bind(id).bind(credential_id).bind(name).bind(json).bind(now()).execute(database).await.map_err(|error| match error {
            sqlx::Error::Database(error) if error.is_unique_violation() => api_error(StatusCode::CONFLICT,"passkey_already_registered"),
            _ => unavailable(),
        })?.rows_affected();
    if changed != 1 {
        return Err(api_error(StatusCode::CONFLICT, "passkey_limit"));
    }
    Ok(())
}

async fn load_passkeys(database: &SqlitePool) -> ApiResult<Vec<(String, Passkey)>> {
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT id,passkey_json FROM owner_passkey ORDER BY created_at,id",
    )
    .fetch_all(database)
    .await
    .map_err(|_| unavailable())?;
    rows.into_iter()
        .map(|(id, json)| {
            serde_json::from_str(&json)
                .map(|key| (id, key))
                .map_err(|_| unavailable())
        })
        .collect()
}

#[derive(Deserialize)]
struct Identity {
    identity: String,
}
async fn authenticate_start(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    session: Session,
    headers: HeaderMap,
    Json(body): Json<Identity>,
) -> ApiResult<Json<serde_json::Value>> {
    validate_csrf(&session, &headers).await?;
    rate_limit(&state, peer).await?;
    let config = config(&state)?;
    if !body
        .identity
        .trim()
        .eq_ignore_ascii_case(&state.owner_email)
    {
        return Err(invalid());
    }
    let keys = load_passkeys(&state.database).await?;
    if keys.is_empty() {
        return Err(invalid());
    }
    let (options, authentication) = config
        .webauthn
        .start_passkey_authentication(&keys.into_iter().map(|(_, key)| key).collect::<Vec<_>>())
        .map_err(|_| invalid())?;
    let id = save_challenge(
        &state,
        &session,
        "authenticate",
        serde_json::json!({"origin":config.origin,"state":authentication}),
    )
    .await?;
    Ok(Json(
        serde_json::json!({"challenge_id":id,"options":options}),
    ))
}

#[derive(Deserialize)]
struct AuthenticationFinish {
    challenge_id: String,
    credential: PublicKeyCredential,
}
async fn authenticate_finish(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    session: Session,
    headers: HeaderMap,
    Json(body): Json<AuthenticationFinish>,
) -> ApiResult<Json<SessionResponse>> {
    validate_csrf(&session, &headers).await?;
    rate_limit(&state, peer).await?;
    let config = config(&state)?;
    let payload = take_challenge(
        &state.database,
        &body.challenge_id,
        &binding(&session).await?,
        "authenticate",
    )
    .await?;
    if payload["origin"].as_str() != Some(&config.origin) {
        return Err(invalid());
    }
    let authentication: PasskeyAuthentication =
        serde_json::from_value(payload["state"].clone()).map_err(|_| unavailable())?;
    let result = config
        .webauthn
        .finish_passkey_authentication(&body.credential, &authentication)
        .map_err(|_| invalid())?;
    if !result.user_verified() {
        return Err(invalid());
    }
    let mut keys = load_passkeys(&state.database).await?;
    let (id, key) = keys
        .iter_mut()
        .find(|(_, key)| key.cred_id() == result.cred_id())
        .ok_or_else(invalid)?;
    key.update_credential(&result);
    let changed = sqlx::query("UPDATE owner_passkey SET passkey_json=?,last_used_at=? WHERE id=?")
        .bind(serde_json::to_string(key).map_err(|_| unavailable())?)
        .bind(now())
        .bind(&*id)
        .execute(&state.database)
        .await
        .map_err(|_| unavailable())?
        .rows_affected();
    if changed != 1 {
        return Err(invalid());
    }
    finish_login(&state, &session, &headers, "passkey", Some(id)).await
}

async fn finish_login(
    state: &AppState,
    session: &Session,
    headers: &HeaderMap,
    method: &str,
    authenticator: Option<&str>,
) -> ApiResult<Json<SessionResponse>> {
    let result = try_finish_login(state, session, headers, method, authenticator).await;
    if result.is_err() {
        // Cleanup covers EVERY setup failure: index insertion, session writes,
        // login-counter clearing and success-audit persistence. flush clears the
        // in-memory record before attempting a possibly failing store delete.
        let _ = retire_session(state, session).await;
        let _ = session.flush().await;
    }
    result
}

async fn try_finish_login(
    state: &AppState,
    session: &Session,
    headers: &HeaderMap,
    method: &str,
    authenticator: Option<&str>,
) -> ApiResult<Json<SessionResponse>> {
    let credential=sqlx::query_as::<_,StoredCredential>("SELECT CAST(id AS TEXT) AS account_id,email AS user_id,password_hash,'owner' AS role FROM owner_account WHERE id=1").fetch_one(&state.database).await.map_err(|_|unavailable())?;
    retire_session(state, session).await?;
    session.cycle_id().await.map_err(|_| unavailable())?;
    session
        .insert(SESSION_USER_ID, credential.user_id.clone())
        .await
        .map_err(|_| unavailable())?;
    session
        .insert(SESSION_ROLE, "owner")
        .await
        .map_err(|_| unavailable())?;
    session
        .insert(SESSION_ACCOUNT_ID, credential.account_id)
        .await
        .map_err(|_| unavailable())?;
    session
        .insert(
            SESSION_CREDENTIAL_STAMP,
            credential_stamp(&credential.password_hash),
        )
        .await
        .map_err(|_| unavailable())?;
    let csrf = new_csrf_token();
    session
        .insert(SESSION_CSRF, csrf.clone())
        .await
        .map_err(|_| unavailable())?;
    register_session(state, session, headers, method, authenticator).await?;
    clear_login_attempts(
        state.redis.as_ref(),
        &login_rate_limit_key(&state.owner_email),
    )
    .await
    .map_err(|_| unavailable())?;
    record_session_audit(
        &state.database,
        session,
        "sign_in",
        Some(&credential.user_id),
        "success",
        Some(method),
    )
    .await
    .map_err(|_| unavailable())?;
    Ok(Json(SessionResponse {
        authenticated: true,
        user_id: Some(credential.user_id),
        role: Some("owner".to_owned()),
        csrf_token: csrf,
    }))
}

async fn remove_passkey(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    validate_csrf(&session, &headers).await?;
    recent(&session).await?;
    let mut tx = state.database.begin().await.map_err(|_| unavailable())?;
    let changed = sqlx::query("DELETE FROM owner_passkey WHERE id=?")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(|_| unavailable())?
        .rows_affected();
    if changed != 1 {
        return Err(api_error(StatusCode::NOT_FOUND, "passkey_not_found"));
    }
    sqlx::query("UPDATE owner_portal_session SET revoked_at=? WHERE authenticator_id=?")
        .bind(now())
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(|_| unavailable())?;
    tx.commit().await.map_err(|_| unavailable())?;
    record_session_audit(
        &state.database,
        &session,
        "remove_owner_passkey",
        Some(&id),
        "success",
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn regenerate_codes(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    validate_csrf(&session, &headers).await?;
    recent(&session).await?;
    let codes: Vec<String> = (0..10)
        .map(|_| {
            let raw = new_csrf_token();
            format!(
                "{}-{}-{}-{}",
                &raw[..8],
                &raw[8..16],
                &raw[16..24],
                &raw[24..]
            )
        })
        .collect();
    let mut tx = state.database.begin().await.map_err(|_| unavailable())?;
    sqlx::query("DELETE FROM owner_recovery_code")
        .execute(&mut *tx)
        .await
        .map_err(|_| unavailable())?;
    for code in &codes {
        sqlx::query("INSERT INTO owner_recovery_code(code_hash,created_at) VALUES(?,?)")
            .bind(digest(&normalize_code(code).ok_or_else(unavailable)?))
            .bind(now())
            .execute(&mut *tx)
            .await
            .map_err(|_| unavailable())?;
    }
    tx.commit().await.map_err(|_| unavailable())?;
    record_session_audit(
        &state.database,
        &session,
        "regenerate_recovery_codes",
        None,
        "success",
        None,
    )
    .await?;
    Ok(Json(
        serde_json::json!({"codes":codes,"disclosure":"Shown once. Store privately; each code signs in as the owner once."}),
    ))
}
fn normalize_code(code: &str) -> Option<String> {
    if code.len() > 40 {
        return None;
    }
    let code = code.replace('-', "").to_ascii_lowercase();
    (code.len() == 32 && code.bytes().all(|value| value.is_ascii_hexdigit())).then_some(code)
}
#[derive(Deserialize)]
struct RecoveryLogin {
    identity: String,
    code: Zeroizing<String>,
}
async fn recovery_login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    session: Session,
    headers: HeaderMap,
    Json(body): Json<RecoveryLogin>,
) -> ApiResult<Json<SessionResponse>> {
    validate_csrf(&session, &headers).await?;
    rate_limit(&state, peer).await?;
    if !body
        .identity
        .trim()
        .eq_ignore_ascii_case(&state.owner_email)
    {
        return Err(invalid());
    }
    let code = normalize_code(&body.code).ok_or_else(invalid)?;
    let changed = sqlx::query("DELETE FROM owner_recovery_code WHERE code_hash=?")
        .bind(digest(&code))
        .execute(&state.database)
        .await
        .map_err(|_| unavailable())?
        .rows_affected();
    if changed != 1 {
        return Err(invalid());
    }
    finish_login(&state, &session, &headers, "recovery_code", None).await
}

async fn revoke_session(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    validate_csrf(&session, &headers).await?;
    recent(&session).await?;
    let changed = sqlx::query(
        "UPDATE owner_portal_session SET revoked_at=? WHERE id=? AND revoked_at IS NULL",
    )
    .bind(now())
    .bind(&id)
    .execute(&state.database)
    .await
    .map_err(|_| unavailable())?
    .rows_affected();
    if changed != 1 {
        return Err(api_error(StatusCode::NOT_FOUND, "owner_session_not_found"));
    }
    record_session_audit(
        &state.database,
        &session,
        "revoke_owner_session",
        Some(&id),
        "success",
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, http::Request};
    use base64::Engine as _;
    use tower::ServiceExt;
    use tower_sessions::MemoryStore;
    use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};

    const PASSWORD: &str = "fixture-owner-password-482";
    const ORIGIN: &str = "https://portal.example.test";

    async fn database() -> SqlitePool {
        let database = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!().run(&database).await.unwrap();
        database
    }
    async fn fixture() -> (Router, SqlitePool, String, String) {
        let database = database().await;
        let hash = hash_password(Zeroizing::new(PASSWORD.to_owned()))
            .await
            .unwrap();
        sqlx::query("INSERT INTO owner_account(id,email,password_hash) VALUES(1,?,?)")
            .bind(TEST_OWNER_EMAIL)
            .bind(&hash)
            .execute(&database)
            .await
            .unwrap();
        let state = AppState {
            database: database.clone(),
            redis: None,
            routeros: None,
            owner_email: TEST_OWNER_EMAIL.to_owned(),
            owner_security: SecurityConfig::from_values(
                Some(ORIGIN.into()),
                Some("portal.example.test".into()),
            )
            .unwrap()
            .map(Arc::new),
            openvpn_public_host: "vpn.example.test".into(),
            profile_vault: None,
            device_backend: None,
            openvpn_setup: None,
            setup_token: Arc::new(Mutex::new(None)),
            account_lifecycle_lock: Arc::new(Mutex::new(())),
            routeros_setup_lock: Arc::new(Mutex::new(())),
            readiness: Arc::new(Mutex::new(None)),
            telegram: Arc::new(crate::telegram_notifications::Notifications::disabled()),
            api_access: Arc::new(crate::management_api::ApiAccess::default()),
            dummy_password_hash: hash,
        };
        let app = app(state, MemoryStore::default());
        let (cookie, csrf) = anonymous(&app).await;
        let response = call(
            &app,
            "POST",
            "/api/session",
            &cookie,
            &csrf,
            Some(serde_json::json!({"identity":TEST_OWNER_EMAIL,"password":PASSWORD})),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = cookie_from(&response);
        let body = json(response).await;
        (
            app,
            database,
            cookie,
            body["csrf_token"].as_str().unwrap().to_owned(),
        )
    }
    fn cookie_from(response: &Response) -> String {
        response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned()
    }
    async fn json(response: Response) -> serde_json::Value {
        serde_json::from_slice(&to_bytes(response.into_body(), 1_000_000).await.unwrap()).unwrap()
    }
    async fn call(
        app: &Router,
        method: &str,
        path: &str,
        cookie: &str,
        csrf: &str,
        body: Option<serde_json::Value>,
    ) -> Response {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .extension(ConnectInfo(
                "192.0.2.1:32100".parse::<SocketAddr>().unwrap(),
            ));
        if !cookie.is_empty() {
            builder = builder.header(header::COOKIE, cookie);
        }
        if !csrf.is_empty() {
            builder = builder.header(CSRF_HEADER, csrf);
        }
        if body.is_some() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        app.clone()
            .oneshot(
                builder
                    .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
                    .unwrap(),
            )
            .await
            .unwrap()
    }
    async fn anonymous(app: &Router) -> (String, String) {
        let response = call(app, "GET", "/api/session", "", "", None).await;
        let cookie = cookie_from(&response);
        let body = json(response).await;
        (cookie, body["csrf_token"].as_str().unwrap().to_owned())
    }

    #[test]
    fn owner_security_origin_configuration_is_exact_https_and_opt_in() {
        assert!(SecurityConfig::from_values(None, None).unwrap().is_none());
        for (origin, rp) in [
            ("http://portal.example.test", "portal.example.test"),
            ("https://evil.example.test", "portal.example.test"),
            ("https://portal.example.test/path", "portal.example.test"),
            ("https://portal.example.test?x=1", "portal.example.test"),
            ("https://user@portal.example.test", "portal.example.test"),
            ("https://portal.example.test", "example.test"),
        ] {
            assert!(SecurityConfig::from_values(Some(origin.into()), Some(rp.into())).is_err());
        }
        assert!(SecurityConfig::from_values(Some(ORIGIN.into()), None).is_err());
        assert!(
            SecurityConfig::from_values(Some(ORIGIN.into()), Some("portal.example.test".into()))
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn owner_security_challenges_are_bound_expire_and_are_consumed_atomically() {
        let database = database().await;
        let id = new_csrf_token();
        sqlx::query("INSERT INTO owner_security_challenge VALUES(?,?,?,?,?)")
            .bind(&id)
            .bind("binding")
            .bind("register")
            .bind("{\"state\":1}")
            .bind(now() + 120)
            .execute(&database)
            .await
            .unwrap();
        assert!(
            take_challenge(&database, &id, "other", "register")
                .await
                .is_err()
        );
        assert!(
            take_challenge(&database, &id, "binding", "authenticate")
                .await
                .is_err()
        );
        let (a, b) = tokio::join!(
            take_challenge(&database, &id, "binding", "register"),
            take_challenge(&database, &id, "binding", "register")
        );
        assert_ne!(a.is_ok(), b.is_ok());
        sqlx::query("INSERT INTO owner_security_challenge VALUES(?,?,?,?,?)")
            .bind(&id)
            .bind("binding")
            .bind("register")
            .bind("{}")
            .bind(now() - 1)
            .execute(&database)
            .await
            .unwrap();
        assert!(
            take_challenge(&database, &id, "binding", "register")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn owner_security_passkey_cap_is_atomic_across_pending_ceremonies() {
        let database = database().await;
        for i in 0..9 {
            assert!(
                save_passkey(
                    &database,
                    &format!("id-{i}"),
                    &format!("credential-{i}"),
                    "Fixture",
                    "{}",
                )
                .await
                .is_ok()
            );
        }
        let (a, b) = tokio::join!(
            save_passkey(&database, "a", "ca", "Fixture", "{}"),
            save_passkey(&database, "b", "cb", "Fixture", "{}")
        );
        assert_ne!(a.is_ok(), b.is_ok());
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM owner_passkey")
                .fetch_one(&database)
                .await
                .unwrap(),
            10
        );
    }

    #[tokio::test]
    async fn owner_security_recovery_codes_are_hashed_single_use_and_csrf_protected() {
        let (app, database, cookie, csrf) = fixture().await;
        let response = call(
            &app,
            "POST",
            "/api/owner/security/recovery-codes",
            &cookie,
            "invalid",
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response = call(
            &app,
            "POST",
            "/api/owner/security/recovery-codes",
            &cookie,
            &csrf,
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let codes = json(response).await;
        let code = codes["codes"][0].as_str().unwrap();
        let hashes: Vec<String> = sqlx::query_scalar("SELECT code_hash FROM owner_recovery_code")
            .fetch_all(&database)
            .await
            .unwrap();
        assert_eq!(hashes.len(), 10);
        assert!(hashes.iter().all(|hash| hash != code && hash.len() == 64));
        let (anon, token) = anonymous(&app).await;
        let response = call(
            &app,
            "POST",
            "/api/owner/security/recovery-login",
            &anon,
            &token,
            Some(serde_json::json!({"identity":TEST_OWNER_EMAIL,"code":code})),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let (anon, token) = anonymous(&app).await;
        let response = call(
            &app,
            "POST",
            "/api/owner/security/recovery-login",
            &anon,
            &token,
            Some(serde_json::json!({"identity":TEST_OWNER_EMAIL,"code":code})),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM owner_recovery_code")
                .fetch_one(&database)
                .await
                .unwrap(),
            9
        );
        // Regeneration replaces every previous unused code.
        let response = call(
            &app,
            "POST",
            "/api/owner/security/recovery-codes",
            &cookie,
            &csrf,
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let remaining: Vec<String> =
            sqlx::query_scalar("SELECT code_hash FROM owner_recovery_code")
                .fetch_all(&database)
                .await
                .unwrap();
        assert!(remaining.iter().all(|value| !hashes.contains(value)));
    }

    #[tokio::test]
    async fn owner_security_revocation_covers_every_owner_api_and_index_failure_is_closed() {
        let (app, database, cookie, csrf) = fixture().await;
        let state = json(call(&app, "GET", "/api/owner/security", &cookie, "", None).await).await;
        let row = state["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["current"] == true)
            .unwrap();
        assert!(row.get("token_hash").is_none());
        let response = call(
            &app,
            "DELETE",
            &format!(
                "/api/owner/security/sessions/{}",
                row["id"].as_str().unwrap()
            ),
            &cookie,
            &csrf,
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            call(&app, "GET", "/api/setup", &cookie, "", None)
                .await
                .status(),
            StatusCode::OK
        );
        let csrf_after_revocation =
            json(call(&app, "GET", "/api/csrf", &cookie, "", None).await).await;
        assert_eq!(csrf_after_revocation["authenticated"], false);
        assert_eq!(
            call(&app, "GET", "/owner-security.js", &cookie, "", None)
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            call(&app, "GET", "/api/audit-history", &cookie, "", None)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let body = json(call(&app, "GET", "/api/session", &cookie, "", None).await).await;
        assert_eq!(body["authenticated"], false);
        let (anon, token) = anonymous(&app).await;
        let response = call(
            &app,
            "POST",
            "/api/session",
            &anon,
            &token,
            Some(serde_json::json!({"identity":TEST_OWNER_EMAIL,"password":PASSWORD})),
        )
        .await;
        let cookie = cookie_from(&response);
        sqlx::query("DROP TABLE owner_portal_session")
            .execute(&database)
            .await
            .unwrap();
        assert_eq!(
            call(&app, "GET", "/api/audit-history", &cookie, "", None)
                .await
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn owner_security_failed_login_setup_never_leaves_an_authenticated_session() {
        for break_index in [true, false] {
            let (app, database, cookie, csrf) = fixture().await;
            let response = call(
                &app,
                "POST",
                "/api/owner/security/recovery-codes",
                &cookie,
                &csrf,
                None,
            )
            .await;
            let codes = json(response).await;
            let (anon, token) = anonymous(&app).await;
            if break_index {
                sqlx::query("DROP TABLE owner_portal_session")
                    .execute(&database)
                    .await
                    .unwrap();
            } else {
                sqlx::query("CREATE TRIGGER reject_success_audit BEFORE INSERT ON portal_audit_event WHEN NEW.action='sign_in' BEGIN SELECT RAISE(FAIL, 'fixture audit rejection'); END").execute(&database).await.unwrap();
            }
            let response = call(
                &app,
                "POST",
                "/api/owner/security/recovery-login",
                &anon,
                &token,
                Some(serde_json::json!({"identity":TEST_OWNER_EMAIL,"code":codes["codes"][0]})),
            )
            .await;
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let body = json(call(&app, "GET", "/api/session", &anon, "", None).await).await;
            assert_eq!(body["authenticated"], false);
            assert!(body["role"].is_null());
            if !break_index {
                let live:i64=sqlx::query_scalar("SELECT count(*) FROM owner_portal_session WHERE auth_method='recovery_code' AND revoked_at IS NULL").fetch_one(&database).await.unwrap();
                assert_eq!(live, 0);
            }
        }
    }

    #[tokio::test]
    async fn owner_security_failed_counter_cleanup_revokes_the_new_index_and_clears_session() {
        let (_, database, _, _) = fixture().await;
        let redis = redis_pool(RedisConfig::from_url("redis://127.0.0.1:1").unwrap(), 1).unwrap();
        // Deliberately never connect this test-only pool: DEL must fail by its
        // finite command deadline after the durable owner-session insert.
        let state = AppState {
            database: database.clone(),
            redis: Some(redis),
            routeros: None,
            owner_email: TEST_OWNER_EMAIL.into(),
            owner_security: None,
            openvpn_public_host: "vpn.example.test".into(),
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
        };
        let session = Session::new(None, Arc::new(MemoryStore::default()), None);
        let result = finish_login(
            &state,
            &session,
            &HeaderMap::new(),
            "counter_failure_fixture",
            None,
        )
        .await;
        assert_eq!(result.err().unwrap().0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(session_user(&session).await.ok().unwrap(), (None, None));
        let live:i64=sqlx::query_scalar("SELECT count(*) FROM owner_portal_session WHERE auth_method='counter_failure_fixture' AND revoked_at IS NULL").fetch_one(&database).await.unwrap();
        assert_eq!(live, 0);
        let success:i64=sqlx::query_scalar("SELECT count(*) FROM portal_audit_event WHERE metadata='counter_failure_fixture' AND outcome='success'").fetch_one(&database).await.unwrap();
        assert_eq!(success, 0);
    }

    #[tokio::test]
    async fn owner_security_recent_auth_and_client_roles_are_required() {
        let session = Session::new(None, Arc::new(MemoryStore::default()), None);
        session.insert(SESSION_ROLE, "client").await.unwrap();
        assert_eq!(recent(&session).await.unwrap_err().0, StatusCode::FORBIDDEN);
        session.insert(SESSION_ROLE, "owner").await.unwrap();
        session.insert(AUTHENTICATED_AT, now() - 301).await.unwrap();
        assert_eq!(recent(&session).await.unwrap_err().0, StatusCode::FORBIDDEN);
        session.insert(AUTHENTICATED_AT, now() + 60).await.unwrap();
        assert!(recent(&session).await.is_err());
        session.insert(AUTHENTICATED_AT, now()).await.unwrap();
        assert!(recent(&session).await.is_ok());
    }

    #[tokio::test]
    async fn owner_security_rejects_missing_user_verification_and_wrong_origin() {
        let (app, database, cookie, csrf) = fixture().await;
        for missing_uv in [true, false] {
            let start = json(
                call(
                    &app,
                    "POST",
                    "/api/owner/security/passkeys/register/start",
                    &cookie,
                    &csrf,
                    Some(serde_json::json!({"name":"Untrusted ceremony fixture"})),
                )
                .await,
            )
            .await;
            let mut options = start["options"].clone();
            if missing_uv {
                options["publicKey"]["authenticatorSelection"]["userVerification"] =
                    "discouraged".into();
            }
            let mut authenticator = SoftPasskey::new(!missing_uv);
            let credential = authenticator
                .do_registration(
                    Url::parse(ORIGIN).unwrap(),
                    serde_json::from_value(options).unwrap(),
                )
                .unwrap();
            let mut credential = serde_json::to_value(credential).unwrap();
            if !missing_uv {
                let encoding = base64::engine::general_purpose::URL_SAFE_NO_PAD;
                let client_data = encoding
                    .decode(credential["response"]["clientDataJSON"].as_str().unwrap())
                    .unwrap();
                let mut client_data: serde_json::Value =
                    serde_json::from_slice(&client_data).unwrap();
                client_data["origin"] = "https://evil.example.test".into();
                credential["response"]["clientDataJSON"] =
                    encoding.encode(client_data.to_string()).into();
            }
            let response = call(&app, "POST", "/api/owner/security/passkeys/register/finish", &cookie, &csrf,
                Some(serde_json::json!({"challenge_id":start["challenge_id"],"credential":credential}))).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                sqlx::query_scalar::<_, i64>("SELECT count(*) FROM owner_passkey")
                    .fetch_one(&database)
                    .await
                    .unwrap(),
                0
            );
        }
    }

    #[tokio::test]
    async fn owner_security_virtual_passkey_register_login_replay_and_revocation() {
        let (app, database, cookie, csrf) = fixture().await;
        let start = call(
            &app,
            "POST",
            "/api/owner/security/passkeys/register/start",
            &cookie,
            &csrf,
            Some(serde_json::json!({"name":"Synthetic test authenticator"})),
        )
        .await;
        assert_eq!(start.status(), StatusCode::OK);
        let start = json(start).await;
        assert!(start.get("state").is_none());
        assert_eq!(
            start["options"]["publicKey"]["authenticatorSelection"]["userVerification"],
            "required"
        );
        // Test-only software authenticator; this is not physical-device acceptance.
        let mut authenticator = SoftPasskey::new(true);
        let credential = authenticator
            .do_registration(
                Url::parse(ORIGIN).unwrap(),
                serde_json::from_value(start["options"].clone()).unwrap(),
            )
            .unwrap();
        let finish =
            serde_json::json!({"challenge_id":start["challenge_id"],"credential":credential});
        let response = call(
            &app,
            "POST",
            "/api/owner/security/passkeys/register/finish",
            &cookie,
            &csrf,
            Some(finish.clone()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/owner/security/passkeys/register/finish",
                &cookie,
                &csrf,
                Some(finish)
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );
        let (anon, token) = anonymous(&app).await;
        let start = json(
            call(
                &app,
                "POST",
                "/api/owner/security/passkeys/login/start",
                &anon,
                &token,
                Some(serde_json::json!({"identity":TEST_OWNER_EMAIL})),
            )
            .await,
        )
        .await;
        let assertion = authenticator
            .do_authentication(
                Url::parse(ORIGIN).unwrap(),
                serde_json::from_value(start["options"].clone()).unwrap(),
            )
            .unwrap();
        let response = call(
            &app,
            "POST",
            "/api/owner/security/passkeys/login/finish",
            &anon,
            &token,
            Some(serde_json::json!({"challenge_id":start["challenge_id"],"credential":assertion})),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let passkey_cookie = cookie_from(&response);
        let key_id: String = sqlx::query_scalar("SELECT id FROM owner_passkey")
            .fetch_one(&database)
            .await
            .unwrap();
        assert_eq!(
            call(
                &app,
                "DELETE",
                &format!("/api/owner/security/passkeys/{key_id}"),
                &cookie,
                &csrf,
                None
            )
            .await
            .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            call(
                &app,
                "GET",
                "/api/owner/security",
                &passkey_cookie,
                "",
                None
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );
    }
}
