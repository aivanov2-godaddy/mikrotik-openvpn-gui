//! Hash-only API tokens and a bearer-only, exact-allowlisted business adapter.
//! No browser cookie/session middleware exists on the versioned API branch.
use super::*;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use axum::{extract::Request, http::Extensions, routing::any};
use tokio::sync::Semaphore;
use tower::ServiceExt;

type ApiResult<T> = Result<T, (StatusCode, Json<ApiError>)>;
const TOKEN_LIMIT: i64 = 20;
const RETAINED_LIMIT: i64 = 100;
const TOKEN_RATE: i64 = 300;
const GLOBAL_RATE: u32 = 600;
const MAX_DAYS: i64 = 365;

pub(super) struct ApiAccess {
    operation: Mutex<()>,
    admission: Semaphore,
    global: Mutex<(Instant, u32)>,
    operation_timeout: Duration,
}
impl Default for ApiAccess {
    fn default() -> Self {
        Self {
            operation: Mutex::new(()),
            admission: Semaphore::new(4),
            global: Mutex::new((Instant::now(), 0)),
            operation_timeout: Duration::from_secs(60),
        }
    }
}

#[derive(Serialize)]
struct Scope {
    id: &'static str,
    label: &'static str,
    description: &'static str,
}
const SCOPES: &[Scope] = &[
    Scope {
        id: "users:read",
        label: "Read users and inventory",
        description: "Router inventory, VPN users and current sessions.",
    },
    Scope {
        id: "users:write",
        label: "Manage VPN users",
        description: "Create/delete users, change profiles, suspend/activate, expiry and disconnect. Includes bulk previews.",
    },
    Scope {
        id: "users:password",
        label: "Change VPN passwords",
        description: "Set a user's password. Existing passwords and credential profiles cannot be read.",
    },
    Scope {
        id: "devices:read",
        label: "Read device registrations",
        description: "Read registered device metadata and capability status.",
    },
    Scope {
        id: "devices:write",
        label: "Manage device registrations",
        description: "Issue or revoke device registrations when RouterOS supports verified lifecycle operations.",
    },
    Scope {
        id: "policies:read",
        label: "Read access policies",
        description: "Read access policies and available profiles.",
    },
    Scope {
        id: "policies:write",
        label: "Manage access policies",
        description: "Create, update or remove RouterOS-backed access policy definitions.",
    },
    Scope {
        id: "groups:read",
        label: "Read groups and notes",
        description: "Read user groups, private user notes and immutable account IDs.",
    },
    Scope {
        id: "groups:write",
        label: "Manage groups and notes",
        description: "Create/update/remove groups and edit account-bound notes and membership.",
    },
    Scope {
        id: "stats:read",
        label: "Read usage and connections",
        description: "Read observed usage and connection history with existing sampling limitations.",
    },
    Scope {
        id: "history:read",
        label: "Read audit history",
        description: "Read retained portal actions and actor metadata.",
    },
    Scope {
        id: "history:export",
        label: "Export audit history",
        description: "Download retained audit events as CSV.",
    },
    Scope {
        id: "health:read",
        label: "Read diagnostics",
        description: "Read bounded router, database, Redis, storage and certificate diagnostics.",
    },
    Scope {
        id: "router:setup:read",
        label: "Review VPN server setup",
        description: "Read or preview the configured OpenVPN setup plan without applying it.",
    },
    Scope {
        id: "router:setup:write",
        label: "Apply VPN server setup",
        description: "Apply an explicit reviewed setup plan. Existing plan and certificate checks remain enforced.",
    },
    Scope {
        id: "telegram:read",
        label: "Read Telegram settings",
        description: "Read notification rules and private recipient metadata; never the bot token.",
    },
    Scope {
        id: "telegram:write",
        label: "Edit Telegram rules",
        description: "Change notification rules for the existing recipient. Pairing is browser-owner only.",
    },
    Scope {
        id: "telegram:test",
        label: "Send a Telegram test",
        description: "Explicitly send a test to the saved recipient, subject to the existing cooldown.",
    },
];

#[derive(Clone, Serialize, FromRow)]
struct TokenEntry {
    id: String,
    name: String,
    prefix: String,
    #[sqlx(rename = "scopes_json")]
    #[serde(skip)]
    raw_scopes: String,
    #[sqlx(skip)]
    scopes: Vec<String>,
    created_at: i64,
    expires_at: Option<i64>,
    last_used_at: Option<i64>,
    revoked_at: Option<i64>,
    request_count: i64,
}
impl TokenEntry {
    fn decode(mut self) -> Result<Self, ()> {
        self.scopes = serde_json::from_str(&self.raw_scopes).map_err(|_| ())?;
        validate_scopes(&self.scopes).map_err(|_| ())?;
        Ok(self)
    }
}
#[derive(FromRow)]
struct Credential {
    token_hash: String,
    expires_at: i64,
    revoked_at: Option<i64>,
    rate_window_started_at: i64,
    rate_window_count: i64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateToken {
    name: String,
    scopes: Vec<String>,
    expires_in_days: i64,
}
#[derive(Serialize)]
struct CreatedToken {
    token: Zeroizing<String>,
    entry: TokenEntry,
}
#[derive(Serialize)]
struct TokenList {
    tokens: Vec<TokenEntry>,
    scopes: &'static [Scope],
    base_path: &'static str,
    rate_limit_per_minute: i64,
    max_active_tokens: i64,
    max_expires_in_days: i64,
}
fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
fn unavailable() -> (StatusCode, Json<ApiError>) {
    api_error(StatusCode::SERVICE_UNAVAILABLE, "api_unavailable")
}
fn invalid() -> (StatusCode, Json<ApiError>) {
    api_error(StatusCode::UNAUTHORIZED, "api_token_invalid")
}
fn hash(value: &str) -> String {
    Sha256::digest(value.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn validate_scopes(scopes: &[String]) -> Result<(), ()> {
    if scopes.is_empty() || scopes.len() > SCOPES.len() {
        return Err(());
    }
    let mut seen = HashSet::new();
    for scope in scopes {
        if !SCOPES.iter().any(|known| known.id == scope) || !seen.insert(scope) {
            return Err(());
        }
    }
    Ok(())
}
pub(super) fn api_actor(actor: &str) -> bool {
    actor.strip_prefix("api:").is_some_and(|id| {
        id.len() == 32
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
pub(super) fn owner_routes() -> Router<AppState> {
    Router::new()
        .route("/api/owner/api-tokens", get(list_tokens).post(create_token))
        .route("/api/owner/api-tokens/{id}", delete(revoke_token))
}
async fn entries(database: &SqlitePool) -> ApiResult<Vec<TokenEntry>> {
    sqlx::query_as::<_,TokenEntry>("SELECT id,name,prefix,scopes_json,created_at,NULLIF(expires_at,0) AS expires_at,last_used_at,revoked_at,request_count FROM management_api_token ORDER BY created_at DESC,id DESC LIMIT 100")
  .fetch_all(database).await.map_err(|_|unavailable())?.into_iter().map(|row|row.decode().map_err(|_|unavailable())).collect()
}
async fn entry(database: &SqlitePool, id: &str) -> ApiResult<TokenEntry> {
    sqlx::query_as::<_, TokenEntry>(
        "SELECT id,name,prefix,scopes_json,created_at,NULLIF(expires_at,0) AS expires_at,last_used_at,revoked_at,request_count FROM management_api_token WHERE id=?"
    )
    .bind(id)
    .fetch_optional(database)
    .await
    .map_err(|_| unavailable())?
    .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "api_token_not_found"))?
    .decode()
    .map_err(|_| unavailable())
}
async fn list_tokens(
    State(state): State<AppState>,
    session: Session,
) -> ApiResult<Json<TokenList>> {
    require_owner(&session).await?;
    Ok(Json(TokenList {
        tokens: entries(&state.database).await?,
        scopes: SCOPES,
        base_path: "/api/v1",
        rate_limit_per_minute: TOKEN_RATE,
        max_active_tokens: TOKEN_LIMIT,
        max_expires_in_days: MAX_DAYS,
    }))
}
async fn owner_mutation(state: &AppState, session: &Session, headers: &HeaderMap) -> ApiResult<()> {
    owner_security::recent(session).await?;
    validate_csrf(session, headers).await?;
    owner_security::require_current_owner(state, session).await
}
async fn token_audit(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    session: &Session,
    action: &'static str,
    id: &str,
) -> ApiResult<()> {
    let actor = session_user(session)
        .await?
        .0
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "authentication_required"))?;
    sqlx::query("INSERT INTO portal_audit_event(actor,actor_role,action,target,outcome) VALUES(?,'owner',?,?,'success')").bind(actor).bind(action).bind(id).execute(&mut **tx).await.map_err(|_|unavailable())?;
    sqlx::query("DELETE FROM portal_audit_event WHERE id NOT IN (SELECT id FROM portal_audit_event ORDER BY id DESC LIMIT 10000)").execute(&mut **tx).await.map_err(|_|unavailable())?;
    Ok(())
}
async fn create_token(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Json(request): Json<CreateToken>,
) -> ApiResult<(StatusCode, Json<CreatedToken>)> {
    owner_mutation(&state, &session, &headers).await?;
    let name = request.name.trim();
    if !(1..=64).contains(&name.chars().count()) || name.chars().any(char::is_control) {
        return Err(api_error(StatusCode::BAD_REQUEST, "api_token_name_invalid"));
    }
    validate_scopes(&request.scopes)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "api_token_scopes_invalid"))?;
    if !(0..=MAX_DAYS).contains(&request.expires_in_days) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "api_token_expiry_invalid",
        ));
    }
    let _operation = state.api_access.operation.lock().await;
    owner_mutation(&state, &session, &headers).await?;
    let at = now();
    // Zero is the explicit non-expiring sentinel in the existing NOT NULL
    // column. Public metadata uses null; finite timestamps remain unchanged.
    let expires_at = (request.expires_in_days != 0).then_some(at + request.expires_in_days * 86400);
    let id = uuid::Uuid::new_v4().simple().to_string();
    let prefix = format!("mtapi_{}", &id[..12]);
    let mut random = Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(random.as_mut())
        .map_err(|_| unavailable())?;
    let mut token = Zeroizing::new(format!("mtapi_{id}_"));
    for byte in random.iter() {
        write!(&mut *token, "{byte:02x}").map_err(|_| unavailable())?;
    }
    let mut tx = state.database.begin().await.map_err(|_| unavailable())?;
    let active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM management_api_token WHERE revoked_at IS NULL AND (expires_at=0 OR expires_at>?)",
    )
    .bind(at)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| unavailable())?;
    if active >= TOKEN_LIMIT {
        return Err(api_error(StatusCode::CONFLICT, "api_token_limit_reached"));
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM management_api_token")
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| unavailable())?;
    let remove = (count - (RETAINED_LIMIT - 1)).max(0);
    sqlx::query("DELETE FROM management_api_token WHERE id IN (SELECT id FROM management_api_token WHERE revoked_at IS NOT NULL OR (expires_at!=0 AND expires_at<=?) ORDER BY created_at,id LIMIT ?)").bind(at).bind(remove).execute(&mut *tx).await.map_err(|_|unavailable())?;
    sqlx::query("INSERT INTO management_api_token(id,name,prefix,token_hash,scopes_json,created_at,expires_at) VALUES(?,?,?,?,?,?,?)")
  .bind(&id).bind(name).bind(&prefix).bind(hash(&token)).bind(serde_json::to_string(&request.scopes).map_err(|_|unavailable())?).bind(at).bind(expires_at.unwrap_or(0)).execute(&mut *tx).await.map_err(|_|unavailable())?;
    token_audit(&mut tx, &session, "create_api_token", &id).await?;
    tx.commit().await.map_err(|_| unavailable())?;
    Ok((
        StatusCode::CREATED,
        Json(CreatedToken {
            token,
            // Metadata is already known; no fallible post-commit database read
            // can orphan an issued credential before its one-time response.
            entry: TokenEntry {
                id,
                name: name.to_owned(),
                prefix,
                raw_scopes: String::new(),
                scopes: request.scopes,
                created_at: at,
                expires_at,
                last_used_at: None,
                revoked_at: None,
                request_count: 0,
            },
        }),
    ))
}
async fn revoke_token(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    owner_mutation(&state, &session, &headers).await?;
    let _operation = state.api_access.operation.lock().await;
    owner_mutation(&state, &session, &headers).await?;
    let mut tx = state.database.begin().await.map_err(|_| unavailable())?;
    let changed =
        sqlx::query("UPDATE management_api_token SET revoked_at=COALESCE(revoked_at,?) WHERE id=?")
            .bind(now())
            .bind(&id)
            .execute(&mut *tx)
            .await
            .map_err(|_| unavailable())?
            .rows_affected();
    if changed != 1 {
        return Err(api_error(StatusCode::NOT_FOUND, "api_token_not_found"));
    }
    token_audit(&mut tx, &session, "revoke_api_token", &id).await?;
    tx.commit().await.map_err(|_| unavailable())?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Clone)]
struct ApiState {
    app: AppState,
    business: Router,
}
pub(super) fn versioned_routes(state: AppState) -> Router {
    let business = operational_routes()
        .route("/api/vpn-users", get(list_users))
        .with_state(state.clone())
        .layer(DefaultBodyLimit::max(16 * 1024));
    Router::new()
        .route("/api/v1", any(dispatch))
        .route("/api/v1/", any(dispatch))
        .route("/api/v1/{*path}", any(dispatch))
        .with_state(ApiState {
            app: state,
            business,
        })
}
async fn list_users(
    State(state): State<AppState>,
    session: Session,
) -> ApiResult<Json<serde_json::Value>> {
    let inventory = routeros_inventory(State(state), session).await?.0;
    Ok(Json(serde_json::json!({"users":inventory.vpn_users})))
}

struct Operation {
    method: &'static str,
    path: &'static str,
    scope: &'static str,
}
const OPERATIONS: &[Operation] = &[
    Operation {
        method: "GET",
        path: "/info",
        scope: "",
    },
    Operation {
        method: "GET",
        path: "/routeros/inventory",
        scope: "users:read",
    },
    Operation {
        method: "GET",
        path: "/vpn-users",
        scope: "users:read",
    },
    Operation {
        method: "POST",
        path: "/vpn-users",
        scope: "users:write",
    },
    Operation {
        method: "POST",
        path: "/vpn-users/bulk/preview",
        scope: "users:write",
    },
    Operation {
        method: "PATCH",
        path: "/vpn-users/{username}",
        scope: "users:write",
    },
    Operation {
        method: "DELETE",
        path: "/vpn-users/{username}",
        scope: "users:write",
    },
    Operation {
        method: "POST",
        path: "/vpn-users/{username}/disconnect",
        scope: "users:write",
    },
    Operation {
        method: "PATCH",
        path: "/vpn-users/{username}/state",
        scope: "users:write",
    },
    Operation {
        method: "PATCH",
        path: "/vpn-users/{username}/expiry",
        scope: "users:write",
    },
    Operation {
        method: "PUT",
        path: "/vpn-users/{username}/password",
        scope: "users:password",
    },
    Operation {
        method: "GET",
        path: "/vpn-users/{username}/devices",
        scope: "devices:read",
    },
    Operation {
        method: "POST",
        path: "/vpn-users/{username}/devices",
        scope: "devices:write",
    },
    Operation {
        method: "DELETE",
        path: "/vpn-users/{username}/devices/{device_id}",
        scope: "devices:write",
    },
    Operation {
        method: "GET",
        path: "/access-policies",
        scope: "policies:read",
    },
    Operation {
        method: "POST",
        path: "/access-policies",
        scope: "policies:write",
    },
    Operation {
        method: "PUT",
        path: "/access-policies/{id}",
        scope: "policies:write",
    },
    Operation {
        method: "DELETE",
        path: "/access-policies/{id}",
        scope: "policies:write",
    },
    Operation {
        method: "GET",
        path: "/user-groups",
        scope: "groups:read",
    },
    Operation {
        method: "POST",
        path: "/user-groups",
        scope: "groups:write",
    },
    Operation {
        method: "PUT",
        path: "/user-groups/{id}",
        scope: "groups:write",
    },
    Operation {
        method: "DELETE",
        path: "/user-groups/{id}",
        scope: "groups:write",
    },
    Operation {
        method: "GET",
        path: "/vpn-user-metadata",
        scope: "groups:read",
    },
    Operation {
        method: "GET",
        path: "/vpn-user-metadata/{username}",
        scope: "groups:read",
    },
    Operation {
        method: "PUT",
        path: "/vpn-user-metadata/{username}",
        scope: "groups:write",
    },
    Operation {
        method: "GET",
        path: "/usage",
        scope: "stats:read",
    },
    Operation {
        method: "GET",
        path: "/connection-history",
        scope: "stats:read",
    },
    Operation {
        method: "GET",
        path: "/audit-history",
        scope: "history:read",
    },
    Operation {
        method: "GET",
        path: "/audit-history/export.csv",
        scope: "history:export",
    },
    Operation {
        method: "GET",
        path: "/health-diagnostics",
        scope: "health:read",
    },
    Operation {
        method: "GET",
        path: "/routeros/openvpn/setup",
        scope: "router:setup:read",
    },
    Operation {
        method: "POST",
        path: "/routeros/openvpn/setup",
        scope: "router:setup:read",
    },
    Operation {
        method: "POST",
        path: "/routeros/openvpn/setup/apply",
        scope: "router:setup:write",
    },
    Operation {
        method: "GET",
        path: "/notifications/telegram",
        scope: "telegram:read",
    },
    Operation {
        method: "PUT",
        path: "/notifications/telegram",
        scope: "telegram:write",
    },
    Operation {
        method: "POST",
        path: "/notifications/telegram/test",
        scope: "telegram:test",
    },
];
fn classify(method: &str, path: &str) -> Option<&'static Operation> {
    OPERATIONS.iter().find(|operation| {
        operation.method == method && {
            let actual: Vec<_> = path.split('/').collect();
            let template: Vec<_> = operation.path.split('/').collect();
            actual.len() == template.len()
                && actual.iter().zip(template).all(|(value, key)| {
                    if key.starts_with('{') {
                        !value.is_empty()
                            && value.len() <= 128
                            && value.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
                            })
                            && !matches!(*value, "." | "..")
                    } else {
                        *value == key
                    }
                })
        }
    })
}
fn token_id(headers: &HeaderMap) -> ApiResult<(&str, &str)> {
    let mut all = headers.get_all(header::AUTHORIZATION).iter();
    let Some(value) = all.next() else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "api_authentication_required",
        ));
    };
    if all.next().is_some() {
        return Err(invalid());
    }
    let header = value.to_str().map_err(|_| invalid())?;
    let token = header.strip_prefix("Bearer ").ok_or_else(invalid)?;
    if token.len() != 103
        || !token.is_ascii()
        || !token.starts_with("mtapi_")
        || token.as_bytes()[38] != b'_'
    {
        return Err(invalid());
    }
    let id = &token[6..38];
    let secret = &token[39..];
    if !id
        .bytes()
        .chain(secret.bytes())
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid());
    }
    Ok((id, token))
}
fn rate_response(code: &'static str, seconds: i64) -> Response {
    let mut response = api_error(StatusCode::TOO_MANY_REQUESTS, code).into_response();
    response.headers_mut().insert(
        header::RETRY_AFTER,
        HeaderValue::from_str(&seconds.clamp(1, 60).to_string()).unwrap(),
    );
    response
}
async fn authenticate(state: &AppState, id: &str, token: &str) -> ApiResult<TokenEntry> {
    let at = now();
    let credential=sqlx::query_as::<_,Credential>("SELECT token_hash,expires_at,revoked_at,rate_window_started_at,rate_window_count FROM management_api_token WHERE id=?").bind(id).fetch_optional(&state.database).await.map_err(|_|unavailable())?;
    let digest = hash(token);
    let expected = credential
        .as_ref()
        .map(|c| c.token_hash.as_str())
        .unwrap_or("0000000000000000000000000000000000000000000000000000000000000000");
    if digest.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() != 1 {
        return Err(invalid());
    }
    let credential = credential.ok_or_else(invalid)?;
    if credential.revoked_at.is_some()
        || (credential.expires_at != 0 && credential.expires_at <= at)
    {
        return Err(invalid());
    }
    if credential.rate_window_started_at > at - 60 && credential.rate_window_count >= TOKEN_RATE {
        return Err(api_error(StatusCode::TOO_MANY_REQUESTS, "api_rate_limited"));
    }
    let changed=sqlx::query("UPDATE management_api_token SET last_used_at=?,request_count=CASE WHEN request_count<9223372036854775807 THEN request_count+1 ELSE request_count END,rate_window_count=CASE WHEN rate_window_started_at<=?-60 THEN 1 ELSE rate_window_count+1 END,rate_window_started_at=CASE WHEN rate_window_started_at<=?-60 THEN ? ELSE rate_window_started_at END WHERE id=? AND revoked_at IS NULL AND (expires_at=0 OR expires_at>?) AND (rate_window_started_at<=?-60 OR rate_window_count<?)")
  .bind(at).bind(at).bind(at).bind(at).bind(id).bind(at).bind(at).bind(TOKEN_RATE).execute(&state.database).await.map_err(|_|unavailable())?.rows_affected();
    if changed != 1 {
        return Err(invalid());
    }
    entry(&state.database, id).await
}
async fn dispatch(State(api): State<ApiState>, request: Request) -> Response {
    let result = tokio::time::timeout(
        api.app.api_access.operation_timeout,
        dispatch_inner(&api, request),
    )
    .await
    .unwrap_or_else(|_| {
        Err(api_error(
            StatusCode::GATEWAY_TIMEOUT,
            "api_operation_timed_out",
        ))
    });
    let mut response = match result {
        Ok(response) => response,
        Err(error) => error.into_response(),
    };
    response.headers_mut().remove(header::SET_COOKIE);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if response.status() == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"portal-api\""),
        );
    }
    if response.status() == StatusCode::TOO_MANY_REQUESTS
        && !response.headers().contains_key(header::RETRY_AFTER)
    {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    }
    response
}
async fn dispatch_inner(api: &ApiState, request: Request) -> ApiResult<Response> {
    let state = &api.app;
    {
        let mut global = state.api_access.global.lock().await;
        if global.0.elapsed() >= Duration::from_secs(60) {
            *global = (Instant::now(), 0);
        }
        if global.1 >= GLOBAL_RATE {
            return Ok(rate_response(
                "api_rate_limited",
                60 - global.0.elapsed().as_secs().min(59) as i64,
            ));
        }
        global.1 += 1;
    }
    let _permit = match state.api_access.admission.try_acquire() {
        Ok(permit) => permit,
        Err(_) => return Ok(rate_response("api_busy", 1)),
    };
    let path = request
        .uri()
        .path()
        .strip_prefix("/api/v1")
        .unwrap_or("")
        .to_owned();
    if path.len() > 512
        || request
            .uri()
            .query()
            .is_some_and(|query| query.len() > 4096)
        || !path.is_ascii()
        || path.contains('%')
        || path.contains('\\')
        || path.contains("//")
        || path.ends_with('/')
    {
        return Err(api_error(StatusCode::BAD_REQUEST, "api_path_invalid"));
    }
    if request.uri().query().is_some_and(|query| {
        query.split('&').any(|pair| {
            let key = pair.split('=').next().unwrap_or("");
            key.contains('%')
                || matches!(
                    key.to_ascii_lowercase().as_str(),
                    "token" | "access_token" | "api_key" | "authorization"
                )
        })
    }) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "api_credentials_in_query_forbidden",
        ));
    }
    let (id, secret) = token_id(request.headers())?;
    let _operation = state.api_access.operation.lock().await;
    // Revocation and expiry are checked only after queueing; revocation shares
    // this lock and cannot complete while an earlier operation is still running.
    let token = authenticate(state, id, secret).await?;
    let operation = match classify(request.method().as_str(), &path) {
        Some(operation) => operation,
        None => {
            record_audit_event(
                &state.database,
                &format!("api:{}", token.id),
                "api",
                "api_request",
                None,
                "failure",
                Some("route_not_available"),
            )
            .await
            .map_err(|_| unavailable())?;
            return Err(api_error(StatusCode::NOT_FOUND, "api_route_not_available"));
        }
    };
    if !operation.scope.is_empty() && !token.scopes.iter().any(|scope| scope == operation.scope) {
        record_audit_event(
            &state.database,
            &format!("api:{}", token.id),
            "api",
            "api_request",
            None,
            "failure",
            Some(&format!("{} {}", operation.method, operation.path)),
        )
        .await
        .map_err(|_| unavailable())?;
        return Err(api_error(StatusCode::FORBIDDEN, "api_scope_required"));
    }
    let response = if operation.path == "/info" {
        Json(serde_json::json!({"api_version":"v1","token":{"id":token.id,"name":token.name,"prefix":token.prefix,"scopes":token.scopes,"expires_at":token.expires_at},"rate_limit_per_minute":TOKEN_RATE})).into_response()
    } else {
        let session = Session::new(None, Arc::new(tower_sessions::MemoryStore::default()), None);
        let csrf = new_csrf_token();
        session
            .insert(SESSION_USER_ID, format!("api:{}", token.id))
            .await
            .map_err(|_| unavailable())?;
        session
            .insert(SESSION_ROLE, "owner")
            .await
            .map_err(|_| unavailable())?;
        session
            .insert(SESSION_CSRF, csrf.clone())
            .await
            .map_err(|_| unavailable())?;
        session
            .insert("owner_authenticated_at", now())
            .await
            .map_err(|_| unavailable())?;
        let (mut parts, mut body) = request.into_parts();
        if operation.path == "/notifications/telegram" && operation.method == "PUT" {
            let bytes = axum::body::to_bytes(body, 16 * 1024)
                .await
                .map_err(|_| api_error(StatusCode::PAYLOAD_TOO_LARGE, "api_body_too_large"))?;
            let value: serde_json::Value = serde_json::from_slice(&bytes)
                .map_err(|_| api_error(StatusCode::BAD_REQUEST, "telegram_settings_invalid"))?;
            if value
                .get("recipient_pairing_id")
                .is_some_and(|value| !value.is_null())
            {
                return Err(api_error(
                    StatusCode::BAD_REQUEST,
                    "api_telegram_pairing_browser_only",
                ));
            }
            body = Body::from(bytes);
        }
        let connect = parts.extensions.get::<ConnectInfo<SocketAddr>>().cloned();
        parts.extensions = Extensions::new();
        if let Some(connect) = connect {
            parts.extensions.insert(connect);
        }
        parts.extensions.insert(session);
        parts.headers.remove(header::COOKIE);
        parts.headers.remove(header::AUTHORIZATION);
        parts.headers.remove(CSRF_HEADER);
        parts.headers.insert(
            CSRF_HEADER,
            HeaderValue::from_str(&csrf).map_err(|_| unavailable())?,
        );
        let query = parts
            .uri
            .query()
            .map(|query| format!("?{query}"))
            .unwrap_or_default();
        parts.uri = format!("/api{path}{query}")
            .parse()
            .map_err(|_| api_error(StatusCode::BAD_REQUEST, "api_path_invalid"))?;
        api.business
            .clone()
            .oneshot(Request::from_parts(parts, body))
            .await
            .map_err(|_| unavailable())?
    };
    let outcome = if response.status().is_success() {
        "success"
    } else if response.status() == StatusCode::TOO_MANY_REQUESTS {
        "rate_limited"
    } else {
        "failure"
    };
    record_audit_event(
        &state.database,
        &format!("api:{}", token.id),
        "api",
        "api_request",
        None,
        outcome,
        Some(&format!("{} {}", operation.method, operation.path)),
    )
    .await
    .map_err(|_| unavailable())?;
    Ok(response)
}

#[cfg(test)]
#[path = "management_api_tests.rs"]
mod tests;
