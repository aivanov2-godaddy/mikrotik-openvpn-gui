use std::{
    collections::{HashMap, HashSet},
    env,
    fmt::Write as FmtWrite,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use reqwest::{Certificate, Client as HttpClient, Method, Url, redirect::Policy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, SqlitePool, sqlite::SqlitePoolOptions};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::{net::TcpListener, sync::Mutex, task};
use tower_http::{services::ServeDir, trace::TraceLayer};
use tower_sessions::{Expiry, Session, SessionManagerLayer, SessionStore, cookie::SameSite};
use tower_sessions_redis_store::{
    RedisStore,
    fred::interfaces::{ClientLike, KeysInterface},
    fred::prelude::{Config as RedisConfig, Pool},
};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

pub mod profile;

const OWNER_EMAIL: &str = "wanted@wanted.sx";
const SESSION_USER_ID: &str = "user_id";
const SESSION_ACCOUNT_ID: &str = "account_id";
const SESSION_ROLE: &str = "role";
const SESSION_CSRF: &str = "csrf_token";
const CSRF_HEADER: &str = "x-csrf-token";
const DUMMY_PASSWORD: &str = "vpn-portal-timing-equalizer";

#[derive(Clone)]
struct AppState {
    database: SqlitePool,
    redis: Option<Pool>,
    routeros: Option<Arc<RouterOsClient>>,
    setup_token: Arc<Mutex<Option<Zeroizing<String>>>>,
    account_lifecycle_lock: Arc<Mutex<()>>,
    dummy_password_hash: String,
}

#[derive(Clone)]
struct Config {
    listen_addr: SocketAddr,
    database_url: String,
    database_path: PathBuf,
    redis_url: String,
    setup_token: Option<Zeroizing<String>>,
    routeros: Option<RouterOsSettings>,
}

#[derive(Clone)]
struct RouterOsSettings {
    base_url: Url,
    username: String,
    password: Zeroizing<String>,
    ca_certificate_path: Option<PathBuf>,
}

struct RouterOsClient {
    base_url: Url,
    username: String,
    password: Zeroizing<String>,
    http: HttpClient,
}

#[derive(Debug, Error)]
enum ConfigError {
    #[error("LISTEN_ADDR must be a valid socket address")]
    InvalidListenAddress,
    #[error("DATABASE_URL must be a persistent sqlite:// URL")]
    InvalidDatabaseUrl,
    #[error("REDIS_URL must use redis:// or rediss://")]
    InvalidRedisUrl,
    #[error("Redis configuration is invalid")]
    InvalidRedisConfig,
    #[error("Redis session storage is unavailable")]
    RedisUnavailable,
    #[error("OWNER_SETUP_TOKEN must contain at least 32 characters")]
    SetupTokenTooShort,
    #[error("ROUTEROS_URL, ROUTEROS_USERNAME, and ROUTEROS_PASSWORD must be set together")]
    RouterOsConfigurationIncomplete,
    #[error("ROUTEROS_URL must be an HTTPS origin or /rest URL without embedded credentials")]
    RouterOsUrlInvalid,
    #[error("ROUTEROS_CA_CERT could not be loaded as a PEM certificate")]
    RouterOsCaCertificateInvalid,
    #[error("RouterOS HTTPS client could not be initialized")]
    RouterOsHttpClientInvalid,
}

impl Config {
    fn from_env() -> Result<Self, ConfigError> {
        let listen_addr = env::var("LISTEN_ADDR")
            .unwrap_or_else(|_| "0.0.0.0:8080".to_owned())
            .parse()
            .map_err(|_| ConfigError::InvalidListenAddress)?;

        let database_url = env::var("DATABASE_URL")
            .unwrap_or_else(|_| "sqlite://data/portal.sqlite?mode=rwc".to_owned());
        let database_path =
            database_file_path(&database_url).ok_or(ConfigError::InvalidDatabaseUrl)?;

        let redis_url = env::var("REDIS_URL").map_err(|_| ConfigError::InvalidRedisUrl)?;
        if !(redis_url.starts_with("redis://") || redis_url.starts_with("rediss://")) {
            return Err(ConfigError::InvalidRedisUrl);
        }

        let setup_token = env::var("OWNER_SETUP_TOKEN")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(Zeroizing::new);
        if setup_token.as_ref().is_some_and(|value| value.len() < 32) {
            return Err(ConfigError::SetupTokenTooShort);
        }

        let routeros_url = optional_env("ROUTEROS_URL");
        let routeros_username = optional_env("ROUTEROS_USERNAME");
        let routeros_password = env::var("ROUTEROS_PASSWORD")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(Zeroizing::new);
        let ca_certificate_path = optional_env("ROUTEROS_CA_CERT").map(PathBuf::from);
        let routeros = match (routeros_url, routeros_username, routeros_password) {
            (None, None, None) if ca_certificate_path.is_none() => None,
            (Some(url), Some(username), Some(password)) => Some(RouterOsSettings {
                base_url: parse_routeros_url(&url).ok_or(ConfigError::RouterOsUrlInvalid)?,
                username,
                password,
                ca_certificate_path,
            }),
            _ => return Err(ConfigError::RouterOsConfigurationIncomplete),
        };

        Ok(Self {
            listen_addr,
            database_url,
            database_path,
            redis_url,
            setup_token,
            routeros,
        })
    }
}

fn optional_env(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn parse_routeros_url(value: &str) -> Option<Url> {
    let mut url = Url::parse(value).ok()?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    match url.path() {
        "" | "/" | "/rest" | "/rest/" => url.set_path("/rest/"),
        _ => return None,
    }
    Some(url)
}

fn database_file_path(url: &str) -> Option<PathBuf> {
    let path = url.strip_prefix("sqlite://")?.split('?').next()?;
    if path.is_empty() || path == ":memory:" {
        return None;
    }
    Some(PathBuf::from(path))
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
}

#[derive(Serialize)]
struct ReadinessResponse {
    status: &'static str,
    database: &'static str,
    sessions: &'static str,
    routeros_configured: bool,
}

#[derive(Serialize)]
struct ApiError {
    error: &'static str,
}

#[derive(Serialize)]
struct SetupStatus {
    setup_required: bool,
}

#[derive(Deserialize)]
struct SetupRequest {
    token: Zeroizing<String>,
    password: Zeroizing<String>,
    password_confirmation: Zeroizing<String>,
}

#[derive(Serialize)]
struct SetupResponse {
    setup_complete: bool,
}

#[derive(Deserialize)]
struct LoginRequest {
    identity: String,
    password: Zeroizing<String>,
}

#[derive(FromRow)]
struct StoredCredential {
    account_id: String,
    user_id: String,
    password_hash: String,
    role: String,
}

#[derive(Serialize)]
struct SessionResponse {
    authenticated: bool,
    user_id: Option<String>,
    role: Option<String>,
    csrf_token: String,
}

#[derive(Deserialize)]
struct CreateVpnUserRequest {
    username: String,
    email: String,
    password: Zeroizing<String>,
    password_confirmation: Zeroizing<String>,
}

#[derive(Serialize)]
struct VpnUserMutationResponse {
    username: String,
    status: &'static str,
}

#[derive(FromRow)]
struct StoredVpnAccount {
    account_id: String,
    username: String,
    routeros_id: String,
    status: String,
}

#[derive(FromRow)]
struct PortalAccountLink {
    account_id: String,
    username: String,
    routeros_id: String,
}

#[derive(Serialize)]
struct RouterInventoryResponse {
    router: RouterDevice,
    ovpn_servers: Vec<OpenVpnServer>,
    vpn_users: Vec<VpnUser>,
    active_sessions: Vec<ActiveVpnSession>,
}

#[derive(Serialize)]
struct ClientVpnStatusResponse {
    connected: bool,
    uptime: Option<String>,
}

#[derive(Serialize)]
struct ClientDevicesResponse {
    devices: Vec<ClientDeviceSummary>,
}

#[derive(FromRow, Serialize)]
struct ClientDeviceSummary {
    id: String,
    device_name: String,
    status: String,
    created_at: String,
    revoked_at: Option<String>,
}

#[derive(FromRow)]
struct ClientStatusAccount {
    username: String,
}

#[derive(Serialize)]
struct RouterDevice {
    model: Option<String>,
    architecture: Option<String>,
    version: Option<String>,
    uptime: Option<String>,
}

#[derive(Serialize)]
struct OpenVpnServer {
    name: Option<String>,
    enabled: Option<bool>,
    protocol: Option<String>,
    port: Option<String>,
    requires_client_certificate: Option<bool>,
}

#[derive(Serialize)]
struct ActiveVpnSession {
    username: Option<String>,
    service: Option<String>,
    uptime: Option<String>,
}

#[derive(Serialize)]
struct VpnUser {
    username: Option<String>,
    service: Option<String>,
    profile: Option<String>,
    enabled: Option<bool>,
    active: bool,
    managed_by_portal: bool,
    #[serde(skip)]
    routeros_id: Option<String>,
    #[serde(skip)]
    comment: Option<String>,
}

#[derive(Deserialize)]
struct RouterResource {
    #[serde(rename = "board-name")]
    model: Option<String>,
    #[serde(rename = "architecture-name")]
    architecture: Option<String>,
    version: Option<String>,
    uptime: Option<String>,
}

#[derive(Deserialize)]
struct RouterOpenVpnServer {
    name: Option<String>,
    disabled: Option<String>,
    protocol: Option<String>,
    port: Option<String>,
    #[serde(rename = "require-client-certificate")]
    require_client_certificate: Option<String>,
}

#[derive(Deserialize)]
struct RouterActiveVpnSession {
    name: Option<String>,
    service: Option<String>,
    uptime: Option<String>,
}

#[derive(Deserialize)]
struct RouterPppSecret {
    #[serde(rename = ".id")]
    id: Option<String>,
    name: Option<String>,
    service: Option<String>,
    profile: Option<String>,
    disabled: Option<String>,
    comment: Option<String>,
}

#[derive(Serialize)]
struct RouterPppSecretCreate<'a> {
    name: &'a str,
    password: &'a str,
    service: &'static str,
    comment: &'a str,
}

fn api_error(status: StatusCode, error: &'static str) -> (StatusCode, Json<ApiError>) {
    (status, Json(ApiError { error }))
}

fn app<S>(state: AppState, session_store: S) -> Router
where
    S: SessionStore + Clone + Send + Sync + 'static,
{
    let session_layer = SessionManagerLayer::new(session_store)
        .with_name("__Host-vpn-session")
        .with_secure(true)
        .with_http_only(true)
        .with_same_site(SameSite::Strict)
        .with_path("/")
        .with_expiry(Expiry::OnInactivity(time::Duration::days(7)));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/api/setup", get(setup_status).post(setup_owner))
        .route("/api/session", get(current_session).post(create_session).delete(delete_session))
        .route("/api/csrf", get(csrf_token))
        .route("/api/routeros/inventory", get(routeros_inventory))
        .route("/api/me/vpn-status", get(client_vpn_status))
        .route("/api/me/devices", get(client_devices))
        .route("/api/vpn-users", post(create_vpn_user))
        .route("/api/vpn-users/{username}", delete(delete_vpn_user))
        .fallback_service(ServeDir::new("static").append_index_html_on_directories(true))
        .with_state(state)
        .layer(session_layer)
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(TraceLayer::new_for_http())
        .layer(axum::middleware::map_response(|mut response: Response| async move {
            let headers = response.headers_mut();
            headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
            headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
            headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("strict-origin-when-cross-origin"));
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(
                "default-src 'self'; base-uri 'none'; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; form-action 'self'; object-src 'none'; script-src 'self'; style-src 'self'",
            ));
            response
        }))
}

async fn healthz() -> impl IntoResponse {
    Json(HealthResponse { status: "ok" })
}

async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    let database_ok = sqlx::query_scalar::<_, i64>("SELECT 1")
        .fetch_one(&state.database)
        .await
        .is_ok();
    let sessions_ok = if let Some(redis) = &state.redis {
        redis.ping::<String>(None).await.is_ok()
    } else {
        false
    };
    let is_ready = database_ok && sessions_ok;
    let code = if is_ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        code,
        Json(ReadinessResponse {
            status: if is_ready { "ready" } else { "degraded" },
            database: if database_ok { "ok" } else { "unavailable" },
            sessions: if sessions_ok { "ok" } else { "unavailable" },
            routeros_configured: state.routeros.is_some(),
        }),
    )
}

async fn routeros_inventory(
    State(state): State<AppState>,
    session: Session,
) -> Result<Json<RouterInventoryResponse>, (StatusCode, Json<ApiError>)> {
    let (_, role) = session_user(&session).await?;
    match role.as_deref() {
        Some("owner") => {}
        Some(_) => return Err(api_error(StatusCode::FORBIDDEN, "owner_access_required")),
        None => {
            return Err(api_error(
                StatusCode::UNAUTHORIZED,
                "authentication_required",
            ));
        }
    }

    let Some(routeros) = &state.routeros else {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "routeros_unavailable",
        ));
    };
    let mut inventory = routeros
        .read_inventory()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let owned_accounts = sqlx::query_as::<_, PortalAccountLink>(
        "SELECT account_id, username, routeros_id FROM vpn_account WHERE status = 'active'",
    )
    .fetch_all(&state.database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_unavailable"))?;
    let account_links: HashMap<String, PortalAccountLink> = owned_accounts
        .into_iter()
        .map(|account| (account.username.to_ascii_lowercase(), account))
        .collect();
    for user in &mut inventory.vpn_users {
        user.managed_by_portal = user.username.as_deref().is_some_and(|username| {
            account_links
                .get(&username.to_ascii_lowercase())
                .is_some_and(|account| {
                    let expected_marker = format!("vpn-portal-managed:{}", account.account_id);
                    user.routeros_id.as_deref() == Some(account.routeros_id.as_str())
                        && user.comment.as_deref() == Some(expected_marker.as_str())
                })
        });
    }
    Ok(Json(inventory))
}

async fn client_vpn_status(
    State(state): State<AppState>,
    session: Session,
) -> Result<Json<ClientVpnStatusResponse>, (StatusCode, Json<ApiError>)> {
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

    let account_id = session
        .get::<String>(SESSION_ACCOUNT_ID)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?;
    let Some(account_id) = account_id else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
        ));
    };
    let account = sqlx::query_as::<_, ClientStatusAccount>(
        "SELECT username FROM vpn_account WHERE account_id = ? AND status = 'active'",
    )
    .bind(account_id)
    .fetch_optional(&state.database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_unavailable"))?;
    let Some(account) = account else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
        ));
    };

    let Some(routeros) = &state.routeros else {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "routeros_unavailable",
        ));
    };
    let sessions = routeros
        .read_active_sessions()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let current = sessions.into_iter().find(|active| {
        active.name.as_deref() == Some(account.username.as_str())
            && is_openvpn_active(active.service.as_deref())
    });
    Ok(Json(ClientVpnStatusResponse {
        connected: current.is_some(),
        uptime: current.and_then(|active| active.uptime),
    }))
}

async fn client_devices(
    State(state): State<AppState>,
    session: Session,
) -> Result<Json<ClientDevicesResponse>, (StatusCode, Json<ApiError>)> {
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

    let account_id = session
        .get::<String>(SESSION_ACCOUNT_ID)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?;
    let Some(account_id) = account_id else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
        ));
    };
    let active: i64 = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM vpn_account WHERE account_id = ? AND status = 'active')",
    )
    .bind(&account_id)
    .fetch_one(&state.database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_unavailable"))?;
    if active != 1 {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
        ));
    }

    let devices = sqlx::query_as::<_, ClientDeviceSummary>(
        "SELECT id, device_name, status, created_at, revoked_at FROM vpn_device WHERE account_id = ? ORDER BY created_at DESC, id",
    )
    .bind(account_id)
    .fetch_all(&state.database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_device_unavailable"))?;
    Ok(Json(ClientDevicesResponse { devices }))
}

async fn create_vpn_user(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Json(request): Json<CreateVpnUserRequest>,
) -> Result<(StatusCode, Json<VpnUserMutationResponse>), (StatusCode, Json<ApiError>)> {
    validate_csrf(&session, &headers).await?;
    require_owner(&session).await?;
    validate_vpn_user_request(&request)?;

    let _operation = state.account_lifecycle_lock.lock().await;
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM vpn_account WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE)",
    )
    .bind(request.username.trim())
    .bind(request.email.trim())
    .fetch_one(&state.database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_unavailable"))?;
    if exists {
        return Err(api_error(StatusCode::CONFLICT, "vpn_user_exists"));
    }

    let Some(routeros) = &state.routeros else {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "routeros_unavailable",
        ));
    };
    let ovpn_servers = routeros
        .read_ovpn_servers()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    if select_ovpn_server(&ovpn_servers).is_none() {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "ovpn_server_not_ready",
        ));
    }
    let username = request.username.trim().to_owned();
    let email = request.email.trim().to_ascii_lowercase();
    let account_id = uuid::Uuid::new_v4().to_string();
    let marker = format!("vpn-portal-managed:{account_id}");
    let router_password = Zeroizing::new(request.password.to_string());
    let password_hash = hash_password(request.password)
        .await
        .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "password_hash_failed"))?;

    let reserved = sqlx::query(
        "INSERT INTO vpn_account (username,email,password_hash,routeros_id,account_id,status) VALUES (?,?,?,'pending',?,'pending')",
    )
    .bind(&username)
    .bind(&email)
    .bind(password_hash)
    .bind(&account_id)
    .execute(&state.database)
    .await;
    if let Err(error) = reserved {
        return if matches!(&error, sqlx::Error::Database(database_error) if database_error.is_unique_violation())
        {
            Err(api_error(StatusCode::CONFLICT, "vpn_user_exists"))
        } else {
            Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "vpn_user_unavailable",
            ))
        };
    }

    let existing = match routeros.read_ppp_secrets().await {
        Ok(secrets) => secrets,
        Err(()) => {
            remove_pending_account(&state.database, &account_id).await;
            return Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "routeros_unavailable",
            ));
        }
    };
    if existing.iter().any(|secret| {
        secret
            .name
            .as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case(&username))
    }) {
        remove_pending_account(&state.database, &account_id).await;
        return Err(api_error(StatusCode::CONFLICT, "vpn_user_exists"));
    }

    if routeros
        .create_ppp_secret(&username, router_password.as_str(), &marker)
        .await
        .is_err()
    {
        match cleanup_marked_secrets(routeros, &username, &marker).await {
            Ok(true) => remove_pending_account(&state.database, &account_id).await,
            _ => {
                return Err(api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "vpn_user_partial_state",
                ));
            }
        }
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "routeros_unavailable",
        ));
    }

    let verified = match routeros.read_ppp_secrets().await {
        Ok(secrets) => secrets.into_iter().find(|secret| {
            secret.name.as_deref() == Some(username.as_str())
                && secret
                    .service
                    .as_deref()
                    .is_some_and(|v| v.eq_ignore_ascii_case("ovpn"))
                && secret.comment.as_deref() == Some(marker.as_str())
                && secret.id.as_deref().is_some_and(valid_routeros_id)
        }),
        Err(()) => None,
    };
    let Some(verified) = verified else {
        match cleanup_marked_secrets(routeros, &username, &marker).await {
            Ok(true) => remove_pending_account(&state.database, &account_id).await,
            _ => {
                return Err(api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "vpn_user_partial_state",
                ));
            }
        }
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "routeros_readback_failed",
        ));
    };
    let routeros_id = verified.id.expect("verified RouterOS ID");

    let activated = sqlx::query(
        "UPDATE vpn_account SET routeros_id = ?, status = 'active', updated_at = CURRENT_TIMESTAMP WHERE account_id = ? AND status = 'pending'",
    )
    .bind(&routeros_id)
    .bind(&account_id)
    .execute(&state.database)
    .await
    .is_ok_and(|result| result.rows_affected() == 1);
    if !activated {
        match delete_and_verify_secret(routeros, &routeros_id, &username, &marker).await {
            Ok(true) => remove_pending_account(&state.database, &account_id).await,
            _ => {
                return Err(api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "vpn_user_partial_state",
                ));
            }
        }
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "vpn_user_unavailable",
        ));
    }

    Ok((
        StatusCode::CREATED,
        Json(VpnUserMutationResponse {
            username,
            status: "active",
        }),
    ))
}

async fn delete_vpn_user(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ApiError>)> {
    validate_csrf(&session, &headers).await?;
    require_owner(&session).await?;
    if !valid_vpn_username(&username) {
        return Err(api_error(StatusCode::BAD_REQUEST, "vpn_username_invalid"));
    }

    let _operation = state.account_lifecycle_lock.lock().await;
    let account = sqlx::query_as::<_, StoredVpnAccount>(
        "SELECT account_id, username, email, routeros_id, status FROM vpn_account WHERE username = ? COLLATE NOCASE",
    )
    .bind(&username)
    .fetch_optional(&state.database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_unavailable"))?
    .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "vpn_user_not_found"))?;
    if account.status != "active" && account.status != "revoking" {
        return Err(api_error(
            StatusCode::CONFLICT,
            "vpn_user_operation_in_progress",
        ));
    }
    let active_devices: i64 = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM vpn_device WHERE account_id = ? AND status <> 'revoked')",
    )
    .bind(&account.account_id)
    .fetch_one(&state.database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_device_unavailable"))?;
    if active_devices != 0 {
        return Err(api_error(StatusCode::CONFLICT, "vpn_user_devices_active"));
    }
    let Some(routeros) = &state.routeros else {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "routeros_unavailable",
        ));
    };
    let secrets = routeros
        .read_ppp_secrets()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let secret = secrets
        .iter()
        .find(|secret| secret.id.as_deref() == Some(account.routeros_id.as_str()));
    if secret.is_none() {
        if account.status != "revoking" {
            return Err(api_error(
                StatusCode::CONFLICT,
                "vpn_user_routeros_mismatch",
            ));
        }
        if secrets.iter().any(|secret| {
            secret
                .name
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case(&account.username))
        }) {
            return Err(api_error(
                StatusCode::CONFLICT,
                "vpn_user_routeros_mismatch",
            ));
        }
        let removed =
            sqlx::query("DELETE FROM vpn_account WHERE account_id = ? AND status = 'revoking'")
                .bind(&account.account_id)
                .execute(&state.database)
                .await
                .is_ok_and(|result| result.rows_affected() == 1);
        return if removed {
            Ok(StatusCode::NO_CONTENT)
        } else {
            Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "vpn_user_partial_state",
            ))
        };
    }
    let secret = secret.expect("RouterOS secret was checked above");
    let expected_marker = format!("vpn-portal-managed:{}", account.account_id);
    if secret.name.as_deref() != Some(account.username.as_str())
        || !secret
            .service
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case("ovpn"))
        || secret.comment.as_deref() != Some(expected_marker.as_str())
    {
        return Err(api_error(
            StatusCode::CONFLICT,
            "vpn_user_routeros_mismatch",
        ));
    }

    let revoking = if account.status == "revoking" {
        true
    } else {
        sqlx::query(
            "UPDATE vpn_account SET status = 'revoking', updated_at = CURRENT_TIMESTAMP WHERE account_id = ? AND status = 'active'",
        )
        .bind(&account.account_id)
        .execute(&state.database)
        .await
        .is_ok_and(|result| result.rows_affected() == 1)
    };
    if !revoking {
        return Err(api_error(
            StatusCode::CONFLICT,
            "vpn_user_operation_in_progress",
        ));
    }

    let deletion = routeros.delete_ppp_secret(&account.routeros_id).await;
    let verified_absent = match routeros.read_ppp_secrets().await {
        Ok(secrets) => !secrets.iter().any(|current| {
            current.id.as_deref() == Some(account.routeros_id.as_str())
                || current
                    .name
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case(&account.username))
        }),
        Err(()) => false,
    };
    if !verified_absent {
        if deletion.is_err() && account.status == "active" {
            let _ = sqlx::query(
                "UPDATE vpn_account SET status = 'active', updated_at = CURRENT_TIMESTAMP WHERE account_id = ? AND status = 'revoking'",
            )
            .bind(&account.account_id)
            .execute(&state.database)
            .await;
        }
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "vpn_user_delete_unverified",
        ));
    }

    let removed =
        sqlx::query("DELETE FROM vpn_account WHERE account_id = ? AND status = 'revoking'")
            .bind(&account.account_id)
            .execute(&state.database)
            .await
            .is_ok_and(|result| result.rows_affected() == 1);
    if !removed {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "vpn_user_partial_state",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn require_owner(session: &Session) -> Result<(), (StatusCode, Json<ApiError>)> {
    match session_user(session).await?.1.as_deref() {
        Some("owner") => Ok(()),
        Some(_) => Err(api_error(StatusCode::FORBIDDEN, "owner_access_required")),
        None => Err(api_error(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
        )),
    }
}

fn validate_vpn_user_request(
    request: &CreateVpnUserRequest,
) -> Result<(), (StatusCode, Json<ApiError>)> {
    if !valid_vpn_username(request.username.trim()) {
        return Err(api_error(StatusCode::BAD_REQUEST, "vpn_username_invalid"));
    }
    if !valid_email(request.email.trim()) {
        return Err(api_error(StatusCode::BAD_REQUEST, "vpn_email_invalid"));
    }
    if request.password != request.password_confirmation {
        return Err(api_error(StatusCode::BAD_REQUEST, "passwords_do_not_match"));
    }
    if request.password.len() < 12 || request.password.len() > 128 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "password_length_invalid",
        ));
    }
    if request.password.chars().any(char::is_control) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "password_length_invalid",
        ));
    }
    Ok(())
}

fn valid_vpn_username(username: &str) -> bool {
    !username.is_empty()
        && username.len() <= 64
        && username
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn valid_email(email: &str) -> bool {
    if email.len() > 254 || email.chars().any(char::is_whitespace) {
        return false;
    }
    let mut parts = email.split('@');
    let Some(local) = parts.next() else {
        return false;
    };
    let Some(domain) = parts.next() else {
        return false;
    };
    if parts.next().is_some()
        || local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-'))
        || domain.len() > 253
    {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn valid_routeros_id(id: &str) -> bool {
    id.len() > 1 && id.starts_with('*') && id[1..].bytes().all(|byte| byte.is_ascii_hexdigit())
}

async fn remove_pending_account(database: &SqlitePool, account_id: &str) {
    let _ = sqlx::query("DELETE FROM vpn_account WHERE account_id = ? AND status = 'pending'")
        .bind(account_id)
        .execute(database)
        .await;
}

async fn setup_status(
    State(state): State<AppState>,
) -> Result<Json<SetupStatus>, (StatusCode, Json<ApiError>)> {
    let owner_exists =
        sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM owner_account WHERE id = 1)")
            .fetch_one(&state.database)
            .await
            .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "setup_status_unavailable"))?;
    let token_available = state.setup_token.lock().await.is_some();
    Ok(Json(SetupStatus {
        setup_required: !owner_exists && token_available,
    }))
}

async fn setup_owner(
    State(state): State<AppState>,
    Json(request): Json<SetupRequest>,
) -> Result<(StatusCode, Json<SetupResponse>), (StatusCode, Json<ApiError>)> {
    if request.password != request.password_confirmation {
        return Err(api_error(StatusCode::BAD_REQUEST, "passwords_do_not_match"));
    }
    if request.password.len() < 12 || request.password.len() > 1024 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "password_length_invalid",
        ));
    }

    let mut setup_token = state.setup_token.lock().await;
    let Some(expected_token) = setup_token.as_ref() else {
        return Err(api_error(StatusCode::NOT_FOUND, "setup_unavailable"));
    };
    if expected_token
        .as_bytes()
        .ct_eq(request.token.as_bytes())
        .unwrap_u8()
        != 1
    {
        return Err(api_error(StatusCode::UNAUTHORIZED, "setup_token_invalid"));
    }

    let owner_exists =
        sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM owner_account WHERE id = 1)")
            .fetch_one(&state.database)
            .await
            .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "setup_unavailable"))?;
    if owner_exists {
        setup_token.take();
        return Err(api_error(StatusCode::CONFLICT, "owner_already_exists"));
    }

    let password_hash = hash_password(request.password)
        .await
        .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "password_hash_failed"))?;
    sqlx::query("INSERT INTO owner_account (id, email, password_hash) VALUES (1, ?, ?)")
        .bind(OWNER_EMAIL)
        .bind(password_hash)
        .execute(&state.database)
        .await
        .map_err(|_| api_error(StatusCode::CONFLICT, "owner_setup_not_completed"))?;

    setup_token.take();
    Ok((
        StatusCode::CREATED,
        Json(SetupResponse {
            setup_complete: true,
        }),
    ))
}

async fn csrf_token(
    session: Session,
) -> Result<Json<SessionResponse>, (StatusCode, Json<ApiError>)> {
    let csrf = ensure_csrf(&session).await?;
    let (user_id, role) = session_user(&session).await?;
    Ok(Json(SessionResponse {
        authenticated: user_id.is_some(),
        user_id,
        role,
        csrf_token: csrf,
    }))
}

async fn current_session(
    State(state): State<AppState>,
    session: Session,
) -> Result<Json<SessionResponse>, (StatusCode, Json<ApiError>)> {
    let csrf = ensure_csrf(&session).await?;
    let (user_id, role) = session_user(&session).await?;
    if role.as_deref() == Some("client") {
        let account_id = session
            .get::<String>(SESSION_ACCOUNT_ID)
            .await
            .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?;
        let active = if let Some(account_id) = account_id {
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM vpn_account WHERE account_id = ? AND status = 'active')",
            )
            .bind(account_id)
            .fetch_one(&state.database)
            .await
            .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?
        } else {
            false
        };
        if !active {
            session.remove::<String>(SESSION_USER_ID).await.ok();
            session.remove::<String>(SESSION_ROLE).await.ok();
            session.remove::<String>(SESSION_ACCOUNT_ID).await.ok();
            return Ok(Json(SessionResponse {
                authenticated: false,
                user_id: None,
                role: None,
                csrf_token: csrf,
            }));
        }
    }
    Ok(Json(SessionResponse {
        authenticated: user_id.is_some(),
        user_id,
        role,
        csrf_token: csrf,
    }))
}

fn login_rate_limit_key(identity: &str) -> String {
    let normalized = identity.trim().to_ascii_lowercase();
    let digest = Sha256::digest(normalized.as_bytes());
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    format!("vpn:login:failures:{hex}")
}

async fn count_login_attempt(redis: Option<&Pool>, key: &str) -> Result<i64, ()> {
    let Some(redis) = redis else {
        return Ok(0);
    };
    let count = redis.incr::<i64, _>(key).await.map_err(|_| ())?;
    if count == 1 {
        let _: bool = redis.expire(key, 900, None).await.map_err(|_| ())?;
    }
    Ok(count)
}

async fn clear_login_attempts(redis: Option<&Pool>, key: &str) -> Result<(), ()> {
    if let Some(redis) = redis {
        let _: i64 = redis.del(key).await.map_err(|_| ())?;
    }
    Ok(())
}

async fn create_session(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Json(request): Json<LoginRequest>,
) -> Result<Json<SessionResponse>, (StatusCode, Json<ApiError>)> {
    validate_csrf(&session, &headers).await?;
    let identity = request.identity.trim();
    if identity.is_empty() || identity.len() > 254 || request.password.len() > 1024 {
        return Err(api_error(StatusCode::BAD_REQUEST, "credentials_invalid"));
    }
    let rate_limit_key = login_rate_limit_key(identity);
    let attempts = count_login_attempt(state.redis.as_ref(), &rate_limit_key)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "sign_in_unavailable"))?;
    if attempts > 10 {
        return Err(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_attempts",
        ));
    }

    let credential = sqlx::query_as::<_, StoredCredential>(
        "SELECT CAST(id AS TEXT) AS account_id, email AS user_id, password_hash, 'owner' AS role FROM owner_account WHERE email = ? COLLATE NOCASE",
    )
    .bind(identity)
    .fetch_optional(&state.database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "sign_in_unavailable"))?
    .or(
        sqlx::query_as::<_, StoredCredential>(
            "SELECT account_id, username AS user_id, password_hash, 'client' AS role FROM vpn_account WHERE status = 'active' AND (username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE) LIMIT 1",
        )
        .bind(identity)
        .bind(identity)
        .fetch_optional(&state.database)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "sign_in_unavailable"))?,
    );

    let hash_to_check = credential.as_ref().map_or_else(
        || state.dummy_password_hash.clone(),
        |value| value.password_hash.clone(),
    );
    let password_valid = verify_password(hash_to_check, request.password).await;
    let Some(credential) = credential.filter(|_| password_valid) else {
        return Err(api_error(StatusCode::UNAUTHORIZED, "credentials_invalid"));
    };
    clear_login_attempts(state.redis.as_ref(), &rate_limit_key)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "sign_in_unavailable"))?;

    session
        .cycle_id()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?;
    session
        .insert(SESSION_USER_ID, credential.user_id.clone())
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?;
    session
        .insert(SESSION_ROLE, credential.role.clone())
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?;
    session
        .insert(SESSION_ACCOUNT_ID, credential.account_id.clone())
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?;
    let csrf = new_csrf_token();
    session
        .insert(SESSION_CSRF, csrf.clone())
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?;

    Ok(Json(SessionResponse {
        authenticated: true,
        user_id: Some(credential.user_id),
        role: Some(credential.role),
        csrf_token: csrf,
    }))
}

async fn delete_session(
    session: Session,
    headers: HeaderMap,
) -> Result<StatusCode, (StatusCode, Json<ApiError>)> {
    validate_csrf(&session, &headers).await?;
    session
        .delete()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn session_user(
    session: &Session,
) -> Result<(Option<String>, Option<String>), (StatusCode, Json<ApiError>)> {
    let user_id = session
        .get(SESSION_USER_ID)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?;
    let role = session
        .get(SESSION_ROLE)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?;
    Ok((user_id, role))
}

async fn ensure_csrf(session: &Session) -> Result<String, (StatusCode, Json<ApiError>)> {
    if let Some(token) = session
        .get::<String>(SESSION_CSRF)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?
    {
        return Ok(token);
    }
    let token = new_csrf_token();
    session
        .insert(SESSION_CSRF, token.clone())
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?;
    Ok(token)
}

async fn validate_csrf(
    session: &Session,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, Json<ApiError>)> {
    let expected = session
        .get::<String>(SESSION_CSRF)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?;
    let submitted = headers
        .get(CSRF_HEADER)
        .and_then(|value| value.to_str().ok());
    let valid = expected
        .zip(submitted)
        .is_some_and(|(expected, submitted)| {
            expected.as_bytes().ct_eq(submitted.as_bytes()).unwrap_u8() == 1
        });
    if valid {
        Ok(())
    } else {
        Err(api_error(StatusCode::FORBIDDEN, "csrf_token_invalid"))
    }
}

fn new_csrf_token() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

async fn hash_password(password: Zeroizing<String>) -> Result<String, ()> {
    task::spawn_blocking(move || {
        Argon2::default()
            .hash_password(password.as_bytes())
            .map(|hash| hash.to_string())
            .map_err(|_| ())
    })
    .await
    .map_err(|_| ())?
}

async fn verify_password(encoded_hash: String, password: Zeroizing<String>) -> bool {
    task::spawn_blocking(move || {
        let Ok(parsed_hash) = PasswordHash::new(&encoded_hash) else {
            return false;
        };
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed_hash)
            .is_ok()
    })
    .await
    .unwrap_or(false)
}

async fn build_state(
    config: &Config,
) -> Result<AppState, Box<dyn std::error::Error + Send + Sync>> {
    if let Some(parent) = config.database_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let database = SqlitePoolOptions::new()
        .max_connections(5)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("PRAGMA foreign_keys = ON")
                    .execute(&mut *connection)
                    .await?;
                sqlx::query("PRAGMA busy_timeout = 5000")
                    .execute(&mut *connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&config.database_url)
        .await?;
    sqlx::migrate!().run(&database).await?;

    let redis_config =
        RedisConfig::from_url(&config.redis_url).map_err(|_| ConfigError::InvalidRedisConfig)?;
    let redis = Pool::new(redis_config, None, None, None, 6)
        .map_err(|_| ConfigError::InvalidRedisConfig)?;
    let _redis_connection = redis.connect();
    redis
        .wait_for_connect()
        .await
        .map_err(|_| ConfigError::RedisUnavailable)?;

    let dummy_password_hash = hash_password(Zeroizing::new(DUMMY_PASSWORD.to_owned()))
        .await
        .map_err(|_| "password hashing initialization failed")?;
    let routeros = match &config.routeros {
        Some(settings) => Some(Arc::new(RouterOsClient::new(settings).await?)),
        None => None,
    };
    Ok(AppState {
        database,
        redis: Some(redis),
        routeros,
        setup_token: Arc::new(Mutex::new(config.setup_token.clone())),
        account_lifecycle_lock: Arc::new(Mutex::new(())),
        dummy_password_hash,
    })
}

impl RouterOsClient {
    async fn new(
        settings: &RouterOsSettings,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut builder = HttpClient::builder()
            .https_only(true)
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(8))
            .redirect(Policy::none());
        if let Some(path) = &settings.ca_certificate_path {
            let pem = tokio::fs::read(path)
                .await
                .map_err(|_| ConfigError::RouterOsCaCertificateInvalid)?;
            let certificate = Certificate::from_pem(&pem)
                .map_err(|_| ConfigError::RouterOsCaCertificateInvalid)?;
            builder = builder.add_root_certificate(certificate);
        }
        let http = builder
            .build()
            .map_err(|_| ConfigError::RouterOsHttpClientInvalid)?;
        Ok(Self {
            base_url: settings.base_url.clone(),
            username: settings.username.clone(),
            password: settings.password.clone(),
            http,
        })
    }

    async fn get_json<T>(&self, resource: &str, properties: &str) -> Result<T, ()>
    where
        T: for<'de> Deserialize<'de>,
    {
        const MAX_RESPONSE_BYTES: u64 = 2 * 1024 * 1024;
        let url = self.base_url.join(resource).map_err(|_| ())?;
        let response = self
            .http
            .get(url)
            .basic_auth(&self.username, Some(self.password.as_str()))
            .query(&[(".proplist", properties)])
            .header(header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| ())?;
        if !response.status().is_success()
            || response
                .content_length()
                .is_some_and(|length| length > MAX_RESPONSE_BYTES)
        {
            return Err(());
        }
        let bytes = response.bytes().await.map_err(|_| ())?;
        if bytes.len() as u64 > MAX_RESPONSE_BYTES {
            return Err(());
        }
        serde_json::from_slice(&bytes).map_err(|_| ())
    }

    async fn write_json<T: Serialize>(
        &self,
        method: Method,
        url: Url,
        body: Option<&T>,
    ) -> Result<(), ()> {
        const MAX_RESPONSE_BYTES: u64 = 64 * 1024;
        let mut request = self
            .http
            .request(method, url)
            .basic_auth(&self.username, Some(self.password.as_str()))
            .header(header::ACCEPT, "application/json");
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.map_err(|_| ())?;
        if !response.status().is_success()
            || response
                .content_length()
                .is_some_and(|length| length > MAX_RESPONSE_BYTES)
        {
            return Err(());
        }
        let bytes = response.bytes().await.map_err(|_| ())?;
        if bytes.len() as u64 > MAX_RESPONSE_BYTES {
            return Err(());
        }
        Ok(())
    }

    async fn read_ppp_secrets(&self) -> Result<Vec<RouterPppSecret>, ()> {
        self.get_json("ppp/secret", "name,service,profile,disabled,comment")
            .await
    }

    async fn read_active_sessions(&self) -> Result<Vec<RouterActiveVpnSession>, ()> {
        self.get_json("ppp/active", "name,service,uptime").await
    }

    async fn read_ovpn_servers(&self) -> Result<Vec<RouterOpenVpnServer>, ()> {
        self.get_json(
            "interface/ovpn-server/server",
            "name,disabled,protocol,port,require-client-certificate",
        )
        .await
    }

    async fn create_ppp_secret(
        &self,
        username: &str,
        password: &str,
        marker: &str,
    ) -> Result<(), ()> {
        let url = self.base_url.join("ppp/secret").map_err(|_| ())?;
        let body = RouterPppSecretCreate {
            name: username,
            password,
            service: "ovpn",
            comment: marker,
        };
        self.write_json(Method::PUT, url, Some(&body)).await
    }

    async fn delete_ppp_secret(&self, id: &str) -> Result<(), ()> {
        if !valid_routeros_id(id) {
            return Err(());
        }
        let mut url = self.base_url.join("ppp/secret").map_err(|_| ())?;
        url.path_segments_mut().map_err(|_| ())?.push(id);
        self.write_json::<serde_json::Value>(Method::DELETE, url, None)
            .await
    }

    async fn read_inventory(&self) -> Result<RouterInventoryResponse, ()> {
        let (resources, servers, sessions, users) = tokio::try_join!(
            self.get_json::<Vec<RouterResource>>(
                "system/resource",
                "board-name,architecture-name,version,uptime"
            ),
            self.get_json::<Vec<RouterOpenVpnServer>>(
                "interface/ovpn-server/server",
                "name,disabled,protocol,port,require-client-certificate"
            ),
            self.read_active_sessions(),
            self.get_json::<Vec<RouterPppSecret>>(
                "ppp/secret",
                "name,service,profile,disabled,comment"
            ),
        )?;
        map_router_inventory(resources, servers, sessions, users)
    }
}

fn select_ovpn_server(servers: &[RouterOpenVpnServer]) -> Option<&RouterOpenVpnServer> {
    let mut enabled = servers
        .iter()
        .filter(|server| server.disabled.as_deref().and_then(parse_routeros_bool) == Some(false));
    let server = enabled.next()?;
    if enabled.next().is_some()
        || servers.iter().any(|server| {
            server
                .disabled
                .as_deref()
                .and_then(parse_routeros_bool)
                .is_none()
        })
        || server
            .name
            .as_deref()
            .is_none_or(|name| name.trim().is_empty())
        || server
            .require_client_certificate
            .as_deref()
            .and_then(parse_routeros_bool)
            != Some(true)
    {
        return None;
    }
    Some(server)
}

async fn cleanup_marked_secrets(
    routeros: &RouterOsClient,
    username: &str,
    marker: &str,
) -> Result<bool, ()> {
    let secrets = routeros.read_ppp_secrets().await?;
    let owned: Vec<RouterPppSecret> = secrets
        .into_iter()
        .filter(|secret| {
            secret.name.as_deref() == Some(username) && secret.comment.as_deref() == Some(marker)
        })
        .collect();
    for secret in owned {
        let Some(id) = secret.id.as_deref().filter(|id| valid_routeros_id(id)) else {
            return Ok(false);
        };
        if !secret
            .service
            .as_deref()
            .is_some_and(|service| service.eq_ignore_ascii_case("ovpn"))
        {
            return Ok(false);
        }
        let _ = routeros.delete_ppp_secret(id).await;
    }
    let remaining = routeros.read_ppp_secrets().await?;
    Ok(!remaining.iter().any(|secret| {
        secret.name.as_deref() == Some(username) && secret.comment.as_deref() == Some(marker)
    }))
}

async fn delete_and_verify_secret(
    routeros: &RouterOsClient,
    id: &str,
    username: &str,
    marker: &str,
) -> Result<bool, ()> {
    let _ = routeros.delete_ppp_secret(id).await;
    let remaining = routeros.read_ppp_secrets().await?;
    Ok(!remaining.iter().any(|secret| {
        secret.id.as_deref() == Some(id)
            || (secret.name.as_deref() == Some(username)
                && secret.comment.as_deref() == Some(marker))
    }))
}

fn map_router_inventory(
    resources: Vec<RouterResource>,
    servers: Vec<RouterOpenVpnServer>,
    sessions: Vec<RouterActiveVpnSession>,
    users: Vec<RouterPppSecret>,
) -> Result<RouterInventoryResponse, ()> {
    let resource = resources.into_iter().next().ok_or(())?;
    let active_usernames: HashSet<String> = sessions
        .iter()
        .filter(|session| is_openvpn_active(session.service.as_deref()))
        .filter_map(|session| session.name.as_deref())
        .map(str::to_ascii_lowercase)
        .collect();
    let active_sessions: Vec<ActiveVpnSession> = sessions
        .into_iter()
        .filter(|session| is_openvpn_active(session.service.as_deref()))
        .map(|session| ActiveVpnSession {
            username: session.name,
            service: session.service,
            uptime: session.uptime,
        })
        .collect();
    Ok(RouterInventoryResponse {
        router: RouterDevice {
            model: resource.model,
            architecture: resource.architecture,
            version: resource.version,
            uptime: resource.uptime,
        },
        ovpn_servers: servers
            .into_iter()
            .map(|server| OpenVpnServer {
                name: server.name,
                enabled: server
                    .disabled
                    .as_deref()
                    .and_then(parse_routeros_bool)
                    .map(|disabled| !disabled),
                protocol: server.protocol,
                port: server.port,
                requires_client_certificate: server
                    .require_client_certificate
                    .as_deref()
                    .and_then(parse_routeros_bool),
            })
            .collect(),
        vpn_users: users
            .into_iter()
            .filter(|user| is_openvpn_secret_service(user.service.as_deref()))
            .map(|user| VpnUser {
                active: user
                    .name
                    .as_deref()
                    .is_some_and(|name| active_usernames.contains(&name.to_ascii_lowercase())),
                managed_by_portal: user
                    .comment
                    .as_deref()
                    .is_some_and(|comment| comment.starts_with("vpn-portal-managed:")),
                routeros_id: user.id,
                comment: user.comment,
                username: user.name,
                service: user.service,
                profile: user.profile,
                enabled: user
                    .disabled
                    .as_deref()
                    .and_then(parse_routeros_bool)
                    .map(|disabled| !disabled),
            })
            .collect(),
        active_sessions,
    })
}

fn is_openvpn_active(service: Option<&str>) -> bool {
    service.is_some_and(|value| value.eq_ignore_ascii_case("ovpn"))
}

fn is_openvpn_secret_service(service: Option<&str>) -> bool {
    service.is_some_and(|value| {
        value.eq_ignore_ascii_case("ovpn") || value.eq_ignore_ascii_case("any")
    })
}

fn parse_routeros_bool(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "true" | "yes" => Some(true),
        "false" | "no" => Some(false),
        _ => None,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let config = Config::from_env()?;
    let state = build_state(&config).await?;
    let session_store = RedisStore::new(
        state
            .redis
            .clone()
            .expect("Redis connection verified at startup"),
    );
    let listener = TcpListener::bind(config.listen_addr).await?;
    tracing::info!(address = %config.listen_addr, "VPN portal listening");
    axum::serve(
        listener,
        app(state, session_store).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        let _ = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install terminate signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use axum::{
        body::{Body, to_bytes},
        extract::{Path, State},
        http::{Request, StatusCode, header},
        response::{IntoResponse, Response},
        routing::{delete, get},
    };
    use serde_json::json;
    use sqlx::sqlite::SqlitePoolOptions;
    use tower::ServiceExt;
    use tower_sessions::MemoryStore;

    use super::{
        AppState, OWNER_EMAIL, RouterOsClient, app, hash_password, login_rate_limit_key,
        new_csrf_token,
    };
    use reqwest::Url;
    use std::sync::Arc;
    use tokio::{net::TcpListener, sync::Mutex, task::JoinHandle};
    use zeroize::Zeroizing;

    #[derive(Clone, Default)]
    struct MockRouterState {
        secrets: Arc<Mutex<Vec<serde_json::Value>>>,
        active_sessions: Arc<Mutex<Vec<serde_json::Value>>>,
        ovpn_servers: Arc<Mutex<Vec<serde_json::Value>>>,
        next_id: Arc<Mutex<u64>>,
        operations: Arc<Mutex<Vec<String>>>,
        fail_create_after_save: Arc<Mutex<bool>>,
    }

    async fn mock_list_secrets(State(state): State<MockRouterState>) -> impl IntoResponse {
        axum::Json(state.secrets.lock().await.clone())
    }

    async fn mock_list_active_sessions(State(state): State<MockRouterState>) -> impl IntoResponse {
        axum::Json(state.active_sessions.lock().await.clone())
    }

    async fn mock_list_ovpn_servers(State(state): State<MockRouterState>) -> impl IntoResponse {
        axum::Json(state.ovpn_servers.lock().await.clone())
    }

    async fn mock_create_secret(
        State(state): State<MockRouterState>,
        request: Request<Body>,
    ) -> Response {
        let body = to_bytes(request.into_body(), 64 * 1024).await.unwrap();
        let mut secret: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let mut next_id = state.next_id.lock().await;
        *next_id += 1;
        secret[".id"] = serde_json::Value::String(format!("*{:X}", *next_id));
        let mut secrets = state.secrets.lock().await;
        secrets.push(secret.clone());
        if *state.fail_create_after_save.lock().await {
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        } else {
            (StatusCode::CREATED, axum::Json(secret)).into_response()
        }
    }

    async fn mock_delete_secret(
        State(state): State<MockRouterState>,
        Path(id): Path<String>,
    ) -> StatusCode {
        state.operations.lock().await.push(format!("DELETE {id}"));
        let mut secrets = state.secrets.lock().await;
        let before = secrets.len();
        secrets.retain(|secret| secret[".id"].as_str() != Some(&id));
        if secrets.len() == before {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::NO_CONTENT
        }
    }

    async fn mock_unmatched(
        State(state): State<MockRouterState>,
        request: Request<Body>,
    ) -> StatusCode {
        state.operations.lock().await.push(format!(
            "UNMATCHED {} {}",
            request.method(),
            request.uri()
        ));
        StatusCode::NOT_FOUND
    }

    async fn start_mock_routeros() -> (Arc<RouterOsClient>, MockRouterState, JoinHandle<()>) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let state = MockRouterState {
            ovpn_servers: Arc::new(Mutex::new(vec![json!({
                "name": "ovpn-main",
                "disabled": "false",
                "require-client-certificate": "true"
            })])),
            ..MockRouterState::default()
        };
        let service = axum::Router::new()
            .route(
                "/rest/ppp/secret",
                get(mock_list_secrets).put(mock_create_secret),
            )
            .route(
                "/rest/interface/ovpn-server/server",
                get(mock_list_ovpn_servers),
            )
            .route("/rest/ppp/active", get(mock_list_active_sessions))
            .route("/rest/ppp/secret/{id}", delete(mock_delete_secret))
            .fallback(mock_unmatched)
            .with_state(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, service).await.unwrap();
        });
        let client = Arc::new(RouterOsClient {
            base_url: Url::parse(&format!("http://{address}/rest/")).unwrap(),
            username: "test-router-user".to_owned(),
            password: Zeroizing::new("test-router-password".to_owned()),
            http: reqwest::Client::builder()
                .https_only(false)
                .build()
                .unwrap(),
        });
        (client, state, task)
    }

    async fn authenticate(app: &axum::Router, identity: &str, password: &str) -> (String, String) {
        let initial = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/session")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let cookie = initial.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let initial_body = to_bytes(initial.into_body(), usize::MAX).await.unwrap();
        let initial_json: serde_json::Value = serde_json::from_slice(&initial_body).unwrap();
        let csrf = initial_json["csrf_token"].as_str().unwrap().to_owned();
        let login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/session")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        serde_json::json!({"identity":identity,"password":password}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login.status(), StatusCode::OK);
        let authenticated_cookie = login.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let login_body = to_bytes(login.into_body(), usize::MAX).await.unwrap();
        let login_json: serde_json::Value = serde_json::from_slice(&login_body).unwrap();
        (
            authenticated_cookie,
            login_json["csrf_token"].as_str().unwrap().to_owned(),
        )
    }

    async fn test_app(setup_token: Option<&str>) -> (axum::Router, sqlx::SqlitePool) {
        test_app_with_router(setup_token, None).await
    }

    async fn test_app_with_router(
        setup_token: Option<&str>,
        routeros: Option<Arc<RouterOsClient>>,
    ) -> (axum::Router, sqlx::SqlitePool) {
        let database = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("in-memory test database");
        sqlx::migrate!()
            .run(&database)
            .await
            .expect("test migration");
        let dummy_password_hash =
            hash_password(Zeroizing::new("test-only timing equalizer".to_owned()))
                .await
                .expect("test dummy hash");
        let state = AppState {
            database: database.clone(),
            redis: None,
            routeros,
            setup_token: Arc::new(Mutex::new(
                setup_token.map(|value| Zeroizing::new(value.to_owned())),
            )),
            account_lifecycle_lock: Arc::new(Mutex::new(())),
            dummy_password_hash,
        };
        (app(state, MemoryStore::default()), database)
    }

    #[tokio::test]
    async fn health_is_live_without_exposing_runtime_configuration() {
        let (app, _) = test_app(None).await;
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(body.as_ref(), br#"{"status":"ok"}"#);
    }

    #[tokio::test]
    async fn owner_setup_is_one_time_and_stores_only_an_argon2id_hash() {
        let (app, database) = test_app(Some("a-test-only-high-entropy-token")).await;
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "token":"a-test-only-high-entropy-token",
                            "password":"a-long-test-password",
                            "password_confirmation":"a-long-test-password"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);

        let stored_hash = sqlx::query_scalar::<_, String>(
            "SELECT password_hash FROM owner_account WHERE email = ?",
        )
        .bind(OWNER_EMAIL)
        .fetch_one(&database)
        .await
        .unwrap();
        assert!(stored_hash.starts_with("$argon2id$"));
        assert!(!stored_hash.contains("a-long-test-password"));

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "token":"a-test-only-high-entropy-token",
                            "password":"another-long-test-password",
                            "password_confirmation":"another-long-test-password"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn login_requires_a_session_csrf_token_and_rotates_cookie_on_success() {
        let (app, database) = test_app(None).await;
        let password = "a-long-test-password".to_owned();
        let hash = hash_password(Zeroizing::new(password.clone()))
            .await
            .expect("test password hash");
        sqlx::query("INSERT INTO owner_account (id,email,password_hash) VALUES (1,?,?)")
            .bind(OWNER_EMAIL)
            .bind(hash)
            .execute(&database)
            .await
            .unwrap();

        let csrf_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/session")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(csrf_response.status(), StatusCode::OK);
        let cookie = csrf_response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let csrf_body = to_bytes(csrf_response.into_body(), usize::MAX)
            .await
            .unwrap();
        let csrf_json: serde_json::Value = serde_json::from_slice(&csrf_body).unwrap();
        let csrf = csrf_json["csrf_token"].as_str().unwrap();

        let rejected = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/session")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(
                        json!({"identity":OWNER_EMAIL,"password":password}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::FORBIDDEN);

        let accepted = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/session")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", csrf)
                    .body(Body::from(
                        json!({"identity":OWNER_EMAIL,"password":password}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(accepted.status(), StatusCode::OK);
        let rotated_cookie = accepted.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        assert_ne!(rotated_cookie, cookie);
    }

    #[test]
    fn csrf_tokens_are_distinct() {
        assert_ne!(new_csrf_token(), new_csrf_token());
    }

    #[test]
    fn vpn_user_inputs_and_routeros_ids_are_narrowly_validated() {
        assert!(super::valid_vpn_username("client-01.test_name"));
        assert!(!super::valid_vpn_username("../admin"));
        assert!(!super::valid_vpn_username("client name"));
        assert!(!super::valid_vpn_username(""));
        assert!(super::valid_routeros_id("*1A"));
        assert!(!super::valid_routeros_id("../secret"));
        assert!(!super::valid_routeros_id("secret"));
        assert!(super::valid_email("client+vpn@example.test"));
        assert!(!super::valid_email("client..name@example.test"));
        assert!(!super::valid_email("client@-example.test"));
        assert!(!super::valid_email("client @example.test"));
    }

    #[test]
    fn ovpn_server_selection_requires_one_unambiguous_enabled_certificate_server() {
        let cases = [
            (json!([]), false),
            (
                json!([{"name":"disabled","disabled":"true","require-client-certificate":"true"}]),
                false,
            ),
            (
                json!([{"name":"main","disabled":"false","require-client-certificate":"true"},{"name":"old","disabled":"true","require-client-certificate":"false"}]),
                true,
            ),
            (
                json!([{"name":"main","disabled":"false","require-client-certificate":"true"},{"name":"legacy","disabled":"false","require-client-certificate":"false"}]),
                false,
            ),
            (
                json!([{"name":"main","disabled":"false","require-client-certificate":"true"},{"name":"second","disabled":"false","require-client-certificate":"true"}]),
                false,
            ),
            (
                json!([{"name":"main","require-client-certificate":"true"}]),
                false,
            ),
            (
                json!([{"disabled":"false","require-client-certificate":"true"}]),
                false,
            ),
        ];
        for (value, expected_ready) in cases {
            let servers: Vec<super::RouterOpenVpnServer> =
                serde_json::from_value(value).expect("valid RouterOS server fixture");
            assert_eq!(
                super::select_ovpn_server(&servers).is_some(),
                expected_ready
            );
        }
    }

    #[tokio::test]
    async fn owner_add_is_rejected_before_routeros_write_when_server_is_not_ready() {
        let (routeros, mock, server_task) = start_mock_routeros().await;
        *mock.ovpn_servers.lock().await = vec![
            json!({
                "name": "ovpn-main",
                "disabled": "false",
                "require-client-certificate": "true"
            }),
            json!({
                "name": "legacy-password-server",
                "disabled": "false",
                "require-client-certificate": "false"
            }),
        ];
        let (app, database) = test_app_with_router(None, Some(routeros)).await;
        let owner_password = "owner-test-password-long";
        let owner_hash = hash_password(Zeroizing::new(owner_password.to_owned()))
            .await
            .unwrap();
        sqlx::query("INSERT INTO owner_account (id,email,password_hash) VALUES (1,?,?)")
            .bind(OWNER_EMAIL)
            .bind(owner_hash)
            .execute(&database)
            .await
            .unwrap();
        let (owner_cookie, owner_csrf) = authenticate(&app, OWNER_EMAIL, owner_password).await;

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vpn-users")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, owner_cookie)
                    .header("x-csrf-token", owner_csrf)
                    .body(Body::from(
                        json!({
                            "username":"client-not-ready",
                            "email":"not-ready@example.test",
                            "password":"client-password-long",
                            "password_confirmation":"client-password-long"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "ovpn_server_not_ready");
        assert!(mock.secrets.lock().await.is_empty());
        assert!(mock.operations.lock().await.is_empty());
        let remaining_accounts: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM vpn_account WHERE username = 'client-not-ready'",
        )
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(remaining_accounts, 0);
        server_task.abort();
    }

    #[tokio::test]
    async fn owner_can_add_and_delete_a_client_and_old_sessions_stay_revoked_after_reuse() {
        let (routeros, mock_router, server_task) = start_mock_routeros().await;
        let (app, database) = test_app_with_router(None, Some(routeros.clone())).await;
        let owner_password = "owner-test-password-long";
        let owner_hash = hash_password(Zeroizing::new(owner_password.to_owned()))
            .await
            .unwrap();
        sqlx::query("INSERT INTO owner_account (id,email,password_hash) VALUES (1,?,?)")
            .bind(OWNER_EMAIL)
            .bind(owner_hash)
            .execute(&database)
            .await
            .unwrap();
        let (owner_cookie, owner_csrf) = authenticate(&app, OWNER_EMAIL, owner_password).await;

        let create = |password: &str, email: &str| {
            Request::builder()
                .method("POST")
                .uri("/api/vpn-users")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &owner_cookie)
                .header("x-csrf-token", &owner_csrf)
                .body(Body::from(
                    serde_json::json!({
                        "username":"client-one",
                        "email":email,
                        "password":password,
                        "password_confirmation":password
                    })
                    .to_string(),
                ))
                .unwrap()
        };
        let created = app
            .clone()
            .oneshot(create("client-password-long", "client@example.test"))
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::CREATED);
        let created_body = to_bytes(created.into_body(), usize::MAX).await.unwrap();
        assert!(!String::from_utf8_lossy(&created_body).contains("client-password-long"));
        let stored = sqlx::query_as::<_, (String, String, String)>(
            "SELECT account_id, routeros_id, status FROM vpn_account WHERE username = 'client-one'",
        )
        .fetch_one(&database)
        .await
        .unwrap();
        assert!(stored.0.len() > 20);
        assert_eq!(stored.1, "*1");
        assert_eq!(stored.2, "active");
        sqlx::query(
            "INSERT INTO vpn_device (id,account_id,device_name,certificate_id,certificate_fingerprint,status) VALUES ('device-one',?,'Work laptop','cert-one','sha256:test','active')",
        )
        .bind(&stored.0)
        .execute(&database)
        .await
        .unwrap();
        let (client_cookie, client_csrf) =
            authenticate(&app, "client-one", "client-password-long").await;
        let client_delete = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/vpn-users/client-one")
                    .header(header::COOKIE, &client_cookie)
                    .header("x-csrf-token", &client_csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(client_delete.status(), StatusCode::FORBIDDEN);

        let blocked_delete = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/vpn-users/client-one")
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked_delete.status(), StatusCode::CONFLICT);
        let blocked_body = to_bytes(blocked_delete.into_body(), usize::MAX)
            .await
            .unwrap();
        let blocked_json: serde_json::Value = serde_json::from_slice(&blocked_body).unwrap();
        assert_eq!(blocked_json["error"], "vpn_user_devices_active");
        assert!(mock_router.operations.lock().await.is_empty());
        let account_status: String =
            sqlx::query_scalar("SELECT status FROM vpn_account WHERE account_id = ?")
                .bind(&stored.0)
                .fetch_one(&database)
                .await
                .unwrap();
        assert_eq!(account_status, "active");

        sqlx::query("UPDATE vpn_device SET status = 'revoked' WHERE id = 'device-one'")
            .execute(&database)
            .await
            .unwrap();
        let deleted = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/vpn-users/client-one")
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let deleted_status = deleted.status();
        let deleted_body = to_bytes(deleted.into_body(), usize::MAX).await.unwrap();
        let mock_after_delete = mock_router.secrets.lock().await.clone();
        let mock_operations = mock_router.operations.lock().await.clone();
        assert_eq!(
            deleted_status,
            StatusCode::NO_CONTENT,
            "{}; mock={mock_after_delete:?}; operations={mock_operations:?}",
            String::from_utf8_lossy(&deleted_body)
        );
        assert!(mock_router.secrets.lock().await.is_empty());
        assert_eq!(mock_operations, vec!["DELETE *1"]);

        let recreated = app
            .clone()
            .oneshot(create("new-client-password-long", "client@example.test"))
            .await
            .unwrap();
        assert_eq!(recreated.status(), StatusCode::CREATED);
        let new_account_id: String =
            sqlx::query_scalar("SELECT account_id FROM vpn_account WHERE username = 'client-one'")
                .fetch_one(&database)
                .await
                .unwrap();
        assert_ne!(new_account_id, stored.0);

        let stale_session = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/session")
                    .header(header::COOKIE, client_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stale_session.status(), StatusCode::OK);
        let stale_body = to_bytes(stale_session.into_body(), usize::MAX)
            .await
            .unwrap();
        let stale_json: serde_json::Value = serde_json::from_slice(&stale_body).unwrap();
        assert_eq!(stale_json["authenticated"], false);

        let new_routeros_id: String =
            sqlx::query_scalar("SELECT routeros_id FROM vpn_account WHERE username = 'client-one'")
                .fetch_one(&database)
                .await
                .unwrap();
        sqlx::query("UPDATE vpn_account SET status = 'revoking' WHERE username = 'client-one'")
            .execute(&database)
            .await
            .unwrap();
        routeros.delete_ppp_secret(&new_routeros_id).await.unwrap();
        let recovered = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/vpn-users/client-one")
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(recovered.status(), StatusCode::NO_CONTENT);
        let remaining_accounts: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM vpn_account WHERE username = 'client-one'")
                .fetch_one(&database)
                .await
                .unwrap();
        assert_eq!(remaining_accounts, 0);
        let secrets = mock_router.secrets.lock().await;
        assert!(secrets.is_empty());
        server_task.abort();
    }

    #[tokio::test]
    async fn owner_add_compensates_when_routeros_saves_but_loses_the_create_response() {
        let (routeros, mock_router, server_task) = start_mock_routeros().await;
        *mock_router.fail_create_after_save.lock().await = true;
        let (app, database) = test_app_with_router(None, Some(routeros)).await;
        let owner_password = "owner-test-password-long";
        let owner_hash = hash_password(Zeroizing::new(owner_password.to_owned()))
            .await
            .unwrap();
        sqlx::query("INSERT INTO owner_account (id,email,password_hash) VALUES (1,?,?)")
            .bind(OWNER_EMAIL)
            .bind(owner_hash)
            .execute(&database)
            .await
            .unwrap();
        let (owner_cookie, owner_csrf) = authenticate(&app, OWNER_EMAIL, owner_password).await;
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vpn-users")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, owner_cookie)
                    .header("x-csrf-token", owner_csrf)
                    .body(Body::from(
                        serde_json::json!({
                            "username":"client-timeout",
                            "email":"timeout@example.test",
                            "password":"client-password-long",
                            "password_confirmation":"client-password-long"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(mock_router.secrets.lock().await.is_empty());
        let remaining_accounts: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM vpn_account WHERE username = 'client-timeout'",
        )
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(remaining_accounts, 0);
        server_task.abort();
    }

    #[test]
    fn login_rate_limit_keys_are_case_normalized_and_do_not_expose_identity() {
        let key = login_rate_limit_key("Owner@wanted.sx");
        assert_eq!(key, login_rate_limit_key("owner@wanted.sx"));
        assert!(!key.contains("wanted.sx"));
    }

    #[tokio::test]
    async fn client_vpn_status_is_self_only_and_rejects_owner_inventory_access() {
        let (routeros, mock, server_task) = start_mock_routeros().await;
        *mock.active_sessions.lock().await = vec![
            json!({"name":"client-one","service":"ovpn","uptime":"00:12:34"}),
            json!({"name":"client-two","service":"ovpn","uptime":"00:01:00"}),
            json!({"name":"client-one","service":"pppoe","uptime":"00:45:00"}),
        ];
        let (app, database) = test_app_with_router(None, Some(routeros)).await;
        for (username, email, account_id) in [
            ("client-one", "one@example.test", "account-one"),
            ("client-two", "two@example.test", "account-two"),
        ] {
            let password_hash = hash_password(Zeroizing::new("client-password-long".to_owned()))
                .await
                .expect("client password hash");
            sqlx::query(
                "INSERT INTO vpn_account (username,email,password_hash,routeros_id,account_id,status) VALUES (?,?,?,?,?,'active')",
            )
            .bind(username)
            .bind(email)
            .bind(password_hash)
            .bind("*1")
            .bind(account_id)
            .execute(&database)
            .await
            .unwrap();
        }

        let (client_cookie, _) = authenticate(&app, "client-one", "client-password-long").await;
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me/vpn-status")
                    .header(header::COOKIE, &client_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let status: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(status, json!({"connected":true,"uptime":"00:12:34"}));
        assert!(!String::from_utf8_lossy(&body).contains("client-two"));

        *mock.active_sessions.lock().await =
            vec![json!({"name":"client-two","service":"ovpn","uptime":"00:03:00"})];
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me/vpn-status")
                    .header(header::COOKIE, &client_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let status: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(status, json!({"connected":false,"uptime":null}));
        assert!(!String::from_utf8_lossy(&body).contains("client-two"));

        let inventory = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/routeros/inventory")
                    .header(header::COOKIE, &client_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(inventory.status(), StatusCode::FORBIDDEN);

        sqlx::query("UPDATE vpn_account SET status = 'revoking' WHERE account_id = 'account-one'")
            .execute(&database)
            .await
            .unwrap();
        let revoked_status = app
            .oneshot(
                Request::builder()
                    .uri("/api/me/vpn-status")
                    .header(header::COOKIE, client_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(revoked_status.status(), StatusCode::UNAUTHORIZED);
        server_task.abort();
    }

    #[tokio::test]
    async fn client_device_list_is_bound_to_active_session_account() {
        let (app, database) = test_app(None).await;
        for (username, email, account_id) in [
            ("client-one", "one@example.test", "account-one"),
            ("client-two", "two@example.test", "account-two"),
        ] {
            let password_hash = hash_password(Zeroizing::new("client-password-long".to_owned()))
                .await
                .expect("client password hash");
            sqlx::query(
                "INSERT INTO vpn_account (username,email,password_hash,routeros_id,account_id,status) VALUES (?,?,?,?,?,'active')",
            )
            .bind(username)
            .bind(email)
            .bind(password_hash)
            .bind("*1")
            .bind(account_id)
            .execute(&database)
            .await
            .unwrap();
        }
        for (id, account_id, name, certificate_id) in [
            (
                "device-one",
                "account-one",
                "Work laptop",
                "router-cert-one",
            ),
            ("device-two", "account-two", "Phone", "router-cert-two"),
        ] {
            sqlx::query(
                "INSERT INTO vpn_device (id,account_id,device_name,certificate_id,certificate_fingerprint,status) VALUES (?,?,?,?,'sha256:test','active')",
            )
            .bind(id)
            .bind(account_id)
            .bind(name)
            .bind(certificate_id)
            .execute(&database)
            .await
            .unwrap();
        }

        let anonymous = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me/devices")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

        let (client_one_cookie, _) = authenticate(&app, "client-one", "client-password-long").await;
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me/devices")
                    .header(header::COOKIE, &client_one_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let devices: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(devices["devices"].as_array().unwrap().len(), 1);
        assert_eq!(devices["devices"][0]["id"], "device-one");
        assert_eq!(devices["devices"][0]["device_name"], "Work laptop");
        assert_eq!(devices["devices"][0]["status"], "active");
        assert!(devices["devices"][0]["created_at"].is_string());
        assert!(devices["devices"][0]["revoked_at"].is_null());
        let body_text = String::from_utf8_lossy(&body);
        assert!(!body_text.contains("device-two"));
        assert!(!body_text.contains("router-cert-one"));
        assert!(!body_text.contains("sha256:test"));

        let owner_password_hash = hash_password(Zeroizing::new("owner-password-long".to_owned()))
            .await
            .expect("owner password hash");
        sqlx::query("INSERT INTO owner_account (id,email,password_hash) VALUES (1,?,?)")
            .bind("owner@example.test")
            .bind(owner_password_hash)
            .execute(&database)
            .await
            .unwrap();
        let (owner_cookie, _) =
            authenticate(&app, "owner@example.test", "owner-password-long").await;
        let owner_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me/devices")
                    .header(header::COOKIE, owner_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(owner_response.status(), StatusCode::FORBIDDEN);

        let (client_two_cookie, _) = authenticate(&app, "client-two", "client-password-long").await;
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me/devices")
                    .header(header::COOKIE, &client_two_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let devices: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(devices["devices"][0]["id"], "device-two");
        assert!(!String::from_utf8_lossy(&body).contains("device-one"));

        sqlx::query("UPDATE vpn_account SET status = 'revoking' WHERE account_id = 'account-one'")
            .execute(&database)
            .await
            .unwrap();
        let revoked = app
            .oneshot(
                Request::builder()
                    .uri("/api/me/devices")
                    .header(header::COOKIE, client_one_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn routeros_url_requires_https_without_embedded_secrets_or_extra_paths() {
        assert!(super::parse_routeros_url("http://router.lan").is_none());
        assert!(super::parse_routeros_url("https://user:password@router.lan").is_none());
        assert!(super::parse_routeros_url("https://router.lan/rest/ppp/secret").is_none());
        assert!(super::parse_routeros_url("https://router.lan/rest?user=admin").is_none());
        assert_eq!(
            super::parse_routeros_url("https://router.lan")
                .unwrap()
                .as_str(),
            "https://router.lan/rest/"
        );
    }

    #[tokio::test]
    async fn routeros_inventory_requires_owner_and_hides_unconfigured_state() {
        let (app, database) = test_app(None).await;
        let unauthenticated = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/routeros/inventory")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

        let password = "a-long-client-password".to_owned();
        let hash = hash_password(Zeroizing::new(password.clone()))
            .await
            .expect("client password hash");
        sqlx::query(
            "INSERT INTO vpn_account (username,email,password_hash,routeros_id) VALUES (?,?,?,?)",
        )
        .bind("client-one")
        .bind("client@example.test")
        .bind(hash)
        .bind("*1")
        .execute(&database)
        .await
        .unwrap();

        let csrf_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/session")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let cookie = csrf_response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let csrf_bytes = to_bytes(csrf_response.into_body(), usize::MAX)
            .await
            .unwrap();
        let csrf_json: serde_json::Value = serde_json::from_slice(&csrf_bytes).unwrap();
        let csrf = csrf_json["csrf_token"].as_str().unwrap();

        let login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/session")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", csrf)
                    .body(Body::from(
                        json!({"identity":"client-one","password":password}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login.status(), StatusCode::OK);
        let authenticated_cookie = login.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let inventory = app
            .oneshot(
                Request::builder()
                    .uri("/api/routeros/inventory")
                    .header(header::COOKIE, authenticated_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(inventory.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn routeros_inventory_projects_only_allowlisted_fields() {
        let resources = serde_json::from_value(json!([{
            "board-name": "RB5009UPr+S+",
            "architecture-name": "arm64",
            "version": "7.25.3",
            "uptime": "1d2h",
            "serial-number": "must-not-be-returned"
        }]))
        .unwrap();
        let servers = serde_json::from_value(json!([{
            "name": "ovpn-main",
            "disabled": "false",
            "protocol": "tcp",
            "port": "1194",
            "require-client-certificate": "true",
            "private-key": "must-not-be-returned"
        }]))
        .unwrap();
        let sessions = serde_json::from_value(json!([{
            "name": "client-one",
            "service": "ovpn",
            "uptime": "00:12:34",
            "caller-id": "203.0.113.7",
            "password": "must-not-be-returned"
        }, {
            "name": "pppoe-one",
            "service": "pppoe",
            "uptime": "00:01:00"
        }]))
        .unwrap();
        let users = serde_json::from_value(json!([{
            "name": "client-one",
            "service": "ovpn",
            "profile": "vpn-default",
            "disabled": "false",
            "comment": "vpn-portal-managed:client-one",
            "password": "must-not-be-returned"
        }, {
            "name": "pppoe-one",
            "service": "pppoe",
            "password": "must-not-be-returned"
        }]))
        .unwrap();

        let output = super::map_router_inventory(resources, servers, sessions, users).unwrap();
        let output = serde_json::to_string(&output).unwrap();
        assert!(output.contains("RB5009UPr+S+"));
        assert!(output.contains("\"enabled\":true"));
        assert!(output.contains("\"requires_client_certificate\":true"));
        assert!(output.contains("client-one"));
        assert!(output.contains("\"managed_by_portal\":true"));
        assert!(output.contains("\"active\":true"));
        assert!(!output.contains("must-not-be-returned"));
        assert!(!output.contains("203.0.113.7"));
        assert!(!output.contains("password"));
        assert!(!output.contains("caller-id"));
        assert!(!output.contains("pppoe-one"));
    }

    #[tokio::test]
    async fn api_rejects_oversized_request_bodies() {
        let (app, _) = test_app(None).await;
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/session")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(vec![b'x'; 16 * 1024 + 1]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }
}
