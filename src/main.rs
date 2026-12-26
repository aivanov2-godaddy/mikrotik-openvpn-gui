use std::{
    collections::{HashMap, HashSet},
    env,
    fmt::Write as FmtWrite,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::{
    Json, Router,
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post, put},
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
    fred::prelude::{
        Config as RedisConfig, ConnectionConfig, PerformanceConfig, Pool, ReconnectPolicy,
    },
};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};
use zeroize::Zeroizing;

mod access_policies;
mod account_expiry;
mod admin_roles;
mod audit_history;
mod bulk_users;
mod client_onboarding;
mod connection_history;
mod custom_brand;
pub mod device_http;
pub mod device_lifecycle;
pub mod device_profile;
mod health_diagnostics;
mod management_api;
mod owner_security;
mod process_security;
#[cfg_attr(not(test), allow(dead_code))]
// The pure profile builder is covered before RouterOS export is wired.
pub mod profile;
pub mod profile_vault;
pub mod routeros_device;
pub mod routeros_setup;
mod telegram_notifications;
mod usage;
mod user_groups;

#[cfg(test)]
const TEST_OWNER_EMAIL: &str = "owner@example.test";
const SESSION_USER_ID: &str = "user_id";
const SESSION_ACCOUNT_ID: &str = "account_id";
const SESSION_CREDENTIAL_STAMP: &str = "credential_stamp";
const SESSION_ROLE: &str = "role";
const SESSION_CSRF: &str = "csrf_token";
const CSRF_HEADER: &str = "x-csrf-token";
const DUMMY_PASSWORD: &str = "vpn-portal-timing-equalizer";
const LOGIN_IDENTITY_ATTEMPT_LIMIT: i64 = 10;
const LOGIN_SOURCE_ATTEMPT_LIMIT: i64 = 100;
const LOGIN_ATTEMPT_TTL_SECONDS: i64 = 900;

#[derive(Clone)]
struct AppState {
    database: SqlitePool,
    redis: Option<Pool>,
    routeros: Option<Arc<RouterOsClient>>,
    owner_email: String,
    owner_security: Option<Arc<owner_security::SecurityConfig>>,
    openvpn_public_host: String,
    profile_vault: Option<Arc<profile_vault::ProfileVault>>,
    device_backend: Option<Arc<dyn device_http::DeviceLifecycleBackend>>,
    openvpn_setup: Option<routeros_setup::Settings>,
    setup_token: Arc<Mutex<Option<Zeroizing<String>>>>,
    account_lifecycle_lock: Arc<Mutex<()>>,
    routeros_setup_lock: Arc<Mutex<()>>,
    readiness: Arc<Mutex<Option<(Instant, ReadinessResponse)>>>,
    telegram: Arc<telegram_notifications::Notifications>,
    api_access: Arc<management_api::ApiAccess>,
    dummy_password_hash: String,
}

#[derive(Clone)]
struct Config {
    listen_addr: SocketAddr,
    tls: Option<TlsSettings>,
    database_url: String,
    database_path: PathBuf,
    redis_url: Zeroizing<String>,
    owner_email: String,
    owner_security: Option<Arc<owner_security::SecurityConfig>>,
    openvpn_public_host: String,
    setup_token: Option<Zeroizing<String>>,
    routeros: Option<RouterOsSettings>,
    profile_encryption_key_file: Option<PathBuf>,
    device_lifecycle_enabled: bool,
    openvpn_setup: Option<routeros_setup::Settings>,
}

#[derive(Clone)]
struct TlsSettings {
    certificate_path: PathBuf,
    private_key_path: PathBuf,
}

#[derive(Clone)]
struct RouterOsSettings {
    base_url: Url,
    username: String,
    password: Zeroizing<String>,
    ca_certificate_path: Option<PathBuf>,
    connect_address: Option<IpAddr>,
    wan_interface: Option<String>,
}

struct RouterOsClient {
    base_url: Url,
    username: String,
    password: Zeroizing<String>,
    http: HttpClient,
    wan_interface: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RouterReadError {
    Transport,
    Unauthorized,
    Forbidden,
    RateLimited,
    Server,
    UnexpectedStatus,
    InvalidResponse,
}

impl RouterReadError {
    fn from_status(status: StatusCode) -> Self {
        match status {
            StatusCode::UNAUTHORIZED => Self::Unauthorized,
            StatusCode::FORBIDDEN => Self::Forbidden,
            StatusCode::TOO_MANY_REQUESTS => Self::RateLimited,
            status if status.is_server_error() => Self::Server,
            _ => Self::UnexpectedStatus,
        }
    }

    fn retryable(self) -> bool {
        matches!(self, Self::Transport | Self::Server)
    }
}

#[derive(Debug, Error)]
enum ConfigError {
    #[error("LISTEN_ADDR must be a valid socket address")]
    InvalidListenAddress,
    #[error("DATABASE_URL must be a persistent sqlite:// URL")]
    InvalidDatabaseUrl,
    #[error("REDIS_URL must use redis:// or rediss://")]
    InvalidRedisUrl,
    #[error("OWNER_EMAIL must be a valid email address")]
    OwnerEmailInvalid,
    #[error(
        "OWNER_WEBAUTHN_ORIGIN and OWNER_WEBAUTHN_RP_ID must form the same HTTPS origin/domain"
    )]
    OwnerSecurityConfigurationInvalid,
    #[error("OPENVPN_PUBLIC_HOST must be a valid public hostname")]
    OpenVpnPublicHostInvalid,
    #[error("Redis configuration is invalid")]
    InvalidRedisConfig,
    #[error("Redis session storage is unavailable")]
    RedisUnavailable,
    #[error("OWNER_SETUP_TOKEN must contain at least 32 characters")]
    SetupTokenTooShort,
    #[error(
        "ROUTEROS_URL, ROUTEROS_USERNAME, and one RouterOS password source must be set together"
    )]
    RouterOsConfigurationIncomplete,
    #[error("A configured secret file must contain a readable, non-empty UTF-8 value")]
    SecretFileInvalid,
    #[error("ROUTEROS_URL must be an HTTPS origin or /rest URL without embedded credentials")]
    RouterOsUrlInvalid,
    #[error("ROUTEROS_CONNECT_ADDRESS must be an IP address")]
    RouterOsConnectAddressInvalid,
    #[error(
        "ROUTEROS_WAN_INTERFACE must be an interface name up to 255 bytes without control characters"
    )]
    RouterOsWanInterfaceInvalid,
    #[error("ROUTEROS_CA_CERT could not be loaded as a PEM certificate")]
    RouterOsCaCertificateInvalid,
    #[error("RouterOS HTTPS client could not be initialized")]
    RouterOsHttpClientInvalid,
    #[error("TLS_CERT_FILE and TLS_KEY_FILE must be set together")]
    TlsConfigurationIncomplete,
    #[error("TLS certificate chain and private key could not be loaded")]
    TlsConfigurationInvalid,
    #[error("PROFILE_ENCRYPTION_KEY_FILE must refer to a readable 32-byte secret")]
    ProfileEncryptionKeyInvalid,
    #[error("ROUTEROS_DEVICE_LIFECYCLE_ENABLED must be true or false")]
    DeviceLifecycleFlagInvalid,
    #[error("ROUTEROS_DEVICE_LIFECYCLE_ENABLED requires RouterOS configuration")]
    DeviceLifecycleRequiresRouterOs,
    #[error("OPENVPN_SETUP_* settings must form a valid, complete OpenVPN setup")]
    OpenVpnSetupConfigurationInvalid,
}

impl Config {
    fn from_env() -> Result<Self, ConfigError> {
        let listen_addr = env::var("LISTEN_ADDR")
            .unwrap_or_else(|_| "0.0.0.0:8080".to_owned())
            .parse()
            .map_err(|_| ConfigError::InvalidListenAddress)?;

        let tls = tls_settings(optional_env("TLS_CERT_FILE"), optional_env("TLS_KEY_FILE"))?;

        let database_url = env::var("DATABASE_URL")
            .unwrap_or_else(|_| "sqlite://data/portal.sqlite?mode=rwc".to_owned());
        let database_path =
            database_file_path(&database_url).ok_or(ConfigError::InvalidDatabaseUrl)?;

        let redis_url_env = optional_env("REDIS_URL");
        let redis_url_file = optional_env("REDIS_URL_FILE");
        if redis_url_env.is_some() && redis_url_file.is_some() {
            return Err(ConfigError::InvalidRedisUrl);
        }
        let redis_url = match redis_url_file {
            Some(path) => read_secret_file(PathBuf::from(path).as_path())
                .map_err(|_| ConfigError::InvalidRedisUrl)?,
            None => redis_url_env
                .map(Zeroizing::new)
                .ok_or(ConfigError::InvalidRedisUrl)?,
        };
        if !(redis_url.starts_with("redis://") || redis_url.starts_with("rediss://")) {
            return Err(ConfigError::InvalidRedisUrl);
        }

        let owner_email = env::var("OWNER_EMAIL")
            .ok()
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| valid_email(value))
            .ok_or(ConfigError::OwnerEmailInvalid)?;

        let openvpn_public_host = env::var("OPENVPN_PUBLIC_HOST")
            .ok()
            .and_then(|value| parse_openvpn_public_host(&value))
            .ok_or(ConfigError::OpenVpnPublicHostInvalid)?;

        let setup_token_env = optional_env("OWNER_SETUP_TOKEN");
        let setup_token_file = optional_env("OWNER_SETUP_TOKEN_FILE");
        if setup_token_env.is_some() && setup_token_file.is_some() {
            return Err(ConfigError::SetupTokenTooShort);
        }
        let setup_token = match setup_token_file {
            Some(path) => Some(
                read_secret_file(PathBuf::from(path).as_path())
                    .map_err(|_| ConfigError::SetupTokenTooShort)?,
            ),
            None => setup_token_env.map(Zeroizing::new),
        };
        if setup_token.as_ref().is_some_and(|value| value.len() < 32) {
            return Err(ConfigError::SetupTokenTooShort);
        }

        let routeros_url = optional_env("ROUTEROS_URL");
        let routeros_username = optional_env("ROUTEROS_USERNAME");
        let routeros_password_env = env::var("ROUTEROS_PASSWORD")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(Zeroizing::new);
        let routeros_password_file = optional_env("ROUTEROS_PASSWORD_FILE");
        if routeros_password_env.is_some() && routeros_password_file.is_some() {
            return Err(ConfigError::RouterOsConfigurationIncomplete);
        }
        let routeros_password = match routeros_password_file {
            Some(path) => Some(read_secret_file(PathBuf::from(path).as_path())?),
            None => routeros_password_env,
        };
        let ca_certificate_path = optional_env("ROUTEROS_CA_CERT").map(PathBuf::from);
        let connect_address = optional_env("ROUTEROS_CONNECT_ADDRESS")
            .map(|value| {
                parse_routeros_connect_address(&value)
                    .ok_or(ConfigError::RouterOsConnectAddressInvalid)
            })
            .transpose()?;
        let wan_interface =
            parse_wan_interface(env::var("ROUTEROS_WAN_INTERFACE").ok().as_deref())?;
        let profile_encryption_key_file =
            optional_env("PROFILE_ENCRYPTION_KEY_FILE").map(PathBuf::from);
        let device_lifecycle_enabled =
            parse_optional_env_bool(optional_env("ROUTEROS_DEVICE_LIFECYCLE_ENABLED").as_deref())
                .ok_or(ConfigError::DeviceLifecycleFlagInvalid)?;
        let routeros = match (routeros_url, routeros_username, routeros_password) {
            (None, None, None)
                if ca_certificate_path.is_none()
                    && connect_address.is_none()
                    && wan_interface.is_none() =>
            {
                None
            }
            (Some(url), Some(username), Some(password)) => Some(RouterOsSettings {
                base_url: parse_routeros_url(&url).ok_or(ConfigError::RouterOsUrlInvalid)?,
                username,
                password,
                ca_certificate_path,
                connect_address,
                wan_interface,
            }),
            _ => return Err(ConfigError::RouterOsConfigurationIncomplete),
        };
        if device_lifecycle_enabled && routeros.is_none() {
            return Err(ConfigError::DeviceLifecycleRequiresRouterOs);
        }
        let openvpn_setup_enabled =
            parse_optional_env_bool(optional_env("OPENVPN_SETUP_ENABLED").as_deref())
                .ok_or(ConfigError::OpenVpnSetupConfigurationInvalid)?;
        let openvpn_setup = if openvpn_setup_enabled {
            let required =
                |key: &str| optional_env(key).ok_or(ConfigError::OpenVpnSetupConfigurationInvalid);
            let port = optional_env("OPENVPN_SETUP_PORT")
                .unwrap_or_else(|| "1194".to_owned())
                .parse::<u16>()
                .map_err(|_| ConfigError::OpenVpnSetupConfigurationInvalid)?;
            Some(
                routeros_setup::Settings::new(routeros_setup::SettingsInput {
                    port,
                    protocol: optional_env("OPENVPN_SETUP_PROTOCOL")
                        .as_deref()
                        .unwrap_or("tcp"),
                    certificate: &required("OPENVPN_SETUP_CERTIFICATE")?,
                    tunnel_network: &required("OPENVPN_SETUP_TUNNEL_NETWORK")?,
                    local_address: &required("OPENVPN_SETUP_LOCAL_ADDRESS")?,
                    pool_start: &required("OPENVPN_SETUP_POOL_START")?,
                    pool_end: &required("OPENVPN_SETUP_POOL_END")?,
                    push_routes: &optional_env("OPENVPN_SETUP_PUSH_ROUTES").unwrap_or_default(),
                })
                .map_err(|_| ConfigError::OpenVpnSetupConfigurationInvalid)?,
            )
        } else {
            None
        };
        if openvpn_setup.is_some() && routeros.is_none() {
            return Err(ConfigError::DeviceLifecycleRequiresRouterOs);
        }

        let owner_security = owner_security::SecurityConfig::from_env()
            .map_err(|_| ConfigError::OwnerSecurityConfigurationInvalid)?;
        Ok(Self {
            listen_addr,
            tls,
            database_url,
            database_path,
            redis_url,
            owner_email,
            owner_security,
            openvpn_public_host,
            setup_token,
            routeros,
            profile_encryption_key_file,
            device_lifecycle_enabled,
            openvpn_setup,
        })
    }
}

fn parse_openvpn_public_host(value: &str) -> Option<String> {
    let host = value.trim();
    profile::valid_remote_address(host).then(|| host.to_ascii_lowercase())
}

fn tls_settings(
    certificate_path: Option<String>,
    private_key_path: Option<String>,
) -> Result<Option<TlsSettings>, ConfigError> {
    match (certificate_path, private_key_path) {
        (None, None) => Ok(None),
        (Some(certificate_path), Some(private_key_path)) => Ok(Some(TlsSettings {
            certificate_path: PathBuf::from(certificate_path),
            private_key_path: PathBuf::from(private_key_path),
        })),
        _ => Err(ConfigError::TlsConfigurationIncomplete),
    }
}

fn optional_env(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn read_secret_file(path: &std::path::Path) -> Result<Zeroizing<String>, ConfigError> {
    let mut contents =
        Zeroizing::new(std::fs::read(path).map_err(|_| ConfigError::SecretFileInvalid)?);
    if contents.ends_with(b"\r\n") {
        let length = contents.len();
        contents.truncate(length - 2);
    } else if contents.ends_with(b"\n") {
        let length = contents.len();
        contents.truncate(length - 1);
    }
    let value = std::str::from_utf8(&contents).map_err(|_| ConfigError::SecretFileInvalid)?;
    if value.is_empty() || value.contains('\0') || value.contains('\n') || value.contains('\r') {
        return Err(ConfigError::SecretFileInvalid);
    }
    Ok(Zeroizing::new(value.to_owned()))
}

fn parse_wan_interface(value: Option<&str>) -> Result<Option<String>, ConfigError> {
    match value {
        None => Ok(None),
        Some(value) if value.len() > 255 || value.chars().any(char::is_control) => {
            Err(ConfigError::RouterOsWanInterfaceInvalid)
        }
        Some(value) if value.trim().is_empty() => Ok(None),
        Some(value) => {
            // Interface names are exact identifiers; retain spaces and symbols.
            Ok(Some(value.to_owned()))
        }
    }
}

fn parse_optional_env_bool(value: Option<&str>) -> Option<bool> {
    match value.map(str::to_ascii_lowercase).as_deref() {
        None | Some("false") | Some("no") | Some("0") => Some(false),
        Some("true") | Some("yes") | Some("1") => Some(true),
        Some(_) => None,
    }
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

fn parse_routeros_connect_address(value: &str) -> Option<IpAddr> {
    value.trim().parse().ok()
}

fn database_file_path(url: &str) -> Option<PathBuf> {
    let raw = url.strip_prefix("sqlite://")?;
    if raw.split('?').next()?.is_empty() {
        return None;
    }
    let options = url.parse::<sqlx::sqlite::SqliteConnectOptions>().ok()?;
    let path = options.get_filename();
    if path.as_os_str().is_empty()
        || path == std::path::Path::new(":memory:")
        || path.to_str()?.to_ascii_lowercase().starts_with("file:")
        || raw.starts_with(":memory:")
    {
        return None;
    }
    if let Some((_, query)) = url.split_once('?') {
        let mut parsed = Url::parse("https://configuration.invalid/").ok()?;
        parsed.set_query(Some(query));
        if parsed
            .query_pairs()
            .any(|(key, value)| key == "vfs" || (key == "mode" && value == "memory"))
        {
            return None;
        }
    }
    // Use SQLx's decoded filename, not the raw URL, so permission checks and
    // directory creation target the file the pool will actually open.
    Some(path.to_path_buf())
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
}

#[derive(Clone, Serialize)]
struct ReadinessResponse {
    status: &'static str,
    database: &'static str,
    sessions: &'static str,
    routeros_configured: bool,
    routeros_connected: bool,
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

#[derive(Deserialize)]
struct ChangeVpnUserPasswordRequest {
    #[serde(default)]
    disconnect_sessions: bool,
    password: Zeroizing<String>,
    password_confirmation: Zeroizing<String>,
}

#[derive(Deserialize)]
struct EditVpnUserProfileRequest {
    profile: String,
}

#[derive(Deserialize)]
struct SetVpnUserStateRequest {
    #[serde(default)]
    disconnect_sessions: bool,
    enabled: bool,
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
    expires_at: Option<i64>,
    account_id: String,
    username: String,
    routeros_id: String,
}

#[derive(Serialize)]
struct RouterInventoryResponse {
    router: RouterDevice,
    ovpn_servers: Vec<OpenVpnServer>,
    certificate_revocation: CertificateRevocationStatus,
    available_profiles: Option<Vec<String>>,
    vpn_users: Vec<VpnUser>,
    active_sessions: Vec<ActiveVpnSession>,
}

#[derive(Serialize, FromRow)]
struct AuditEvent {
    id: i64,
    actor: String,
    actor_role: String,
    action: String,
    target: Option<String>,
    outcome: String,
    metadata: Option<String>,
    created_at: String,
}

#[derive(Deserialize, Clone)]
struct AuditHistoryQuery {
    limit: Option<u16>,
    before: Option<i64>,
    action: Option<String>,
    outcome: Option<String>,
    username: Option<String>,
    from: Option<String>,
    until: Option<String>,
}

#[derive(Serialize)]
struct AuditHistoryResponse {
    events: Vec<AuditEvent>,
    next_before: Option<i64>,
}

#[derive(Serialize)]
struct CertificateRevocationStatus {
    crl_use: Option<bool>,
    crl_download: Option<bool>,
    crl_http_enabled: Option<bool>,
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

#[derive(Serialize)]
struct OwnerVpnUserDevicesResponse {
    username: String,
    devices: Vec<ClientDeviceSummary>,
    issuance_available: bool,
    revocation_available: bool,
}

#[derive(Deserialize)]
struct CreateVpnDeviceRequest {
    device_name: String,
}

#[derive(Serialize)]
struct VpnDeviceMutationResponse {
    id: String,
    device_name: String,
    status: &'static str,
    profile_available: bool,
}

#[derive(FromRow)]
struct StoredVpnDevice {
    id: String,
    account_id: String,
    device_name: String,
    certificate_id: Option<String>,
    certificate_fingerprint: Option<String>,
    status: String,
    operation_id: Option<String>,
}

#[derive(FromRow, Serialize)]
struct ClientDeviceSummary {
    id: String,
    device_name: String,
    status: String,
    created_at: String,
    revoked_at: Option<String>,
    profile_available: bool,
}

#[derive(Serialize)]
struct RouterDevice {
    model: Option<String>,
    architecture: Option<String>,
    version: Option<String>,
    uptime: Option<String>,
    cpu_usage_percent: Option<u8>,
    memory_used_bytes: Option<u64>,
    memory_total_bytes: Option<u64>,
    // Decimal strings preserve all 64 bits for browser formatting.
    wan_tx_bytes: Option<String>,
    wan_rx_bytes: Option<String>,
}

#[derive(Deserialize)]
struct RouterInterfaceCounters {
    name: Option<String>,
    #[serde(rename = "tx-byte")]
    tx_bytes: Option<String>,
    #[serde(rename = "rx-byte")]
    rx_bytes: Option<String>,
}

#[derive(Deserialize)]
struct RouterOpenVpnInterface {
    name: Option<String>,
    user: Option<String>,
    running: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct WanByteCounters {
    tx_bytes: Option<u64>,
    rx_bytes: Option<u64>,
}

#[derive(Serialize)]
struct OpenVpnServer {
    name: Option<String>,
    enabled: Option<bool>,
    protocol: Option<String>,
    port: Option<String>,
    mode: Option<String>,
    tls_version: Option<String>,
    auth: Option<String>,
    cipher: Option<String>,
    certificate: Option<String>,
    default_profile: Option<String>,
    requires_client_certificate: Option<bool>,
    portal_ready: bool,
}

#[derive(Serialize)]
struct ActiveVpnSession {
    username: Option<String>,
    service: Option<String>,
    uptime: Option<String>,
    address: Option<String>,
    caller_id: Option<String>,
    encoding: Option<String>,
    upload_bytes: Option<String>,
    download_bytes: Option<String>,
}

#[derive(Serialize)]
struct VpnUser {
    expires_at: Option<i64>,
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
    #[serde(rename = "cpu-load")]
    cpu_load: Option<String>,
    #[serde(rename = "free-memory")]
    free_memory: Option<String>,
    #[serde(rename = "total-memory")]
    total_memory: Option<String>,
}

#[derive(Deserialize, Serialize, Clone)]
struct RouterOpenVpnServer {
    #[serde(rename = ".id")]
    id: Option<String>,
    name: Option<String>,
    disabled: Option<String>,
    protocol: Option<String>,
    port: Option<String>,
    mode: Option<String>,
    #[serde(rename = "tls-version")]
    tls_version: Option<String>,
    auth: Option<String>,
    cipher: Option<String>,
    certificate: Option<String>,
    #[serde(rename = "default-profile")]
    default_profile: Option<String>,
    #[serde(rename = "require-client-certificate")]
    require_client_certificate: Option<String>,
    #[serde(rename = "push-routes")]
    push_routes: Option<String>,
    comment: Option<String>,
}

#[derive(Deserialize, Serialize, Clone)]
struct RouterIpPool {
    #[serde(rename = ".id")]
    id: Option<String>,
    name: Option<String>,
    ranges: Option<String>,
}

#[derive(Deserialize, Serialize, Clone)]
struct RouterPppProfile {
    #[serde(rename = ".id")]
    id: Option<String>,
    name: Option<String>,
    #[serde(rename = "local-address")]
    local_address: Option<String>,
    #[serde(rename = "remote-address")]
    remote_address: Option<String>,
    comment: Option<String>,
}

#[derive(Deserialize, Serialize, Clone)]
struct RouterIpAddress {
    address: Option<String>,
    disabled: Option<String>,
    dynamic: Option<String>,
}

#[derive(Deserialize, Serialize, Clone)]
struct RouterIpRoute {
    #[serde(rename = "dst-address")]
    destination: Option<String>,
    disabled: Option<String>,
    active: Option<String>,
    blackhole: Option<String>,
}

#[derive(Serialize, Clone)]
struct OpenVpnSetupSnapshot {
    pools: Vec<RouterIpPool>,
    profiles: Vec<RouterPppProfile>,
    servers: Vec<RouterOpenVpnServer>,
    addresses: Vec<RouterIpAddress>,
    routes: Vec<RouterIpRoute>,
    active_sessions: usize,
}

#[derive(Serialize)]
struct OpenVpnSetupPlanResponse {
    configured: bool,
    backend_ready: bool,
    applicable: bool,
    plan_id: Option<String>,
    actions: Vec<String>,
    conflicts: Vec<String>,
    notes: Vec<String>,
}

#[derive(Deserialize)]
struct OpenVpnSetupApplyRequest {
    plan_id: String,
}

#[derive(Serialize)]
struct OpenVpnSetupApplyResponse {
    backend_ready: bool,
    applied: bool,
}

#[derive(Deserialize)]
struct RouterCertificateSettings {
    #[serde(rename = "crl-use")]
    crl_use: Option<String>,
    #[serde(rename = "crl-download")]
    crl_download: Option<String>,
}

#[derive(Deserialize)]
struct RouterActiveVpnSession {
    #[serde(rename = ".id")]
    id: Option<String>,
    name: Option<String>,
    service: Option<String>,
    uptime: Option<String>,
    address: Option<String>,
    #[serde(rename = "caller-id")]
    caller_id: Option<String>,
    encoding: Option<String>,
    bytes: Option<String>,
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

// Deliberately neither Debug nor Serialize: this record is only used for an
// explicitly requested, self-scoped credential export.
#[derive(Deserialize)]
struct RouterPppCredential {
    #[serde(flatten)]
    secret: RouterPppSecret,
    password: Option<Zeroizing<String>>,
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
        .merge(operational_routes())
        .merge(custom_brand::routes())
        .merge(owner_security::routes())
        .merge(admin_roles::routes())
        .merge(management_api::owner_routes())
        .fallback_service(ServeDir::new("static").append_index_html_on_directories(true))
        .layer(axum::middleware::from_fn_with_state(state.clone(), owner_security::gate))
        .with_state(state.clone())
        .layer(session_layer)
        .merge(management_api::versioned_routes(state))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(TraceLayer::new_for_http().make_span_with(process_security::request_span))
        .layer(axum::middleware::map_response(|mut response: Response| async move {
            let headers = response.headers_mut();
            headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
            headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
            headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("strict-origin-when-cross-origin"));
            if !headers.contains_key(header::CACHE_CONTROL) {
                headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            }
            headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(
                "default-src 'self'; base-uri 'none'; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; form-action 'self'; object-src 'none'; script-src 'self'; style-src 'self'",
            ));
            response
        }))
}

fn operational_routes() -> Router<AppState> {
    Router::new()
        .route("/api/routeros/inventory", get(routeros_inventory))
        .route("/api/audit-history", get(audit_history))
        .route("/api/audit-history/export.csv", get(audit_history::export))
        .route("/api/usage", get(usage::history))
        .route("/api/connection-history", get(connection_history::history))
        .route(
            "/api/access-policies",
            get(access_policies::list).post(access_policies::create),
        )
        .route(
            "/api/access-policies/{id}",
            put(access_policies::update).delete(access_policies::remove),
        )
        .route(
            "/api/routeros/openvpn/setup",
            get(openvpn_setup_status).post(openvpn_setup_preview),
        )
        .route(
            "/api/routeros/openvpn/setup/apply",
            post(openvpn_setup_apply),
        )
        .route("/api/me/vpn-status", get(client_vpn_status))
        .route("/api/me/onboarding", get(client_onboarding::metadata))
        .route(
            "/api/me/profile",
            get(download_client_profile).post(download_ready_import_profile),
        )
        .route("/api/me/devices", get(client_devices))
        .route(
            "/api/me/devices/{device_id}/profile",
            get(download_device_profile),
        )
        .route(
            "/api/vpn-users/{username}/devices",
            get(owner_vpn_user_devices).post(create_vpn_device),
        )
        .route(
            "/api/vpn-users/{username}/devices/{device_id}",
            delete(revoke_vpn_device),
        )
        .route("/api/vpn-users/bulk/preview", post(bulk_users::preview))
        .route("/api/vpn-users", post(create_vpn_user))
        .route(
            "/api/vpn-users/{username}",
            patch(edit_vpn_user_profile).delete(delete_vpn_user),
        )
        .route(
            "/api/vpn-users/{username}/disconnect",
            post(account_expiry::disconnect_user),
        )
        .route(
            "/api/vpn-users/{username}/expiry",
            patch(account_expiry::set_expiry),
        )
        .route("/api/vpn-users/{username}/state", patch(set_vpn_user_state))
        .route(
            "/api/vpn-users/{username}/password",
            put(change_vpn_user_password),
        )
        .merge(health_diagnostics::routes())
        .merge(user_groups::routes())
        .merge(telegram_notifications::routes())
}

async fn healthz() -> impl IntoResponse {
    Json(HealthResponse { status: "ok" })
}

async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    // Share one probe across concurrent callers and bound public endpoint
    // amplification against Redis and the router management API.
    let mut cached = state.readiness.lock().await;
    if let Some((checked_at, readiness)) = cached.as_ref()
        && checked_at.elapsed() < Duration::from_secs(5)
    {
        return (readiness_status(readiness), Json(readiness.clone()));
    }
    let readiness = tokio::time::timeout(Duration::from_secs(5), probe_readiness(&state))
        .await
        .unwrap_or(ReadinessResponse {
            status: "degraded",
            database: "unavailable",
            sessions: "unavailable",
            routeros_configured: state.routeros.is_some(),
            routeros_connected: false,
        });
    *cached = Some((Instant::now(), readiness.clone()));
    (readiness_status(&readiness), Json(readiness))
}

async fn probe_readiness(state: &AppState) -> ReadinessResponse {
    let database_ok = sqlx::query_scalar::<_, i64>("SELECT 1")
        .fetch_one(&state.database)
        .await
        .is_ok();
    let sessions_ok = if let Some(redis) = &state.redis {
        redis.ping::<String>(None).await.is_ok()
    } else {
        false
    };
    let routeros_connected = if let Some(routeros) = &state.routeros {
        routeros.check_connectivity().await.is_ok()
    } else {
        false
    };
    let is_ready = database_ok && sessions_ok && routeros_connected;
    ReadinessResponse {
        status: if is_ready { "ready" } else { "degraded" },
        database: if database_ok { "ok" } else { "unavailable" },
        sessions: if sessions_ok { "ok" } else { "unavailable" },
        routeros_configured: state.routeros.is_some(),
        routeros_connected,
    }
}

fn readiness_status(readiness: &ReadinessResponse) -> StatusCode {
    if readiness.status == "ready" {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

async fn routeros_inventory(
    State(state): State<AppState>,
    session: Session,
) -> Result<Json<RouterInventoryResponse>, (StatusCode, Json<ApiError>)> {
    require_admin_read(&session).await?;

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
        "SELECT account_id, username, routeros_id, expires_at FROM vpn_account WHERE status IN ('active','revoking')",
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
        user.expires_at = user
            .managed_by_portal
            .then(|| {
                user.username
                    .as_ref()
                    .and_then(|name| account_links.get(&name.to_ascii_lowercase()))
                    .and_then(|account| account.expires_at)
            })
            .flatten();
    }
    Ok(Json(inventory))
}

async fn openvpn_setup_status(
    State(state): State<AppState>,
    session: Session,
) -> Result<Json<OpenVpnSetupPlanResponse>, (StatusCode, Json<ApiError>)> {
    require_owner(&session).await?;
    openvpn_setup_plan_for_state(&state).await.map(Json)
}

async fn openvpn_setup_preview(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
) -> Result<Json<OpenVpnSetupPlanResponse>, (StatusCode, Json<ApiError>)> {
    validate_csrf(&session, &headers).await?;
    require_owner(&session).await?;
    openvpn_setup_plan_for_state(&state).await.map(Json)
}

async fn openvpn_setup_plan_for_state(
    state: &AppState,
) -> Result<OpenVpnSetupPlanResponse, (StatusCode, Json<ApiError>)> {
    let routeros = state
        .routeros
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let Some(settings) = &state.openvpn_setup else {
        let servers = routeros
            .read_ovpn_servers()
            .await
            .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
        let backend_ready = select_ovpn_server(&servers).is_some()
            && match state.device_backend.as_ref() {
                Some(backend) => backend
                    .profile_ca_pem(&state.openvpn_public_host)
                    .await
                    .is_ok(),
                None => false,
            };
        return Ok(OpenVpnSetupPlanResponse {
            configured: false,
            backend_ready,
            applicable: false,
            plan_id: None,
            actions: Vec::new(),
            conflicts: if backend_ready {
                Vec::new()
            } else {
                vec!["RouterOS OpenVPN setup values are not configured in the App environment.".to_owned()]
            },
            notes: vec![
                "The portal does not make RouterOS changes until an owner reviews and applies a plan."
                    .to_owned(),
                "Firewall, NAT, routes, certificates, and RouterOS accounts are never changed by setup."
                    .to_owned(),
            ],
        });
    };

    let snapshot = routeros
        .read_openvpn_setup_snapshot()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let mut plan = routeros_setup_plan(settings, &snapshot);
    if plan.conflicts.is_empty() {
        let certificate_verified = match state.device_backend.as_ref() {
            Some(backend) => backend
                .verify_server_certificate(&settings.certificate, &state.openvpn_public_host)
                .await
                .is_ok(),
            None => false,
        };
        if !certificate_verified {
            plan.backend_ready = false;
            plan.applicable = false;
            plan.conflicts.push(
                "The selected RouterOS certificate or its chain does not verify for the configured VPN hostname. No setup changes are permitted."
                    .to_owned(),
            );
        }
    }
    Ok(plan)
}

async fn openvpn_setup_apply(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Json(request): Json<OpenVpnSetupApplyRequest>,
) -> Result<Json<OpenVpnSetupApplyResponse>, (StatusCode, Json<ApiError>)> {
    validate_csrf(&session, &headers).await?;
    require_owner(&session).await?;
    if request.plan_id.len() != 64 || !request.plan_id.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "openvpn_setup_plan_invalid",
        ));
    }
    let _guard = state.routeros_setup_lock.lock().await;
    let settings = state.openvpn_setup.as_ref().ok_or_else(|| {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "openvpn_setup_not_configured",
        )
    })?;
    let routeros = state
        .routeros
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let snapshot = routeros
        .read_openvpn_setup_snapshot()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let plan = routeros_setup_plan(settings, &snapshot);
    if plan.plan_id.as_deref() != Some(request.plan_id.as_str()) {
        return Err(api_error(StatusCode::CONFLICT, "openvpn_setup_plan_stale"));
    }
    if !plan.conflicts.is_empty() {
        return Err(api_error(StatusCode::CONFLICT, "openvpn_setup_conflict"));
    }
    let certificate_verified = match state.device_backend.as_ref() {
        Some(backend) => backend
            .verify_server_certificate(&settings.certificate, &state.openvpn_public_host)
            .await
            .is_ok(),
        None => false,
    };
    if !certificate_verified {
        return Err(api_error(
            StatusCode::PRECONDITION_FAILED,
            "openvpn_setup_certificate_unverified",
        ));
    }
    if plan.backend_ready {
        return Ok(Json(OpenVpnSetupApplyResponse {
            backend_ready: true,
            applied: false,
        }));
    }
    if !plan.applicable {
        return Err(api_error(
            StatusCode::CONFLICT,
            "openvpn_setup_plan_not_applicable",
        ));
    }
    apply_openvpn_setup(routeros, settings, &snapshot)
        .await
        .map_err(|_| {
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "openvpn_setup_apply_uncertain",
            )
        })?;
    let readback = routeros.read_openvpn_setup_snapshot().await.map_err(|_| {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "openvpn_setup_readback_failed",
        )
    })?;
    let verified = routeros_setup_plan(settings, &readback);
    if !verified.backend_ready {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "openvpn_setup_readback_failed",
        ));
    }
    Ok(Json(OpenVpnSetupApplyResponse {
        backend_ready: true,
        applied: true,
    }))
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

    let account = current_routeros_client_account(&state, &session).await?;
    let routeros = state
        .routeros
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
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

async fn download_client_profile(
    State(state): State<AppState>,
    session: Session,
) -> Result<Response, (StatusCode, Json<ApiError>)> {
    build_client_profile(&state, &session, false).await
}

async fn download_ready_import_profile(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
) -> Result<Response, (StatusCode, Json<ApiError>)> {
    validate_csrf(&session, &headers).await?;
    build_client_profile(&state, &session, true).await
}

async fn build_client_profile(
    state: &AppState,
    session: &Session,
    include_credentials: bool,
) -> Result<Response, (StatusCode, Json<ApiError>)> {
    let result = build_client_profile_inner(state, session, include_credentials).await;
    if let Err((_, error)) = &result
        && let Ok((Some(actor), Some(role))) = session_user(session).await
    {
        let _ = record_audit_event(
            &state.database,
            &actor,
            &role,
            "download_profile",
            Some(&actor),
            "failure",
            Some(error.0.error),
        )
        .await;
    }
    result
}

async fn build_client_profile_inner(
    state: &AppState,
    session: &Session,
    include_credentials: bool,
) -> Result<Response, (StatusCode, Json<ApiError>)> {
    let (_, role) = session_user(session).await?;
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

    current_routeros_client_account(state, session).await?;
    let routeros = state
        .routeros
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let servers = routeros
        .read_ovpn_servers()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let server = select_ovpn_server(&servers)
        .cloned()
        .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "ovpn_server_not_ready"))?;
    if server
        .require_client_certificate
        .as_deref()
        .and_then(parse_routeros_bool)
        != Some(false)
    {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "ovpn_server_not_ready",
        ));
    }

    let backend = state
        .device_backend
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "profile_unavailable"))?;
    let ca_pem = backend
        .profile_ca_pem(&state.openvpn_public_host)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "profile_unavailable"))?;
    // Bind both profile variants and their revision headers to one verified
    // account state. Prepare public server/CA material before taking the lock.
    let _operation = state.account_lifecycle_lock.lock().await;
    let account = current_routeros_client_account(state, session).await?;
    let options =
        profile::ProfileOptions {
            remote_address: &state.openvpn_public_host,
            port: server
                .port
                .as_deref()
                .and_then(|value| value.parse::<u16>().ok())
                .filter(|value| *value > 0)
                .ok_or_else(|| {
                    api_error(StatusCode::SERVICE_UNAVAILABLE, "ovpn_server_not_ready")
                })?,
            protocol: server.protocol.as_deref().ok_or_else(|| {
                api_error(StatusCode::SERVICE_UNAVAILABLE, "ovpn_server_not_ready")
            })?,
            mode: server.mode.as_deref().ok_or_else(|| {
                api_error(StatusCode::SERVICE_UNAVAILABLE, "ovpn_server_not_ready")
            })?,
            cipher: server.cipher.as_deref().ok_or_else(|| {
                api_error(StatusCode::SERVICE_UNAVAILABLE, "ovpn_server_not_ready")
            })?,
            authentication: server.auth.as_deref().ok_or_else(|| {
                api_error(StatusCode::SERVICE_UNAVAILABLE, "ovpn_server_not_ready")
            })?,
            tls_version: server.tls_version.as_deref().ok_or_else(|| {
                api_error(StatusCode::SERVICE_UNAVAILABLE, "ovpn_server_not_ready")
            })?,
            client_common_name: &account.username,
        };
    let profile_name;
    let profile = if include_credentials {
        let credential = routeros
            .read_ppp_credential(&account.routeros_id)
            .await
            .map_err(|_| {
                api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "profile_credentials_unavailable",
                )
            })?;
        if !routeros_secret_matches_account(&credential.secret, &account) {
            return Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "profile_credentials_unavailable",
            ));
        }
        profile_name = credential.secret.profile.clone();
        let password = credential.password.ok_or_else(|| {
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "profile_credentials_unavailable",
            )
        })?;
        // A router-only password rotation must not reveal the replacement to
        // an existing portal session authenticated with the old password.
        let hash = sqlx::query_scalar::<_, String>(
            "SELECT password_hash FROM vpn_account WHERE account_id = ? AND username = ? AND routeros_id = ? AND status = 'active'",
        )
        .bind(&account.account_id)
        .bind(&account.username)
        .bind(&account.routeros_id)
        .fetch_optional(&state.database)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "profile_credentials_unavailable"))?
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "authentication_required"))?;
        if !verify_password(hash, Zeroizing::new(password.to_string())).await {
            return Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "profile_credentials_unavailable",
            ));
        }
        profile::assemble_ready_import_profile(&options, &ca_pem, password.as_str()).map_err(
            |_| {
                api_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "profile_credentials_incompatible",
                )
            },
        )?
    } else {
        // This read requests only public PPP fields, never its password.
        let secrets = routeros
            .read_ppp_secrets()
            .await
            .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
        let secret = secrets
            .iter()
            .find(|secret| routeros_secret_matches_account(secret, &account))
            .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "authentication_required"))?;
        profile_name = secret.profile.clone();
        profile::assemble_password_profile(&options, &ca_pem)
            .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "profile_unavailable"))?
    };

    let revision =
        client_onboarding::revision(state, &account.account_id, profile_name.as_deref(), &server)
            .await?;
    let response_body = bytes::Bytes::from_owner(profile.into_bytes());
    let mut response = Response::new(Body::from(response_body));
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-openvpn-profile"),
    );
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!(
            "attachment; filename=\"{}.ovpn\"",
            account.username
        ))
        .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "profile_unavailable"))?,
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );
    response.headers_mut().insert(
        "x-profile-account-id",
        HeaderValue::from_str(&account.account_id).map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "profile_metadata_unavailable",
            )
        })?,
    );
    response.headers_mut().insert(
        "x-profile-revision",
        HeaderValue::from_str(&revision).map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "profile_metadata_unavailable",
            )
        })?,
    );

    record_session_audit(
        &state.database,
        session,
        "download_profile",
        Some(&account.username),
        "success",
        None,
    )
    .await?;
    Ok(response)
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

    let account = current_routeros_client_account(&state, &session).await?;

    let account_id = account.account_id;
    let mut devices = sqlx::query_as::<_, ClientDeviceSummary>(
        "SELECT id, device_name, status, created_at, revoked_at, \
            FALSE AS profile_available \
         FROM vpn_device WHERE account_id = ? ORDER BY created_at DESC, id",
    )
    .bind(&account_id)
    .fetch_all(&state.database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_device_unavailable"))?;
    if let Some(vault) = state.profile_vault.as_deref() {
        for device in &mut devices {
            device.profile_available =
                device_profile_available(&state.database, Some(vault), &account_id, &device.id)
                    .await
                    .map_err(|_| {
                        api_error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "profile_storage_unavailable",
                        )
                    })?;
        }
    }
    Ok(Json(ClientDevicesResponse { devices }))
}

async fn owner_vpn_user_devices(
    State(state): State<AppState>,
    session: Session,
    Path(username): Path<String>,
) -> Result<Json<OwnerVpnUserDevicesResponse>, (StatusCode, Json<ApiError>)> {
    require_owner(&session).await?;
    if !valid_vpn_username(&username) {
        return Err(api_error(StatusCode::BAD_REQUEST, "vpn_username_invalid"));
    }

    let account = sqlx::query_as::<_, StoredVpnAccount>(
        "SELECT account_id, username, routeros_id, status FROM vpn_account \
         WHERE username = ? COLLATE NOCASE",
    )
    .bind(&username)
    .fetch_optional(&state.database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_unavailable"))?
    .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "vpn_user_not_found"))?;

    let client_access_allowed = verify_owner_managed_routeros_account(&state, &account).await?;
    let account_id = account.account_id;
    let mut devices = sqlx::query_as::<_, ClientDeviceSummary>(
        "SELECT id, device_name, status, created_at, revoked_at, \
            FALSE AS profile_available \
         FROM vpn_device WHERE account_id = ? ORDER BY created_at DESC, id",
    )
    .bind(&account_id)
    .fetch_all(&state.database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_device_unavailable"))?;
    if let Some(vault) = state.profile_vault.as_deref() {
        for device in &mut devices {
            device.profile_available =
                device_profile_available(&state.database, Some(vault), &account_id, &device.id)
                    .await
                    .map_err(|_| {
                        api_error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "profile_storage_unavailable",
                        )
                    })?;
        }
    }

    let capabilities = state
        .device_backend
        .as_ref()
        .map(|backend| backend.capabilities())
        .unwrap_or_default();
    let crl_ready = if capabilities.revocation_available {
        match state.routeros.as_ref() {
            Some(routeros) => routeros_crl_ready(routeros).await,
            None => false,
        }
    } else {
        false
    };

    Ok(Json(OwnerVpnUserDevicesResponse {
        username: account.username,
        devices,
        issuance_available: client_access_allowed
            && crl_ready
            && capabilities.issuance_available
            && state.profile_vault.is_some(),
        revocation_available: crl_ready && capabilities.revocation_available,
    }))
}

async fn create_vpn_device(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(request): Json<CreateVpnDeviceRequest>,
) -> Result<(StatusCode, Json<VpnDeviceMutationResponse>), (StatusCode, Json<ApiError>)> {
    validate_csrf(&session, &headers).await?;
    require_owner(&session).await?;
    if !valid_vpn_username(&username) {
        return Err(api_error(StatusCode::BAD_REQUEST, "vpn_username_invalid"));
    }
    let device_name = request.device_name.trim().to_owned();
    if device_name.is_empty() || device_name.len() > 64 || device_name.chars().any(char::is_control)
    {
        return Err(api_error(StatusCode::BAD_REQUEST, "device_name_invalid"));
    }
    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .filter(|value| valid_device_idempotency_key(value))
        .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "idempotency_key_invalid"))?;

    let _operation = state.account_lifecycle_lock.lock().await;
    let account = sqlx::query_as::<_, StoredVpnAccount>(
        "SELECT account_id, username, routeros_id, status FROM vpn_account \
         WHERE username = ? COLLATE NOCASE",
    )
    .bind(&username)
    .fetch_optional(&state.database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_unavailable"))?
    .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "vpn_user_not_found"))?;
    bulk_users::validate_target_header(&headers, &account)?;
    if account.status != "active" {
        return Err(api_error(
            StatusCode::CONFLICT,
            "vpn_user_operation_in_progress",
        ));
    }
    let operation_id = device_operation_id(&account.account_id, idempotency_key);
    let existing = load_device_by_operation(&state.database, &operation_id)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_device_unavailable"))?;
    if let Some(device) = existing.as_ref() {
        if device.account_id != account.account_id || device.device_name != device_name {
            return Err(api_error(
                StatusCode::CONFLICT,
                "device_idempotency_conflict",
            ));
        }
        if device.status == "active" {
            if device.certificate_id.is_none() || device.certificate_fingerprint.is_none() {
                return Err(api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "device_profile_unavailable",
                ));
            }
            if !device_profile_available(
                &state.database,
                state.profile_vault.as_deref(),
                &account.account_id,
                &device.id,
            )
            .await
            .map_err(|_| {
                api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "profile_storage_unavailable",
                )
            })? {
                return Err(api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "device_profile_unavailable",
                ));
            }
            return Ok((
                StatusCode::OK,
                Json(VpnDeviceMutationResponse {
                    id: device.id.clone(),
                    device_name: device.device_name.clone(),
                    status: "active",
                    profile_available: true,
                }),
            ));
        }
        if device.status != "pending" {
            return Err(api_error(
                StatusCode::CONFLICT,
                "device_operation_in_progress",
            ));
        }
    }

    // Fail closed before any database mutation until RouterOS signing, export,
    // revocation readback, and enforced CRL behavior are verified.
    let backend = state.device_backend.as_ref().cloned().ok_or_else(|| {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "device_issuance_unavailable",
        )
    })?;
    let backend_capabilities = backend.capabilities();
    if !backend_capabilities.issuance_available || !backend_capabilities.revocation_available {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "device_issuance_unavailable",
        ));
    }
    let vault = state.profile_vault.as_ref().cloned().ok_or_else(|| {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "profile_storage_unavailable",
        )
    })?;
    let routeros = state
        .routeros
        .as_ref()
        .cloned()
        .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let account = active_routeros_client_account(&state, &account.account_id).await?;
    if !routeros_crl_ready(&routeros).await {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "certificate_revocation_not_ready",
        ));
    }
    let servers = routeros
        .read_ovpn_servers()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let server = select_ovpn_server(&servers)
        .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "ovpn_server_not_ready"))?;

    let (device_id, newly_reserved) = if let Some(device) = existing {
        if device.account_id != account.account_id || device.device_name != device_name {
            return Err(api_error(
                StatusCode::CONFLICT,
                "device_idempotency_conflict",
            ));
        }
        if device.status == "active"
            && device.certificate_id.is_some()
            && device.certificate_fingerprint.is_some()
        {
            if !device_profile_available(
                &state.database,
                state.profile_vault.as_deref(),
                &account.account_id,
                &device.id,
            )
            .await
            .map_err(|_| {
                api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "profile_storage_unavailable",
                )
            })? {
                return Err(api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "device_profile_unavailable",
                ));
            }
            return Ok((
                StatusCode::OK,
                Json(VpnDeviceMutationResponse {
                    id: device.id,
                    device_name: device.device_name,
                    status: "active",
                    profile_available: true,
                }),
            ));
        }
        if device.status != "pending" {
            return Err(api_error(
                StatusCode::CONFLICT,
                "device_operation_in_progress",
            ));
        }
        (device.id, false)
    } else {
        let unresolved: i64 = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM vpn_device WHERE account_id = ? AND status = 'pending')",
        )
        .bind(&account.account_id)
        .fetch_one(&state.database)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_device_unavailable"))?;
        if unresolved != 0 {
            return Err(api_error(StatusCode::CONFLICT, "device_pending_exists"));
        }
        let device_id = uuid::Uuid::new_v4().simple().to_string();
        let reserved = reserve_pending_device_once(
            &state.database,
            &account.account_id,
            &device_id,
            &device_name,
            &operation_id,
        )
        .await;
        let raced = load_device_by_operation(&state.database, &operation_id)
            .await
            .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_device_unavailable"))?;
        if !reserved {
            let Some(device) = raced else {
                let unresolved: i64 = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM vpn_device WHERE account_id = ? AND status = 'pending')",
                )
                .bind(&account.account_id)
                .fetch_one(&state.database)
                .await
                .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_device_unavailable"))?;
                return if unresolved != 0 {
                    Err(api_error(StatusCode::CONFLICT, "device_pending_exists"))
                } else {
                    Err(api_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "vpn_device_unavailable",
                    ))
                };
            };
            if device.account_id != account.account_id || device.device_name != device_name {
                return Err(api_error(
                    StatusCode::CONFLICT,
                    "device_idempotency_conflict",
                ));
            }
            if device.status == "active"
                && device.certificate_id.is_some()
                && device.certificate_fingerprint.is_some()
            {
                if !device_profile_available(
                    &state.database,
                    state.profile_vault.as_deref(),
                    &account.account_id,
                    &device.id,
                )
                .await
                .map_err(|_| {
                    api_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "profile_storage_unavailable",
                    )
                })? {
                    return Err(api_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "device_profile_unavailable",
                    ));
                }
                return Ok((
                    StatusCode::OK,
                    Json(VpnDeviceMutationResponse {
                        id: device.id,
                        device_name: device.device_name,
                        status: "active",
                        profile_available: true,
                    }),
                ));
            }
            if device.status != "pending" {
                return Err(api_error(
                    StatusCode::CONFLICT,
                    "device_operation_in_progress",
                ));
            }
            (device.id, false)
        } else {
            (device_id, true)
        }
    };

    let common_name =
        device_profile::issuance_common_name(&account.account_id, &device_id, &operation_id);
    let pending = match profile_vault::load_pending_issuance_material(
        &state.database,
        &vault,
        &account.account_id,
        &device_id,
        &operation_id,
    )
    .await
    {
        Ok(material) => material,
        Err(profile_vault::ProfileVaultError::IssuanceMaterialNotFound) => {
            let csr = match device_profile::generate_client_csr(&common_name) {
                Ok(csr) => csr,
                Err(_) => {
                    let _ = device_lifecycle::delete_unissued_pending_device(
                        &state.database,
                        &account.account_id,
                        &device_id,
                        &operation_id,
                    )
                    .await;
                    return Err(api_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "device_issuance_unavailable",
                    ));
                }
            };
            if profile_vault::store_pending_issuance_material(
                &state.database,
                &vault,
                &account.account_id,
                &device_id,
                &operation_id,
                &csr,
            )
            .await
            .is_err()
            {
                let _ = device_lifecycle::delete_unissued_pending_device(
                    &state.database,
                    &account.account_id,
                    &device_id,
                    &operation_id,
                )
                .await;
                return Err(api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "profile_storage_unavailable",
                ));
            }
            profile_vault::load_pending_issuance_material(
                &state.database,
                &vault,
                &account.account_id,
                &device_id,
                &operation_id,
            )
            .await
            .map_err(|_| {
                api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "profile_storage_unavailable",
                )
            })?
        }
        Err(_) => {
            return Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "profile_storage_unavailable",
            ));
        }
    };

    let issue_request = device_http::DeviceIssueRequest {
        device_id: device_id.clone(),
        operation_id: operation_id.clone(),
        common_name: common_name.clone(),
        csr_pem: pending.csr_pem().to_owned(),
        expected_remote_address: state.openvpn_public_host.clone(),
    };
    let certificate = if pending.sign_requested() {
        backend.reconcile_issue(issue_request).await
    } else {
        match profile_vault::mark_pending_sign_requested(
            &state.database,
            &account.account_id,
            &device_id,
            &operation_id,
            pending.csr_pem(),
        )
        .await
        {
            Ok(true) => backend.issue(issue_request).await,
            Ok(false) => backend.reconcile_issue(issue_request).await,
            Err(_) => {
                return Err(api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "device_issue_unverified",
                ));
            }
        }
    }
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "device_issue_unverified"))?;

    if !certificate
        .remote_address
        .eq_ignore_ascii_case(&state.openvpn_public_host)
    {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "ovpn_public_host_certificate_mismatch",
        ));
    }

    let certificate_id = certificate.certificate_id.as_str();
    let certificate_fingerprint = certificate.certificate_fingerprint.as_str();
    let stored_identity = load_device_by_id(&state.database, &account.account_id, &device_id)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_device_unavailable"))?
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "vpn_device_not_found"))?;
    match (
        stored_identity.certificate_id.as_deref(),
        stored_identity.certificate_fingerprint.as_deref(),
    ) {
        (None, None) => {
            device_lifecycle::attach_pending_certificate_identity(
                &state.database,
                &account.account_id,
                &device_id,
                &operation_id,
                certificate_id,
                certificate_fingerprint,
            )
            .await
            .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "device_issue_unverified"))?;
        }
        (Some(existing_id), Some(existing_fingerprint))
            if existing_id == certificate_id && existing_fingerprint == certificate_fingerprint =>
        {
            // A prior request attached the same RouterOS certificate before
            // failing to persist or activate its profile. Reuse that identity.
        }
        _ => {
            return Err(api_error(
                StatusCode::CONFLICT,
                "device_certificate_identity_conflict",
            ));
        }
    }

    let port = server
        .port
        .as_deref()
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "ovpn_server_not_ready"))?;
    let options =
        profile::ProfileOptions {
            remote_address: &state.openvpn_public_host,
            port,
            protocol: server.protocol.as_deref().ok_or_else(|| {
                api_error(StatusCode::SERVICE_UNAVAILABLE, "ovpn_server_not_ready")
            })?,
            mode: server.mode.as_deref().ok_or_else(|| {
                api_error(StatusCode::SERVICE_UNAVAILABLE, "ovpn_server_not_ready")
            })?,
            cipher: server.cipher.as_deref().ok_or_else(|| {
                api_error(StatusCode::SERVICE_UNAVAILABLE, "ovpn_server_not_ready")
            })?,
            authentication: server.auth.as_deref().ok_or_else(|| {
                api_error(StatusCode::SERVICE_UNAVAILABLE, "ovpn_server_not_ready")
            })?,
            tls_version: server.tls_version.as_deref().ok_or_else(|| {
                api_error(StatusCode::SERVICE_UNAVAILABLE, "ovpn_server_not_ready")
            })?,
            client_common_name: &common_name,
        };
    let private_key = pending.unencrypted_private_key_pem().map_err(|_| {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "profile_storage_unavailable",
        )
    })?;
    let validated_profile = profile::assemble(
        &options,
        &certificate.ca_pem,
        &certificate.client_certificate_pem,
        private_key,
    )
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "device_issue_unverified"))?;

    let _store_result = profile_vault::store_pending_profile(
        &state.database,
        &vault,
        &account.account_id,
        &device_id,
        &operation_id,
        validated_profile,
    )
    .await;
    let pending_profile = profile_vault::load_pending_profile(
        &state.database,
        &vault,
        &account.account_id,
        &device_id,
        &operation_id,
    )
    .await;
    if pending_profile.is_err() {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "profile_storage_unavailable",
        ));
    }
    drop(pending_profile);

    let activated = device_lifecycle::transition_device(
        &state.database,
        &device_lifecycle::DeviceTransition {
            account_id: account.account_id.clone(),
            device_id: device_id.clone(),
            expected_status: device_lifecycle::DeviceStatus::Pending,
            expected_operation_id: Some(operation_id.clone()),
            next_status: device_lifecycle::DeviceStatus::Active,
            next_operation_id: operation_id.clone(),
            certificate_id: Some(certificate.certificate_id),
            certificate_fingerprint: Some(certificate.certificate_fingerprint),
        },
    )
    .await
    .unwrap_or(false);
    if !activated {
        let current = load_device_by_id(&state.database, &account.account_id, &device_id)
            .await
            .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_device_unavailable"))?;
        if current.is_none_or(|device| device.status != "active") {
            return Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "device_issue_unverified",
            ));
        }
    }

    let device = load_device_by_id(&state.database, &account.account_id, &device_id)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_device_unavailable"))?
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "vpn_device_not_found"))?;
    if device.status != "active"
        || !device_profile_available(
            &state.database,
            Some(&vault),
            &account.account_id,
            &device_id,
        )
        .await
        .map_err(|_| {
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "profile_storage_unavailable",
            )
        })?
    {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "device_issue_unverified",
        ));
    }
    Ok((
        if newly_reserved {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(VpnDeviceMutationResponse {
            id: device.id,
            device_name: device.device_name,
            status: "active",
            profile_available: true,
        }),
    ))
}

async fn revoke_vpn_device(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path((username, device_id)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, Json<ApiError>)> {
    validate_csrf(&session, &headers).await?;
    require_owner(&session).await?;
    if !valid_vpn_username(&username) || !valid_device_id(&device_id) {
        return Err(api_error(StatusCode::BAD_REQUEST, "device_id_invalid"));
    }
    let backend = state.device_backend.as_ref().cloned().ok_or_else(|| {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "device_revocation_unavailable",
        )
    })?;
    if !backend.capabilities().revocation_available {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "device_revocation_unavailable",
        ));
    }
    let routeros = state
        .routeros
        .as_ref()
        .cloned()
        .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;

    let _operation = state.account_lifecycle_lock.lock().await;
    let account = sqlx::query_as::<_, StoredVpnAccount>(
        "SELECT account_id, username, routeros_id, status FROM vpn_account \
         WHERE username = ? COLLATE NOCASE",
    )
    .bind(&username)
    .fetch_optional(&state.database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_unavailable"))?
    .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "vpn_user_not_found"))?;
    bulk_users::validate_target_header(&headers, &account)?;
    if account.status != "active" {
        return Err(api_error(
            StatusCode::CONFLICT,
            "vpn_user_operation_in_progress",
        ));
    }
    verify_owner_managed_routeros_account(&state, &account).await?;
    if !routeros_crl_ready(&routeros).await {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "certificate_revocation_not_ready",
        ));
    }
    let mut device = load_device_by_id(&state.database, &account.account_id, &device_id)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_device_unavailable"))?
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "vpn_device_not_found"))?;
    if device.status == "revoked" {
        return Ok(StatusCode::NO_CONTENT);
    }
    let certificate_id = device
        .certificate_id
        .clone()
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "device_certificate_unavailable"))?;
    let certificate_fingerprint = device
        .certificate_fingerprint
        .clone()
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "device_certificate_unavailable"))?;

    if device.status == "active" || device.status == "pending" {
        let expected_status = if device.status == "active" {
            device_lifecycle::DeviceStatus::Active
        } else {
            device_lifecycle::DeviceStatus::Pending
        };
        let operation_id = if device.status == "active" {
            format!("revoke-{}", uuid::Uuid::new_v4().simple())
        } else {
            device
                .operation_id
                .clone()
                .ok_or_else(|| api_error(StatusCode::CONFLICT, "device_operation_unavailable"))?
        };
        let transitioned = device_lifecycle::transition_device(
            &state.database,
            &device_lifecycle::DeviceTransition {
                account_id: account.account_id.clone(),
                device_id: device.id.clone(),
                expected_status,
                expected_operation_id: device.operation_id.clone(),
                next_status: device_lifecycle::DeviceStatus::Revoking,
                next_operation_id: operation_id.clone(),
                certificate_id: (expected_status == device_lifecycle::DeviceStatus::Pending)
                    .then(|| certificate_id.clone()),
                certificate_fingerprint: (expected_status
                    == device_lifecycle::DeviceStatus::Pending)
                    .then(|| certificate_fingerprint.clone()),
            },
        )
        .await
        .unwrap_or(false);
        if !transitioned {
            device = load_device_by_id(&state.database, &account.account_id, &device_id)
                .await
                .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_device_unavailable"))?
                .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "vpn_device_not_found"))?;
            if device.status != "revoking" || device.operation_id.as_deref() != Some(&operation_id)
            {
                return Err(api_error(
                    StatusCode::CONFLICT,
                    "device_operation_in_progress",
                ));
            }
        } else {
            device = load_device_by_id(&state.database, &account.account_id, &device_id)
                .await
                .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_device_unavailable"))?
                .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "vpn_device_not_found"))?;
        }
    }
    if device.status != "revoking" {
        return Err(api_error(
            StatusCode::CONFLICT,
            "device_operation_in_progress",
        ));
    }
    let operation_id = device
        .operation_id
        .clone()
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "device_operation_unavailable"))?;
    backend
        .revoke_and_verify(device_http::DeviceRevokeRequest {
            device_id: device.id.clone(),
            operation_id: operation_id.clone(),
            certificate_id: certificate_id.clone(),
            certificate_fingerprint: certificate_fingerprint.clone(),
        })
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "device_revoke_unverified"))?;

    let revoked = device_lifecycle::transition_device(
        &state.database,
        &device_lifecycle::DeviceTransition {
            account_id: account.account_id.clone(),
            device_id: device.id,
            expected_status: device_lifecycle::DeviceStatus::Revoking,
            expected_operation_id: Some(operation_id.clone()),
            next_status: device_lifecycle::DeviceStatus::Revoked,
            next_operation_id: operation_id,
            certificate_id: None,
            certificate_fingerprint: None,
        },
    )
    .await
    .unwrap_or(false);
    if revoked {
        Ok(StatusCode::NO_CONTENT)
    } else {
        let current = load_device_by_id(&state.database, &account.account_id, &device_id)
            .await
            .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_device_unavailable"))?;
        if current.is_some_and(|device| device.status == "revoked") {
            Ok(StatusCode::NO_CONTENT)
        } else {
            Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "device_revoke_unverified",
            ))
        }
    }
}

async fn routeros_crl_ready(routeros: &RouterOsClient) -> bool {
    let settings = routeros
        .get_single_json::<RouterCertificateSettings>(
            "certificate/settings",
            "crl-use,crl-download",
        )
        .await;
    let webserver_settings = routeros
        .get_json::<serde_json::Value>("ip/service/webserver", "crl-plain")
        .await
        .ok();
    let Ok(settings) = settings else {
        return false;
    };
    let status = map_certificate_revocation_status(vec![settings], webserver_settings);
    status.crl_use == Some(true)
        && status.crl_download == Some(true)
        && status.crl_http_enabled == Some(true)
}

fn valid_device_idempotency_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn valid_device_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn device_operation_id(account_id: &str, idempotency_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"vpn-device-operation-v1\0");
    hasher.update((account_id.len() as u32).to_be_bytes());
    hasher.update(account_id.as_bytes());
    hasher.update((idempotency_key.len() as u32).to_be_bytes());
    hasher.update(idempotency_key.as_bytes());
    let digest = hasher.finalize();
    let mut operation_id = String::with_capacity(67);
    operation_id.push_str("op-");
    for byte in digest {
        let _ = write!(operation_id, "{byte:02x}");
    }
    operation_id
}

async fn reserve_pending_device_once(
    database: &SqlitePool,
    account_id: &str,
    device_id: &str,
    device_name: &str,
    operation_id: &str,
) -> bool {
    sqlx::query(
        "INSERT INTO vpn_device (id, account_id, device_name, certificate_id, \
            certificate_fingerprint, status, operation_id) \
         SELECT ?, account_id, ?, NULL, NULL, 'pending', ? FROM vpn_account \
         WHERE account_id = ? AND status = 'active' \
           AND NOT EXISTS (SELECT 1 FROM vpn_device WHERE account_id = ? AND status = 'pending')",
    )
    .bind(device_id)
    .bind(device_name)
    .bind(operation_id)
    .bind(account_id)
    .bind(account_id)
    .execute(database)
    .await
    .is_ok_and(|result| result.rows_affected() == 1)
}

async fn load_device_by_operation(
    database: &SqlitePool,
    operation_id: &str,
) -> Result<Option<StoredVpnDevice>, sqlx::Error> {
    sqlx::query_as::<_, StoredVpnDevice>(
        "SELECT id, account_id, device_name, certificate_id, certificate_fingerprint, \
            status, operation_id FROM vpn_device WHERE operation_id = ?",
    )
    .bind(operation_id)
    .fetch_optional(database)
    .await
}

async fn load_device_by_id(
    database: &SqlitePool,
    account_id: &str,
    device_id: &str,
) -> Result<Option<StoredVpnDevice>, sqlx::Error> {
    sqlx::query_as::<_, StoredVpnDevice>(
        "SELECT id, account_id, device_name, certificate_id, certificate_fingerprint, \
            status, operation_id FROM vpn_device WHERE id = ? AND account_id = ?",
    )
    .bind(device_id)
    .bind(account_id)
    .fetch_optional(database)
    .await
}

async fn device_profile_available(
    database: &SqlitePool,
    vault: Option<&profile_vault::ProfileVault>,
    account_id: &str,
    device_id: &str,
) -> Result<bool, sqlx::Error> {
    let Some(vault) = vault else {
        return Ok(false);
    };

    match profile_vault::load_active_profile(database, vault, account_id, device_id).await {
        Ok(profile) => {
            drop(profile);
            Ok(true)
        }
        Err(profile_vault::ProfileVaultError::Database(error)) => Err(error),
        Err(_) => Ok(false),
    }
}

async fn download_device_profile(
    State(state): State<AppState>,
    session: Session,
    Path(device_id): Path<String>,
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

    let account = current_routeros_client_account(&state, &session).await?;

    let vault = state.profile_vault.as_ref().ok_or_else(|| {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "profile_storage_unavailable",
        )
    })?;
    let profile = match profile_vault::load_active_profile(
        &state.database,
        vault,
        &account.account_id,
        &device_id,
    )
    .await
    {
        Ok(profile) => profile,
        Err(profile_vault::ProfileVaultError::NotFound) => {
            return Err(api_error(StatusCode::NOT_FOUND, "device_profile_not_found"));
        }
        Err(_) => {
            return Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "device_profile_unavailable",
            ));
        }
    };

    let response_body = bytes::Bytes::from_owner(profile);
    let mut response = Response::new(Body::from(response_body));
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-openvpn-profile"),
    );
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"vpn-profile.ovpn\""),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );
    Ok(response)
}

async fn current_routeros_client_account(
    state: &AppState,
    session: &Session,
) -> Result<StoredVpnAccount, (StatusCode, Json<ApiError>)> {
    let account_id = session
        .get::<String>(SESSION_ACCOUNT_ID)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "authentication_required"))?;
    if !client_credential_is_current(state, session, &account_id).await? {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
        ));
    }
    active_routeros_client_account(state, &account_id).await
}

fn credential_stamp(password_hash: &str) -> String {
    let mut stamp = String::with_capacity(64);
    for byte in Sha256::digest(password_hash.as_bytes()) {
        let _ = write!(stamp, "{byte:02x}");
    }
    stamp
}

async fn client_credential_is_current(
    state: &AppState,
    session: &Session,
    account_id: &str,
) -> Result<bool, (StatusCode, Json<ApiError>)> {
    let stamp = session
        .get::<String>(SESSION_CREDENTIAL_STAMP)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?;
    let hash = sqlx::query_scalar::<_, String>(
        "SELECT password_hash FROM vpn_account WHERE account_id = ? AND status = 'active' AND password_update_pending = 0 AND (expires_at IS NULL OR expires_at > unixepoch())",
    ).bind(account_id).fetch_optional(&state.database).await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?;
    Ok(match (stamp, hash) {
        (Some(stamp), Some(hash)) => stamp == credential_stamp(&hash),
        _ => false,
    })
}

/// Owner cleanup must remain available after suspension/expiry. This verifier
/// deliberately checks ownership rather than whether client access is allowed.
async fn verify_owner_managed_routeros_account(
    state: &AppState,
    account: &StoredVpnAccount,
) -> Result<bool, (StatusCode, Json<ApiError>)> {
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
    let Some(secret) = secrets.iter().find(|secret| {
        is_managed_ppp_secret(secret, &account.routeros_id, &account.username, &marker)
            && secret
                .disabled
                .as_deref()
                .and_then(parse_routeros_bool)
                .is_some()
    }) else {
        return Err(api_error(
            StatusCode::CONFLICT,
            "vpn_user_routeros_mismatch",
        ));
    };
    let locally_eligible = sqlx::query_scalar::<_, bool>(
        "SELECT password_update_pending = 0 AND (expires_at IS NULL OR expires_at > unixepoch()) FROM vpn_account WHERE account_id = ? AND status = 'active'",
    ).bind(&account.account_id).fetch_optional(&state.database).await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_unavailable"))?
        .unwrap_or(false);
    Ok(locally_eligible && secret.disabled.as_deref().and_then(parse_routeros_bool) == Some(false))
}

async fn active_routeros_client_account(
    state: &AppState,
    account_id: &str,
) -> Result<StoredVpnAccount, (StatusCode, Json<ApiError>)> {
    let account = sqlx::query_as::<_, StoredVpnAccount>(
        "SELECT account_id, username, routeros_id, status FROM vpn_account \
         WHERE account_id = ? AND status = 'active' AND password_update_pending = 0 AND (expires_at IS NULL OR expires_at > unixepoch())",
    )
    .bind(account_id)
    .fetch_optional(&state.database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_unavailable"))?
    .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "authentication_required"))?;

    let routeros = state
        .routeros
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let secrets = routeros
        .read_ppp_secrets()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let is_active_on_router = secrets
        .iter()
        .any(|secret| routeros_secret_matches_account(secret, &account));
    if !is_active_on_router {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
        ));
    }
    Ok(account)
}

fn routeros_secret_matches_account(secret: &RouterPppSecret, account: &StoredVpnAccount) -> bool {
    let marker = format!("vpn-portal-managed:{}", account.account_id);
    secret.id.as_deref() == Some(account.routeros_id.as_str())
        && secret.name.as_deref() == Some(account.username.as_str())
        && secret
            .service
            .as_deref()
            .is_some_and(|service| service.eq_ignore_ascii_case("ovpn"))
        && secret.disabled.as_deref().and_then(parse_routeros_bool) == Some(false)
        && secret.comment.as_deref() == Some(marker.as_str())
}

async fn create_vpn_user(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Json(request): Json<CreateVpnUserRequest>,
) -> Result<(StatusCode, Json<VpnUserMutationResponse>), (StatusCode, Json<ApiError>)> {
    let target = request.username.clone();
    let result = create_vpn_user_inner(
        State(state.clone()),
        session.clone(),
        headers,
        Json(request),
    )
    .await;
    if let Err((status, error)) = &result {
        record_failed_owner_action(
            &state.database,
            &session,
            "create_user",
            Some(&target),
            *status,
            error.0.error,
        )
        .await;
    }
    result
}

async fn create_vpn_user_inner(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Json(request): Json<CreateVpnUserRequest>,
) -> Result<(StatusCode, Json<VpnUserMutationResponse>), (StatusCode, Json<ApiError>)> {
    validate_csrf(&session, &headers).await?;
    require_user_manager(&session).await?;
    validate_vpn_user_request(&request, &state.owner_email)?;

    let _operation = state.account_lifecycle_lock.lock().await;
    admin_roles::require_current_user_manager(&state, &session).await?;
    if admin_roles::identity_reserved(
        &state.database,
        request.username.trim(),
        request.email.trim(),
    )
    .await?
    {
        return Err(api_error(StatusCode::CONFLICT, "vpn_email_reserved"));
    }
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
    let password_profile_server = select_ovpn_server(&ovpn_servers).is_some_and(|server| {
        server
            .require_client_certificate
            .as_deref()
            .and_then(parse_routeros_bool)
            == Some(false)
    });
    if !password_profile_server {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "ovpn_server_not_ready",
        ));
    }
    let profile_backend = state
        .device_backend
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "ovpn_server_not_ready"))?;
    profile_backend
        .profile_ca_pem(&state.openvpn_public_host)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "ovpn_server_not_ready"))?;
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

    record_session_audit(
        &state.database,
        &session,
        "create_user",
        Some(&username),
        "success",
        None,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(VpnUserMutationResponse {
            username,
            status: "active",
        }),
    ))
}

async fn set_vpn_user_state(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(request): Json<SetVpnUserStateRequest>,
) -> Result<Json<VpnUserMutationResponse>, (StatusCode, Json<ApiError>)> {
    let target = username.clone();
    let action = if request.enabled {
        "activate_user"
    } else {
        "suspend_user"
    };
    let result = set_vpn_user_state_inner(
        State(state.clone()),
        session.clone(),
        headers,
        Path(username),
        Json(request),
    )
    .await;
    if let Err((status, error)) = &result {
        record_failed_owner_action(
            &state.database,
            &session,
            action,
            Some(&target),
            *status,
            error.0.error,
        )
        .await;
    }
    result
}

async fn set_vpn_user_state_inner(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(request): Json<SetVpnUserStateRequest>,
) -> Result<Json<VpnUserMutationResponse>, (StatusCode, Json<ApiError>)> {
    validate_csrf(&session, &headers).await?;
    require_user_manager(&session).await?;
    if !valid_vpn_username(&username) {
        return Err(api_error(StatusCode::BAD_REQUEST, "vpn_username_invalid"));
    }
    let _operation = state.account_lifecycle_lock.lock().await;
    admin_roles::require_current_user_manager(&state, &session).await?;
    let account = sqlx::query_as::<_, StoredVpnAccount>(
        "SELECT account_id, username, routeros_id, status FROM vpn_account WHERE username = ? COLLATE NOCASE",
    )
    .bind(&username)
    .fetch_optional(&state.database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_unavailable"))?
    .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "vpn_user_not_found"))?;
    bulk_users::validate_target_header(&headers, &account)?;
    if account.status != "active" {
        return Err(api_error(
            StatusCode::CONFLICT,
            "vpn_user_operation_in_progress",
        ));
    }
    if request.enabled && account_expiry::is_expired(&state.database, &account.account_id).await? {
        return Err(api_error(StatusCode::CONFLICT, "vpn_user_expired"));
    }
    let routeros = state
        .routeros
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let marker = format!("vpn-portal-managed:{}", account.account_id);
    let before = routeros
        .read_ppp_secrets()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let secret = before
        .iter()
        .find(|secret| {
            is_managed_ppp_secret(secret, &account.routeros_id, &account.username, &marker)
        })
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "vpn_user_routeros_mismatch"))?;
    let currently_enabled = secret
        .disabled
        .as_deref()
        .and_then(parse_routeros_bool)
        .map(|disabled| !disabled)
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "vpn_user_routeros_mismatch"))?;
    if currently_enabled != request.enabled {
        routeros
            .set_ppp_secret_disabled(&account.routeros_id, !request.enabled)
            .await
            .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_state_unverified"))?;
        let after = routeros
            .read_ppp_secrets()
            .await
            .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_state_unverified"))?;
        let confirmed = after
            .iter()
            .find(|secret| {
                is_managed_ppp_secret(secret, &account.routeros_id, &account.username, &marker)
            })
            .and_then(|secret| secret.disabled.as_deref())
            .and_then(parse_routeros_bool)
            .is_some_and(|disabled| disabled != request.enabled);
        if !confirmed {
            return Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "vpn_user_state_unverified",
            ));
        }
    }
    if !request.enabled
        && request.disconnect_sessions
        && !routeros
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
        if request.enabled {
            "activate_user"
        } else {
            "suspend_user"
        },
        Some(&account.username),
        "success",
        None,
    )
    .await?;
    Ok(Json(VpnUserMutationResponse {
        username: account.username,
        status: if request.enabled {
            "active"
        } else {
            "suspended"
        },
    }))
}

async fn edit_vpn_user_profile(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(request): Json<EditVpnUserProfileRequest>,
) -> Result<Json<VpnUserMutationResponse>, (StatusCode, Json<ApiError>)> {
    let target = username.clone();
    let result = edit_vpn_user_profile_inner(
        State(state.clone()),
        session.clone(),
        headers,
        Path(username),
        Json(request),
    )
    .await;
    if let Err((status, error)) = &result {
        record_failed_owner_action(
            &state.database,
            &session,
            "edit_user_profile",
            Some(&target),
            *status,
            error.0.error,
        )
        .await;
    }
    result
}

async fn edit_vpn_user_profile_inner(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(request): Json<EditVpnUserProfileRequest>,
) -> Result<Json<VpnUserMutationResponse>, (StatusCode, Json<ApiError>)> {
    validate_csrf(&session, &headers).await?;
    require_user_manager(&session).await?;
    if !valid_vpn_username(&username) {
        return Err(api_error(StatusCode::BAD_REQUEST, "vpn_username_invalid"));
    }
    let profile = request.profile.trim();
    if profile.is_empty() || profile.len() > 128 || profile.chars().any(char::is_control) {
        return Err(api_error(StatusCode::BAD_REQUEST, "vpn_profile_invalid"));
    }
    let _operation = state.account_lifecycle_lock.lock().await;
    admin_roles::require_current_user_manager(&state, &session).await?;
    let account = sqlx::query_as::<_, StoredVpnAccount>(
        "SELECT account_id, username, routeros_id, status FROM vpn_account WHERE username = ? COLLATE NOCASE",
    )
    .bind(&username)
    .fetch_optional(&state.database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_unavailable"))?
    .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "vpn_user_not_found"))?;
    bulk_users::validate_target_header(&headers, &account)?;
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
    let profiles = routeros
        .read_ppp_profiles()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    if !profiles.iter().any(|available| available == profile) {
        return Err(api_error(StatusCode::BAD_REQUEST, "vpn_profile_invalid"));
    }
    access_policies::validate_assignment(&state, profile).await?;
    let marker = format!("vpn-portal-managed:{}", account.account_id);
    let before = routeros
        .read_ppp_secrets()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let secret = before
        .iter()
        .find(|secret| {
            is_managed_ppp_secret(secret, &account.routeros_id, &account.username, &marker)
        })
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "vpn_user_routeros_mismatch"))?;
    if secret.profile.as_deref() != Some(profile) {
        routeros
            .set_ppp_secret_profile(&account.routeros_id, profile)
            .await
            .map_err(|_| {
                api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "vpn_user_profile_unverified",
                )
            })?;
        let after = routeros.read_ppp_secrets().await.map_err(|_| {
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "vpn_user_profile_unverified",
            )
        })?;
        if !after.iter().any(|secret| {
            is_managed_ppp_secret(secret, &account.routeros_id, &account.username, &marker)
                && secret.profile.as_deref() == Some(profile)
        }) {
            return Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "vpn_user_profile_unverified",
            ));
        }
    }
    record_session_audit(
        &state.database,
        &session,
        "edit_user_profile",
        Some(&account.username),
        "success",
        Some(profile),
    )
    .await?;
    Ok(Json(VpnUserMutationResponse {
        username: account.username,
        status: "profile_updated",
    }))
}

async fn change_vpn_user_password(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(request): Json<ChangeVpnUserPasswordRequest>,
) -> Result<Json<VpnUserMutationResponse>, (StatusCode, Json<ApiError>)> {
    let target = username.clone();
    let result = change_vpn_user_password_inner(
        State(state.clone()),
        session.clone(),
        headers,
        Path(username),
        Json(request),
    )
    .await;
    if let Err((status, error)) = &result {
        record_failed_owner_action(
            &state.database,
            &session,
            "change_user_password",
            Some(&target),
            *status,
            error.0.error,
        )
        .await;
    }
    result
}

async fn change_vpn_user_password_inner(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(request): Json<ChangeVpnUserPasswordRequest>,
) -> Result<Json<VpnUserMutationResponse>, (StatusCode, Json<ApiError>)> {
    validate_csrf(&session, &headers).await?;
    require_user_manager(&session).await?;
    if !valid_vpn_username(&username) {
        return Err(api_error(StatusCode::BAD_REQUEST, "vpn_username_invalid"));
    }
    if request.password != request.password_confirmation {
        return Err(api_error(StatusCode::BAD_REQUEST, "passwords_do_not_match"));
    }
    if !profile::portable_inline_password(&request.password) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "profile_credentials_incompatible",
        ));
    }
    let _operation = state.account_lifecycle_lock.lock().await;
    admin_roles::require_current_user_manager(&state, &session).await?;
    let account = sqlx::query_as::<_, StoredVpnAccount>("SELECT account_id, username, routeros_id, status FROM vpn_account WHERE username = ? COLLATE NOCASE")
        .bind(&username).fetch_optional(&state.database).await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_unavailable"))?
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "vpn_user_not_found"))?;
    bulk_users::validate_target_header(&headers, &account)?;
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
    let Some(existing_secret) = secrets.iter().find(|secret| {
        is_managed_ppp_secret(secret, &account.routeros_id, &account.username, &marker)
    }) else {
        return Err(api_error(
            StatusCode::CONFLICT,
            "vpn_user_routeros_mismatch",
        ));
    };
    let was_disabled = existing_secret
        .disabled
        .as_deref()
        .and_then(parse_routeros_bool)
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "vpn_user_routeros_mismatch"))?;
    let password_hash = hash_password(request.password.clone())
        .await
        .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "password_hash_failed"))?;
    let password = Zeroizing::new(request.password.to_string());
    // Block client sign-in/export before a remote write whose result can be ambiguous.
    // An owner can retry this operation to reconcile a pending update safely.
    let pending = sqlx::query("UPDATE vpn_account SET password_update_pending = 1 WHERE account_id = ? AND status = 'active'")
        .bind(&account.account_id).execute(&state.database).await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_password_unverified"))?;
    if pending.rows_affected() != 1 {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "vpn_user_password_unverified",
        ));
    }
    routeros
        .set_ppp_secret_password(&account.routeros_id, password.as_str())
        .await
        .map_err(|_| {
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "vpn_user_password_unverified",
            )
        })?;
    let credential = routeros
        .read_ppp_credential(&account.routeros_id)
        .await
        .map_err(|_| {
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "vpn_user_password_unverified",
            )
        })?;
    if !is_managed_ppp_secret(
        &credential.secret,
        &account.routeros_id,
        &account.username,
        &marker,
    ) || credential
        .secret
        .disabled
        .as_deref()
        .and_then(parse_routeros_bool)
        != Some(was_disabled)
        || credential.password.as_ref().map(|value| value.as_str()) != Some(password.as_str())
    {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "vpn_user_password_unverified",
        ));
    }
    let updated = sqlx::query("UPDATE vpn_account SET password_hash = ?, password_update_pending = 0, updated_at = CURRENT_TIMESTAMP WHERE account_id = ? AND status = 'active'")
        .bind(password_hash).bind(&account.account_id).execute(&state.database).await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_password_unverified"))?;
    if updated.rows_affected() != 1 {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "vpn_user_password_unverified",
        ));
    }
    if request.disconnect_sessions
        && !routeros
            .disconnect_openvpn_sessions(&account.username)
            .await
            .unwrap_or(false)
    {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "vpn_user_password_updated_disconnect_unverified",
        ));
    }
    record_session_audit(
        &state.database,
        &session,
        "change_user_password",
        Some(&account.username),
        "success",
        None,
    )
    .await?;
    Ok(Json(VpnUserMutationResponse {
        username: account.username,
        status: "password_updated",
    }))
}

async fn delete_vpn_user(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ApiError>)> {
    let target = username.clone();
    let result = delete_vpn_user_inner(
        State(state.clone()),
        session.clone(),
        headers,
        Path(username),
    )
    .await;
    if let Err((status, error)) = &result {
        record_failed_owner_action(
            &state.database,
            &session,
            "delete_user",
            Some(&target),
            *status,
            error.0.error,
        )
        .await;
    }
    result
}

async fn delete_vpn_user_inner(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ApiError>)> {
    validate_csrf(&session, &headers).await?;
    require_user_manager(&session).await?;
    if !valid_vpn_username(&username) {
        return Err(api_error(StatusCode::BAD_REQUEST, "vpn_username_invalid"));
    }

    let _operation = state.account_lifecycle_lock.lock().await;
    admin_roles::require_current_user_manager(&state, &session).await?;
    let account = sqlx::query_as::<_, StoredVpnAccount>(
        "SELECT account_id, username, email, routeros_id, status FROM vpn_account WHERE username = ? COLLATE NOCASE",
    )
    .bind(&username)
    .fetch_optional(&state.database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "vpn_user_unavailable"))?
    .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "vpn_user_not_found"))?;
    bulk_users::validate_target_header(&headers, &account)?;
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
    if !is_managed_ppp_secret(
        secret,
        &account.routeros_id,
        &account.username,
        &expected_marker,
    ) {
        return Err(api_error(
            StatusCode::CONFLICT,
            "vpn_user_routeros_mismatch",
        ));
    }

    let revoking = if account.status == "revoking" {
        true
    } else {
        match device_lifecycle::begin_account_revocation_if_clear(
            &state.database,
            &account.account_id,
        )
        .await
        {
            Ok(true) => true,
            Ok(false) => {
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
                false
            }
            Err(_) => {
                return Err(api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "vpn_user_unavailable",
                ));
            }
        }
    };
    if !revoking {
        return Err(api_error(
            StatusCode::CONFLICT,
            "vpn_user_operation_in_progress",
        ));
    }

    let _ = routeros
        .set_ppp_secret_disabled(&account.routeros_id, true)
        .await;
    let disabled = routeros
        .read_ppp_secrets()
        .await
        .map(|secrets| {
            secrets.iter().any(|secret| {
                is_managed_ppp_secret(
                    secret,
                    &account.routeros_id,
                    &account.username,
                    &expected_marker,
                ) && secret.disabled.as_deref().and_then(parse_routeros_bool) == Some(true)
            })
        })
        .unwrap_or(false);
    if !disabled {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "vpn_user_delete_unverified",
        ));
    }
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

    let delete_guard = routeros
        .read_ppp_secrets()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let exact_disabled_secret = delete_guard.iter().any(|secret| {
        is_managed_ppp_secret(
            secret,
            &account.routeros_id,
            &account.username,
            &expected_marker,
        ) && secret.disabled.as_deref().and_then(parse_routeros_bool) == Some(true)
    });
    let conflicting_name = delete_guard.iter().any(|secret| {
        secret
            .name
            .as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case(&account.username))
            && secret.id.as_deref() != Some(account.routeros_id.as_str())
    });
    if !exact_disabled_secret || conflicting_name {
        return Err(api_error(
            StatusCode::CONFLICT,
            "vpn_user_routeros_mismatch",
        ));
    }

    let _ = routeros.delete_ppp_secret(&account.routeros_id).await;
    let secret_absent = match routeros.read_ppp_secrets().await {
        Ok(secrets) => !secrets.iter().any(|current| {
            current.id.as_deref() == Some(account.routeros_id.as_str())
                || current
                    .name
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case(&account.username))
        }),
        Err(()) => false,
    };
    let sessions_absent = routeros
        .disconnect_openvpn_sessions(&account.username)
        .await
        .unwrap_or(false);
    let verified_absent = secret_absent && sessions_absent;
    if !verified_absent {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            if secret_absent {
                "vpn_user_disconnect_unverified"
            } else {
                "vpn_user_delete_unverified"
            },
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
    record_session_audit(
        &state.database,
        &session,
        "delete_user",
        Some(&account.username),
        "success",
        None,
    )
    .await?;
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

/// Operational read-only views. The middleware separately validates durable
/// staff state on every API request before these role checks run.
async fn require_admin_read(session: &Session) -> Result<(), (StatusCode, Json<ApiError>)> {
    match session_user(session).await?.1.as_deref() {
        Some("owner" | "operator" | "viewer") => Ok(()),
        Some(_) => Err(api_error(
            StatusCode::FORBIDDEN,
            "administrator_access_required",
        )),
        None => Err(api_error(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
        )),
    }
}

async fn require_user_manager(session: &Session) -> Result<(), (StatusCode, Json<ApiError>)> {
    match session_user(session).await?.1.as_deref() {
        Some("owner" | "operator") => Ok(()),
        Some(_) => Err(api_error(StatusCode::FORBIDDEN, "user_management_required")),
        None => Err(api_error(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
        )),
    }
}

fn validate_vpn_user_request(
    request: &CreateVpnUserRequest,
    owner_email: &str,
) -> Result<(), (StatusCode, Json<ApiError>)> {
    if !valid_vpn_username(request.username.trim()) {
        return Err(api_error(StatusCode::BAD_REQUEST, "vpn_username_invalid"));
    }
    if !valid_email(request.email.trim()) {
        return Err(api_error(StatusCode::BAD_REQUEST, "vpn_email_invalid"));
    }
    if request.email.trim().eq_ignore_ascii_case(owner_email) {
        return Err(api_error(StatusCode::CONFLICT, "vpn_email_reserved"));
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
        && username.len() <= 27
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
        .bind(&state.owner_email)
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
            client_credential_is_current(&state, &session, &account_id).await?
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

async fn audit_history(
    State(state): State<AppState>,
    session: Session,
    Query(query): Query<AuditHistoryQuery>,
) -> Result<Json<AuditHistoryResponse>, (StatusCode, Json<ApiError>)> {
    require_admin_read(&session).await?;
    audit_history::validate(&query)?;
    let limit = query.limit.unwrap_or(50).clamp(1, 100) as i64;
    let mut rows = audit_history::load(&state.database, &query, limit + 1).await?;
    let has_more = rows.len() > limit as usize;
    rows.truncate(limit as usize);
    let next_before = has_more
        .then(|| rows.last().map(|event| event.id))
        .flatten();
    Ok(Json(AuditHistoryResponse {
        events: rows,
        next_before,
    }))
}

fn sanitize_audit_field(value: &str, max_chars: usize) -> Option<String> {
    let clean: String = value
        .chars()
        .filter(|character| !character.is_control())
        .take(max_chars)
        .collect();
    let clean = clean.trim();
    (!clean.is_empty()).then(|| clean.to_owned())
}

async fn record_audit_event(
    database: &SqlitePool,
    actor: &str,
    actor_role: &str,
    action: &str,
    target: Option<&str>,
    outcome: &str,
    metadata: Option<&str>,
) -> Result<(), ()> {
    let Some(actor) = sanitize_audit_field(actor, 254) else {
        tracing::error!("audit event rejected because actor was empty after sanitization");
        return Err(());
    };
    let actor_role = if management_api::api_actor(&actor) {
        "api"
    } else if matches!(actor_role, "owner" | "operator" | "viewer" | "client") {
        actor_role
    } else {
        "unknown"
    };
    let target = target.and_then(|value| sanitize_audit_field(value, 128));
    let metadata = metadata.and_then(|value| sanitize_audit_field(value, 512));
    let _ = sqlx::query(
        "INSERT INTO portal_audit_event (actor, actor_role, action, target, outcome, metadata) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(actor)
    .bind(actor_role)
    .bind(action)
    .bind(target)
    .bind(outcome)
    .bind(metadata)
    .execute(database)
    .await
    .map_err(|_| {
        tracing::error!("audit event insert failed");
    })?;
    sqlx::query("DELETE FROM portal_audit_event WHERE id NOT IN (SELECT id FROM portal_audit_event ORDER BY id DESC LIMIT 10000)")
        .execute(database)
        .await
        .map_err(|_| {
            tracing::error!("audit retention cleanup failed");
        })?;
    Ok(())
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

fn login_source_rate_limit_key(peer: SocketAddr) -> String {
    let network = match peer.ip() {
        IpAddr::V4(address) => format!("ipv4:{address}"),
        IpAddr::V6(address) => match address.to_ipv4_mapped() {
            Some(mapped) => format!("ipv4:{mapped}"),
            None => {
                let segments = address.segments();
                format!(
                    "ipv6:{:x}:{:x}:{:x}:{:x}::/64",
                    segments[0], segments[1], segments[2], segments[3]
                )
            }
        },
    };
    let digest = Sha256::digest(network.as_bytes());
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    format!("vpn:login:sources:{hex}")
}

fn login_attempt_ttl_needed(count: i64, ttl_seconds: i64) -> bool {
    count == 1 || ttl_seconds < 0
}

fn login_attempt_limit_exceeded(identity_attempts: i64, source_attempts: i64) -> bool {
    identity_attempts > LOGIN_IDENTITY_ATTEMPT_LIMIT || source_attempts > LOGIN_SOURCE_ATTEMPT_LIMIT
}

async fn count_login_attempt(redis: Option<&Pool>, key: &str) -> Result<i64, ()> {
    let Some(redis) = redis else {
        return Ok(0);
    };
    let count = redis.incr::<i64, _>(key).await.map_err(|_| ())?;
    let ttl = if count == 1 {
        -1
    } else {
        redis.ttl::<i64, _>(key).await.map_err(|_| ())?
    };
    if login_attempt_ttl_needed(count, ttl) {
        let _: bool = redis
            .expire(key, LOGIN_ATTEMPT_TTL_SECONDS, None)
            .await
            .map_err(|_| ())?;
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
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    session: Session,
    headers: HeaderMap,
    Json(request): Json<LoginRequest>,
) -> Result<Json<SessionResponse>, (StatusCode, Json<ApiError>)> {
    validate_csrf(&session, &headers).await?;
    let identity = request.identity.trim();
    if identity.is_empty() || identity.len() > 254 || request.password.len() > 1024 {
        return Err(api_error(StatusCode::BAD_REQUEST, "credentials_invalid"));
    }
    let source_rate_limit_key = login_source_rate_limit_key(peer);
    let source_attempts = count_login_attempt(state.redis.as_ref(), &source_rate_limit_key)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "sign_in_unavailable"))?;
    if login_attempt_limit_exceeded(0, source_attempts) {
        record_audit_event(
            &state.database,
            identity,
            "unknown",
            "sign_in",
            Some(identity),
            "rate_limited",
            None,
        )
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "sign_in_unavailable"))?;
        return Err(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_attempts",
        ));
    }

    let rate_limit_key = login_rate_limit_key(identity);
    let attempts = count_login_attempt(state.redis.as_ref(), &rate_limit_key)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "sign_in_unavailable"))?;
    if login_attempt_limit_exceeded(attempts, source_attempts) {
        record_audit_event(
            &state.database,
            identity,
            "unknown",
            "sign_in",
            Some(identity),
            "rate_limited",
            None,
        )
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "sign_in_unavailable"))?;
        return Err(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_attempts",
        ));
    }

    // A login identity must select exactly one account; never prefer an
    // administrator when legacy VPN usernames/emails collide.
    let credentials = sqlx::query_as::<_, StoredCredential>(
        "SELECT CAST(id AS TEXT) AS account_id,email AS user_id,password_hash,'owner' AS role FROM owner_account WHERE email=? COLLATE NOCASE
         UNION ALL SELECT id,email,password_hash,role FROM staff_admin WHERE email=? COLLATE NOCASE AND enabled=1
         UNION ALL SELECT account_id,username,password_hash,'client' FROM vpn_account WHERE status='active' AND password_update_pending=0 AND (expires_at IS NULL OR expires_at>unixepoch()) AND (username=? COLLATE NOCASE OR email=? COLLATE NOCASE) LIMIT 3",
    ).bind(identity).bind(identity).bind(identity).bind(identity)
        .fetch_all(&state.database).await.map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "sign_in_unavailable"))?;
    let credential = if credentials.len() == 1 {
        credentials.into_iter().next()
    } else {
        None
    };

    let hash_to_check = credential.as_ref().map_or_else(
        || state.dummy_password_hash.clone(),
        |value| value.password_hash.clone(),
    );
    let password_valid = verify_password(hash_to_check, request.password).await;
    let failed_role = credential
        .as_ref()
        .map(|value| value.role.clone())
        .unwrap_or_else(|| "unknown".to_owned());
    let Some(credential) = credential.filter(|_| password_valid) else {
        record_audit_event(
            &state.database,
            identity,
            &failed_role,
            "sign_in",
            Some(identity),
            "failure",
            None,
        )
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "sign_in_unavailable"))?;
        return Err(api_error(StatusCode::UNAUTHORIZED, "credentials_invalid"));
    };
    if credential.role == "client" {
        match active_routeros_client_account(&state, &credential.account_id).await {
            Ok(_) => {}
            Err((StatusCode::UNAUTHORIZED, _)) => {
                record_audit_event(
                    &state.database,
                    &credential.user_id,
                    "client",
                    "sign_in",
                    Some(&credential.user_id),
                    "failure",
                    Some("router_account_unavailable"),
                )
                .await
                .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "sign_in_unavailable"))?;
                return Err(api_error(StatusCode::UNAUTHORIZED, "credentials_invalid"));
            }
            Err(error) => {
                record_audit_event(
                    &state.database,
                    &credential.user_id,
                    "client",
                    "sign_in",
                    Some(&credential.user_id),
                    "failure",
                    Some("router_unavailable"),
                )
                .await
                .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "sign_in_unavailable"))?;
                return Err(error);
            }
        }
    }
    clear_login_attempts(state.redis.as_ref(), &rate_limit_key)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "sign_in_unavailable"))?;
    // Keep the aggregate peer budget until its TTL expires. A valid account
    // must not let a caller reset guesses against other identities.

    owner_security::retire_session(&state, &session).await?;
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
    session
        .insert(
            SESSION_CREDENTIAL_STAMP,
            credential_stamp(&credential.password_hash),
        )
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?;
    let csrf = new_csrf_token();
    session
        .insert(SESSION_CSRF, csrf.clone())
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?;
    if admin_roles::is_staff(&credential.role)
        && let Err(error) = admin_roles::register_session(&state, &session, &credential).await
    {
        let _ = session.flush().await;
        return Err(error);
    }
    if credential.role == "owner"
        && let Err(error) =
            owner_security::register_password_session(&state, &session, &headers).await
    {
        let _ = session.flush().await;
        return Err(error);
    }
    if record_session_audit(
        &state.database,
        &session,
        "sign_in",
        Some(&credential.user_id),
        "success",
        None,
    )
    .await
    .is_err()
    {
        let _ = owner_security::retire_session(&state, &session).await;
        let _ = session.flush().await;
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "sign_in_unavailable",
        ));
    }

    Ok(Json(SessionResponse {
        authenticated: true,
        user_id: Some(credential.user_id),
        role: Some(credential.role),
        csrf_token: csrf,
    }))
}

async fn delete_session(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
) -> Result<StatusCode, (StatusCode, Json<ApiError>)> {
    validate_csrf(&session, &headers).await?;
    let actor = session_user(&session).await?;
    owner_security::retire_session(&state, &session).await?;
    session
        .flush()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"))?;
    if let (Some(actor), role) = actor {
        record_audit_event(
            &state.database,
            &actor,
            role.as_deref().unwrap_or("unknown"),
            "sign_out",
            Some(&actor),
            "success",
            None,
        )
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "audit_history_unavailable"))?;
    }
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

async fn record_session_audit(
    database: &SqlitePool,
    session: &Session,
    action: &str,
    target: Option<&str>,
    outcome: &str,
    metadata: Option<&str>,
) -> Result<(), (StatusCode, Json<ApiError>)> {
    let (actor, role) = session_user(session).await?;
    let actor =
        actor.ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "authentication_required"))?;
    record_audit_event(
        database,
        &actor,
        role.as_deref().unwrap_or("unknown"),
        action,
        target,
        outcome,
        metadata,
    )
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "audit_history_unavailable"))
}

async fn record_failed_owner_action(
    database: &SqlitePool,
    session: &Session,
    action: &str,
    target: Option<&str>,
    status: StatusCode,
    error_code: &'static str,
) {
    let Ok((Some(actor), Some(role))) = session_user(session).await else {
        return;
    };
    if !matches!(role.as_str(), "owner" | "operator") {
        return;
    }
    let metadata = format!("http_status={};error={error_code}", status.as_u16());
    let _ = record_audit_event(
        database,
        &actor,
        &role,
        action,
        target,
        "failure",
        Some(&metadata),
    )
    .await;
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
    process_security::protect_database(&config.database_path)?;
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
    process_security::protect_database(&config.database_path)?;
    sqlx::migrate!().run(&database).await?;

    let profile_vault = match &config.profile_encryption_key_file {
        Some(path) => {
            let key = Zeroizing::new(
                tokio::fs::read(path)
                    .await
                    .map_err(|_| ConfigError::ProfileEncryptionKeyInvalid)?,
            );
            Some(Arc::new(
                profile_vault::ProfileVault::new(&key)
                    .map_err(|_| ConfigError::ProfileEncryptionKeyInvalid)?,
            ))
        }
        None => None,
    };

    let redis_config =
        RedisConfig::from_url(&config.redis_url).map_err(|_| ConfigError::InvalidRedisConfig)?;
    let redis = redis_pool(redis_config, 6).map_err(|_| ConfigError::InvalidRedisConfig)?;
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
    if config.device_lifecycle_enabled && routeros.is_none() {
        return Err(Box::new(ConfigError::DeviceLifecycleRequiresRouterOs));
    }
    let device_backend: Option<Arc<dyn device_http::DeviceLifecycleBackend>> =
        routeros.as_ref().map(|routeros| {
            Arc::new(routeros_device::RouterOsDeviceLifecycleBackend::new(
                routeros.clone(),
                config.openvpn_public_host.clone(),
                config.device_lifecycle_enabled,
            )) as Arc<dyn device_http::DeviceLifecycleBackend>
        });
    Ok(AppState {
        database,
        redis: Some(redis),
        routeros,
        owner_email: config.owner_email.clone(),
        owner_security: config.owner_security.clone(),
        openvpn_public_host: config.openvpn_public_host.clone(),
        profile_vault,
        device_backend,
        openvpn_setup: config.openvpn_setup.clone(),
        setup_token: Arc::new(Mutex::new(config.setup_token.clone())),
        account_lifecycle_lock: Arc::new(Mutex::new(())),
        routeros_setup_lock: Arc::new(Mutex::new(())),
        readiness: Arc::new(Mutex::new(None)),
        telegram: Arc::new(telegram_notifications::Notifications::from_env()),
        api_access: Arc::new(crate::management_api::ApiAccess::default()),
        dummy_password_hash,
    })
}

fn redis_performance_config() -> PerformanceConfig {
    PerformanceConfig {
        default_command_timeout: Duration::from_secs(5),
        ..PerformanceConfig::default()
    }
}

fn redis_pool(
    config: RedisConfig,
    size: usize,
) -> Result<Pool, tower_sessions_redis_store::fred::error::Error> {
    // A disconnected connection must keep retrying after startup. Every
    // command still has its own five-second deadline while Redis is absent.
    let mut reconnect = ReconnectPolicy::new_exponential(0, 250, 3000, 2);
    reconnect.set_jitter(100);
    let connection = ConnectionConfig {
        max_command_buffer_len: 256,
        ..ConnectionConfig::default()
    };
    Pool::new(
        config,
        Some(redis_performance_config()),
        Some(connection),
        Some(reconnect),
        size,
    )
}

async fn read_bounded_routeros_body(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, ()> {
    if response
        .content_length()
        .is_some_and(|length| length > max_bytes as u64)
    {
        return Err(());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(max_bytes.min(16 * 1024)));
    while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
        if chunk.len() > max_bytes.saturating_sub(bytes.len()) {
            return Err(());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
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
        if let Some(address) = settings.connect_address {
            let host = settings
                .base_url
                .host_str()
                .ok_or(ConfigError::RouterOsUrlInvalid)?;
            let port = settings.base_url.port_or_known_default().unwrap_or(443);
            builder = builder.resolve_to_addrs(host, &[SocketAddr::new(address, port)]);
        }
        let http = builder
            .build()
            .map_err(|_| ConfigError::RouterOsHttpClientInvalid)?;
        Ok(Self {
            base_url: settings.base_url.clone(),
            username: settings.username.clone(),
            password: settings.password.clone(),
            http,
            wan_interface: settings.wan_interface.clone(),
        })
    }

    async fn get_json<T>(&self, resource: &str, properties: &str) -> Result<T, ()>
    where
        T: for<'de> Deserialize<'de>,
    {
        self.get_json_diagnostic(resource, properties)
            .await
            .map_err(|_| ())
    }

    async fn get_json_diagnostic<T>(
        &self,
        resource: &str,
        properties: &str,
    ) -> Result<T, RouterReadError>
    where
        T: for<'de> Deserialize<'de>,
    {
        const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
        let url = self
            .base_url
            .join(resource)
            .map_err(|_| RouterReadError::InvalidResponse)?;
        // Only idempotent REST reads receive one bounded retry. Authentication,
        // rate limits and malformed data need operator attention, not repetition.
        tokio::time::timeout(Duration::from_secs(8), async {
            for attempt in 0..2 {
                let result = self
                    .http
                    .get(url.clone())
                    .basic_auth(&self.username, Some(self.password.as_str()))
                    .query(&[(".proplist", properties)])
                    .header(header::ACCEPT, "application/json")
                    .send()
                    .await;
                let response = match result {
                    Ok(response) if response.status().is_success() => response,
                    Ok(response) => {
                        let error = RouterReadError::from_status(response.status());
                        if attempt == 0 && error.retryable() {
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            continue;
                        }
                        return Err(error);
                    }
                    Err(_) => {
                        if attempt == 0 {
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            continue;
                        }
                        return Err(RouterReadError::Transport);
                    }
                };
                let bytes = read_bounded_routeros_body(response, MAX_RESPONSE_BYTES)
                    .await
                    .map_err(|_| RouterReadError::InvalidResponse)?;
                return serde_json::from_slice(&bytes)
                    .map_err(|_| RouterReadError::InvalidResponse);
            }
            Err(RouterReadError::Transport)
        })
        .await
        .unwrap_or(Err(RouterReadError::Transport))
    }

    async fn get_single_json<T>(&self, resource: &str, properties: &str) -> Result<T, ()>
    where
        T: for<'de> Deserialize<'de>,
    {
        let value = self
            .get_json::<serde_json::Value>(resource, properties)
            .await?;
        deserialize_single_routeros_record(value)
    }

    async fn check_connectivity(&self) -> Result<(), ()> {
        self.check_connectivity_diagnostic().await.map_err(|_| ())
    }

    async fn check_connectivity_diagnostic(&self) -> Result<(), RouterReadError> {
        let resource = self
            .get_json_diagnostic::<serde_json::Value>("system/resource", "board-name")
            .await?;
        let resource = deserialize_single_routeros_record::<RouterResource>(resource)
            .map_err(|_| RouterReadError::InvalidResponse)?;
        if resource
            .model
            .as_deref()
            .is_some_and(|name| !name.trim().is_empty())
        {
            Ok(())
        } else {
            Err(RouterReadError::InvalidResponse)
        }
    }

    async fn write_json<T: Serialize>(
        &self,
        method: Method,
        url: Url,
        body: Option<&T>,
    ) -> Result<(), ()> {
        const MAX_RESPONSE_BYTES: usize = 64 * 1024;
        let mut request = self
            .http
            .request(method, url)
            .basic_auth(&self.username, Some(self.password.as_str()))
            .header(header::ACCEPT, "application/json");
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.map_err(|_| ())?;
        if !response.status().is_success() {
            return Err(());
        }
        read_bounded_routeros_body(response, MAX_RESPONSE_BYTES).await?;
        Ok(())
    }

    async fn write_setup_resource<T: Serialize>(
        &self,
        method: Method,
        resource: &str,
        id: Option<&str>,
        body: &T,
    ) -> Result<(), ()> {
        let mut url = self.base_url.join(resource).map_err(|_| ())?;
        if let Some(id) = id {
            if !valid_routeros_id(id) {
                return Err(());
            }
            url.path_segments_mut().map_err(|_| ())?.push(id);
        }
        self.write_json(method, url, Some(body)).await
    }

    async fn read_ppp_secrets(&self) -> Result<Vec<RouterPppSecret>, ()> {
        self.get_json("ppp/secret", ".id,name,service,profile,disabled,comment")
            .await
    }

    async fn read_ppp_profiles(&self) -> Result<Vec<String>, ()> {
        let profiles = self
            .get_json::<Vec<RouterPppProfile>>("ppp/profile", "name")
            .await?;
        let mut names: Vec<String> = profiles
            .into_iter()
            .filter_map(|profile| profile.name)
            .filter(|name| {
                !name.is_empty() && name.len() <= 128 && !name.chars().any(char::is_control)
            })
            .collect();
        names.sort();
        names.dedup();
        Ok(names)
    }

    async fn read_ppp_credential(&self, id: &str) -> Result<RouterPppCredential, ()> {
        const MAX_BYTES: usize = 4096;
        if !valid_routeros_id(id) {
            return Err(());
        }
        let mut url = self.base_url.join("ppp/secret").map_err(|_| ())?;
        url.path_segments_mut().map_err(|_| ())?.push(id);
        let mut response = self
            .http
            .get(url)
            .basic_auth(&self.username, Some(self.password.as_str()))
            .query(&[(
                ".proplist",
                ".id,name,service,disabled,comment,password,profile",
            )])
            .header(header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| ())?;
        if !response.status().is_success()
            || response
                .content_length()
                .is_some_and(|size| size > MAX_BYTES as u64)
        {
            return Err(());
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_BYTES));
        while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
            if chunk.len() > MAX_BYTES.saturating_sub(bytes.len()) {
                return Err(());
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| ())
    }

    async fn read_active_sessions(&self) -> Result<Vec<RouterActiveVpnSession>, ()> {
        const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
        let url = self.base_url.join("ppp/active/print").map_err(|_| ())?;
        let response = self.http.post(url)
            .basic_auth(&self.username, Some(self.password.as_str()))
            .header(header::ACCEPT, "application/json")
            .json(&serde_json::json!({".proplist":".id,name,service,uptime,address,caller-id,encoding,bytes"}))
            .send().await.map_err(|_| ())?;
        if !response.status().is_success() {
            return Err(());
        }
        let bytes = read_bounded_routeros_body(response, MAX_RESPONSE_BYTES).await?;
        let sessions: Vec<RouterActiveVpnSession> =
            serde_json::from_slice(&bytes).map_err(|_| ())?;
        if sessions.iter().any(|session| {
            !session.id.as_deref().is_some_and(valid_routeros_id)
                || session.name.as_deref().is_none_or(str::is_empty)
                || session.service.as_deref().is_none_or(str::is_empty)
        }) {
            return Err(());
        }
        Ok(sessions)
    }

    async fn read_ovpn_servers(&self) -> Result<Vec<RouterOpenVpnServer>, ()> {
        self.get_json(
            "interface/ovpn-server/server",
            ".id,name,disabled,protocol,port,mode,tls-version,auth,cipher,certificate,default-profile,require-client-certificate,push-routes,comment",
        )
        .await
    }

    async fn read_openvpn_setup_snapshot(&self) -> Result<OpenVpnSetupSnapshot, ()> {
        let (pools, profiles, servers, addresses, routes, active_sessions) = tokio::try_join!(
            self.get_json::<Vec<RouterIpPool>>("ip/pool", ".id,name,ranges"),
            self.get_json::<Vec<RouterPppProfile>>(
                "ppp/profile",
                ".id,name,local-address,remote-address,comment"
            ),
            self.read_ovpn_servers(),
            self.get_json::<Vec<RouterIpAddress>>("ip/address", "address,disabled,dynamic"),
            self.get_json::<Vec<RouterIpRoute>>(
                "ip/route",
                "dst-address,disabled,active,blackhole"
            ),
            self.read_active_sessions(),
        )?;
        Ok(OpenVpnSetupSnapshot {
            pools,
            profiles,
            servers,
            addresses,
            routes,
            active_sessions: active_sessions
                .iter()
                .filter(|session| is_openvpn_active(session.service.as_deref()))
                .count(),
        })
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

    async fn set_ppp_secret_disabled(&self, id: &str, disabled: bool) -> Result<(), ()> {
        if !valid_routeros_id(id) {
            return Err(());
        }
        let mut url = self.base_url.join("ppp/secret").map_err(|_| ())?;
        url.path_segments_mut().map_err(|_| ())?.push(id);
        let body = serde_json::json!({"disabled": disabled});
        self.write_json(Method::PATCH, url, Some(&body)).await
    }

    async fn set_ppp_secret_password(&self, id: &str, password: &str) -> Result<(), ()> {
        if !valid_routeros_id(id) || password.is_empty() || password.chars().any(char::is_control) {
            return Err(());
        }
        let mut url = self.base_url.join("ppp/secret").map_err(|_| ())?;
        url.path_segments_mut().map_err(|_| ())?.push(id);
        let body = serde_json::json!({"password": password});
        self.write_json(Method::PATCH, url, Some(&body)).await
    }

    async fn set_ppp_secret_profile(&self, id: &str, profile: &str) -> Result<(), ()> {
        if !valid_routeros_id(id)
            || profile.is_empty()
            || profile.len() > 128
            || profile.chars().any(char::is_control)
        {
            return Err(());
        }
        let mut url = self.base_url.join("ppp/secret").map_err(|_| ())?;
        url.path_segments_mut().map_err(|_| ())?.push(id);
        let body = serde_json::json!({"profile": profile});
        self.write_json(Method::PATCH, url, Some(&body)).await
    }

    async fn delete_active_session(&self, id: &str) -> Result<(), ()> {
        if !valid_routeros_id(id) {
            return Err(());
        }
        let mut url = self.base_url.join("ppp/active").map_err(|_| ())?;
        url.path_segments_mut().map_err(|_| ())?.push(id);
        self.write_json::<serde_json::Value>(Method::DELETE, url, None)
            .await
    }

    async fn disconnect_openvpn_sessions(&self, username: &str) -> Result<bool, ()> {
        // RouterOS can acknowledge removal before the PPP session disappears.
        // Verify absence for a bounded interval; never report success from the
        // DELETE response alone or disconnect unrelated PPP services.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut requested_ids = HashSet::new();
        loop {
            if tokio::time::Instant::now() >= deadline {
                return Ok(false);
            }
            let Ok(sessions) = tokio::time::timeout_at(deadline, self.read_active_sessions()).await
            else {
                return Ok(false);
            };
            let sessions = sessions?;
            let matching: Vec<_> = sessions
                .iter()
                .filter(|session| {
                    session.name.as_deref() == Some(username)
                        && is_openvpn_active(session.service.as_deref())
                })
                .collect();
            if matching.is_empty() {
                return Ok(true);
            }
            for session in matching {
                let id = session
                    .id
                    .as_deref()
                    .filter(|id| valid_routeros_id(id))
                    .ok_or(())?;
                if requested_ids.insert(id.to_owned()) {
                    // A lost response is ambiguous: read back instead of
                    // assuming failure or repeatedly removing the same ID.
                    if tokio::time::timeout_at(deadline, self.delete_active_session(id))
                        .await
                        .is_err()
                    {
                        return Ok(false);
                    }
                }
            }
            tokio::time::sleep_until(
                deadline.min(tokio::time::Instant::now() + Duration::from_millis(250)),
            )
            .await;
        }
    }

    async fn read_wan_counters(&self) -> Option<WanByteCounters> {
        let interface = self.wan_interface.as_deref()?;
        let url = self.base_url.join("interface").ok()?;
        let response = self
            .http
            .get(url)
            .basic_auth(&self.username, Some(self.password.as_str()))
            .query(&[(".proplist", "name,tx-byte,rx-byte"), ("name", interface)])
            .header(header::ACCEPT, "application/json")
            .timeout(Duration::from_secs(3))
            .send()
            .await
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        let bytes = read_bounded_routeros_body(response, 64 * 1024).await.ok()?;
        let records = serde_json::from_slice::<Vec<RouterInterfaceCounters>>(&bytes).ok()?;
        project_wan_counters(records, interface)
    }

    async fn read_inventory(&self) -> Result<RouterInventoryResponse, ()> {
        let (resource, servers, mut sessions, users, certificate_settings, wan_counters) = tokio::try_join!(
            self.get_single_json::<RouterResource>(
                "system/resource",
                "board-name,architecture-name,version,uptime,cpu-load,free-memory,total-memory"
            ),
            self.get_json::<Vec<RouterOpenVpnServer>>(
                "interface/ovpn-server/server",
                "name,disabled,protocol,port,mode,tls-version,auth,cipher,certificate,default-profile,require-client-certificate"
            ),
            self.read_active_sessions(),
            self.get_json::<Vec<RouterPppSecret>>(
                "ppp/secret",
                "name,service,profile,disabled,comment"
            ),
            self.get_single_json::<RouterCertificateSettings>(
                "certificate/settings",
                "crl-use,crl-download"
            ),
            async { Ok::<_, ()>(self.read_wan_counters().await) },
        )?;
        // PPP active does not support `stats` on RouterOS 7.25.3. Bind
        // counters through the server-interface user field, never guessed names.
        if sessions
            .iter()
            .any(|session| is_openvpn_active(session.service.as_deref()))
        {
            let counters = tokio::time::timeout(Duration::from_secs(3), async {
                tokio::try_join!(
                    self.get_json::<Vec<RouterOpenVpnInterface>>(
                        "interface/ovpn-server",
                        "name,user,running"
                    ),
                    self.get_json::<Vec<RouterInterfaceCounters>>(
                        "interface",
                        "name,tx-byte,rx-byte"
                    )
                )
            })
            .await;
            if let Ok(Ok((interfaces, counters))) = counters {
                bind_session_counters(&mut sessions, &interfaces, &counters);
            }
        }
        // HTTP CRL serving is a separate RouterOS webserver setting. Treat it
        // as best-effort so an older or restricted RouterOS REST identity does
        // not make the rest of the owner inventory unavailable.
        let webserver_settings = self
            .get_json::<serde_json::Value>("ip/service/webserver", "crl-plain")
            .await
            .ok();
        let mut inventory = map_router_inventory(
            vec![resource],
            servers,
            sessions,
            users,
            vec![certificate_settings],
            webserver_settings,
        )?;
        inventory.available_profiles = self.read_ppp_profiles().await.ok();
        if let Some(counters) = wan_counters {
            inventory.router.wan_tx_bytes = counters.tx_bytes.map(|value| value.to_string());
            inventory.router.wan_rx_bytes = counters.rx_bytes.map(|value| value.to_string());
        }
        Ok(inventory)
    }
}

fn bind_session_counters(
    sessions: &mut [RouterActiveVpnSession],
    interfaces: &[RouterOpenVpnInterface],
    counters: &[RouterInterfaceCounters],
) {
    let mut counts = HashMap::<String, usize>::new();
    for session in sessions
        .iter()
        .filter(|s| is_openvpn_active(s.service.as_deref()))
    {
        if let Some(name) = &session.name {
            *counts.entry(name.clone()).or_default() += 1;
        }
    }
    for session in sessions
        .iter_mut()
        .filter(|s| is_openvpn_active(s.service.as_deref()))
    {
        let Some(user) = session.name.as_deref() else {
            continue;
        };
        if counts.get(user) != Some(&1) {
            session.bytes = None;
            continue;
        }
        let matching: Vec<_> = interfaces
            .iter()
            .filter(|i| {
                i.user.as_deref() == Some(user)
                    && i.running.as_deref().and_then(parse_routeros_bool) == Some(true)
            })
            .collect();
        if matching.len() != 1 {
            continue;
        }
        let Some(name) = matching[0].name.as_deref() else {
            continue;
        };
        let matching: Vec<_> = counters
            .iter()
            .filter(|c| c.name.as_deref() == Some(name))
            .collect();
        if matching.len() != 1 {
            continue;
        }
        if let (Some(tx), Some(rx)) = (
            parse_byte_counter(matching[0].tx_bytes.as_deref()),
            parse_byte_counter(matching[0].rx_bytes.as_deref()),
        ) {
            session.bytes = Some(format!("{tx}/{rx}"));
        }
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
        || !server_is_portal_ready(server)
    {
        return None;
    }
    Some(server)
}

fn server_is_portal_ready(server: &RouterOpenVpnServer) -> bool {
    let configured_reference = |value: Option<&str>| {
        value.is_some_and(|value| {
            !value.trim().is_empty() && !value.trim().eq_ignore_ascii_case("none")
        })
    };
    server
        .name
        .as_deref()
        .is_some_and(|name| !name.trim().is_empty())
        && server
            .port
            .as_deref()
            .and_then(|port| port.parse::<u16>().ok())
            .is_some_and(|port| port > 0)
        && server
            .require_client_certificate
            .as_deref()
            .and_then(parse_routeros_bool)
            .is_some()
        && configured_reference(server.certificate.as_deref())
        && configured_reference(server.default_profile.as_deref())
        && server.protocol.as_deref().is_some_and(|protocol| {
            server.mode.as_deref().is_some_and(|mode| {
                server.cipher.as_deref().is_some_and(|cipher| {
                    server.auth.as_deref().is_some_and(|authentication| {
                        server.tls_version.as_deref().is_some_and(|tls_version| {
                            profile::server_settings_supported(
                                protocol,
                                mode,
                                cipher,
                                authentication,
                                tls_version,
                            )
                        })
                    })
                })
            })
        })
}

fn routeros_setup_plan(
    settings: &routeros_setup::Settings,
    snapshot: &OpenVpnSetupSnapshot,
) -> OpenVpnSetupPlanResponse {
    use routeros_setup::{MANAGED_COMMENT, POOL_NAME, PROFILE_NAME, SERVER_NAME};

    let mut actions = Vec::new();
    let mut conflicts = Vec::new();
    let mut notes = vec![
        "Firewall, NAT, routes, certificates, and RouterOS accounts are not changed by this plan."
            .to_owned(),
        format!(
            "Confirm that inbound {} port {} is already permitted by the router and upstream network.",
            settings.protocol.as_str(),
            settings.port
        ),
    ];

    for address in &snapshot.addresses {
        if address.disabled.as_deref().and_then(parse_routeros_bool) == Some(true) {
            continue;
        }
        if let Some(network) = address
            .address
            .as_deref()
            .and_then(routeros_setup::Ipv4Network::parse)
            && network.overlaps(settings.tunnel)
        {
            conflicts
                .push("The tunnel subnet overlaps an existing RouterOS IP address.".to_owned());
            break;
        }
    }
    for route in &snapshot.routes {
        if route.disabled.as_deref().and_then(parse_routeros_bool) == Some(true)
            || route.active.as_deref().and_then(parse_routeros_bool) == Some(false)
            || route.blackhole.as_deref().and_then(parse_routeros_bool) == Some(true)
        {
            continue;
        }
        if let Some(network) = route
            .destination
            .as_deref()
            .and_then(routeros_setup::Ipv4Network::parse)
            && network.prefix() > 0
            && network.overlaps(settings.tunnel)
        {
            conflicts.push("The tunnel subnet overlaps an existing RouterOS route.".to_owned());
            break;
        }
    }

    for pushed in &settings.push_routes {
        let address_network = snapshot.addresses.iter().any(|address| {
            address.disabled.as_deref().and_then(parse_routeros_bool) != Some(true)
                && address
                    .address
                    .as_deref()
                    .and_then(routeros_setup::Ipv4Network::parse)
                    .is_some_and(|network| network.contains_network(*pushed))
        });
        let routed = snapshot.routes.iter().any(|route| {
            route.disabled.as_deref().and_then(parse_routeros_bool) != Some(true)
                && route.active.as_deref().and_then(parse_routeros_bool) != Some(false)
                && route.blackhole.as_deref().and_then(parse_routeros_bool) != Some(true)
                && route
                    .destination
                    .as_deref()
                    .and_then(routeros_setup::Ipv4Network::parse)
                    .is_some_and(|network| network.contains_network(*pushed))
        });
        if !address_network && !routed {
            conflicts.push(format!(
                "Pushed route {} is not covered by an active RouterOS address or route.",
                pushed.cidr()
            ));
        }
    }

    let pool_records: Vec<_> = snapshot
        .pools
        .iter()
        .filter(|pool| pool.name.as_deref() == Some(POOL_NAME))
        .collect();
    match pool_records.as_slice() {
        [] => actions.push(format!("Create IP pool {POOL_NAME}")),
        [pool] if pool.ranges.as_deref() == Some(settings.pool_ranges().as_str()) => {}
        [_] => conflicts.push(format!(
            "IP pool {POOL_NAME} already exists with different ranges; it has no ownership marker and will not be changed."
        )),
        _ => conflicts.push(format!("IP pool name {POOL_NAME} is duplicated.")),
    }

    let profile_records: Vec<_> = snapshot
        .profiles
        .iter()
        .filter(|profile| profile.name.as_deref() == Some(PROFILE_NAME))
        .collect();
    match profile_records.as_slice() {
        [] => actions.push(format!("Create PPP profile {PROFILE_NAME}")),
        [profile] => {
            let matches = profile.local_address.as_deref()
                == Some(settings.local_address.to_string().as_str())
                && profile.remote_address.as_deref() == Some(POOL_NAME);
            if !matches {
                if profile.comment.as_deref() == Some(MANAGED_COMMENT) {
                    actions.push(format!("Update managed PPP profile {PROFILE_NAME}"));
                } else {
                    conflicts.push(format!(
                        "PPP profile {PROFILE_NAME} differs from the requested setup and is not marked as portal-managed."
                    ));
                }
            }
        }
        _ => conflicts.push(format!("PPP profile name {PROFILE_NAME} is duplicated.")),
    }

    let server_records: Vec<_> = snapshot
        .servers
        .iter()
        .filter(|server| server.name.as_deref() == Some(SERVER_NAME))
        .collect();
    let enabled_servers: Vec<_> = snapshot
        .servers
        .iter()
        .filter(|server| server.disabled.as_deref().and_then(parse_routeros_bool) == Some(false))
        .collect();
    if enabled_servers
        .iter()
        .any(|server| server.name.as_deref() != Some(SERVER_NAME))
    {
        conflicts.push(
            "Another OpenVPN server is enabled; the setup will not disable or alter it.".to_owned(),
        );
    }
    match server_records.as_slice() {
        [] => actions.push(format!("Create enabled OVPN server {SERVER_NAME}")),
        [server] => {
            let routes_match =
                normalize_routeros_routes(server.push_routes.as_deref()) == settings.push_routes;
            let matches = server.disabled.as_deref().and_then(parse_routeros_bool) == Some(false)
                && server.protocol.as_deref() == Some(settings.protocol.as_str())
                && server.port.as_deref() == Some(settings.port.to_string().as_str())
                && server.mode.as_deref() == Some("ip")
                && server.tls_version.as_deref() == Some("only-1.2")
                && server.auth.as_deref() == Some("sha256")
                && server.cipher.as_deref() == Some("aes256-gcm")
                && server.certificate.as_deref() == Some(settings.certificate.as_str())
                && server.default_profile.as_deref() == Some(PROFILE_NAME)
                && server
                    .require_client_certificate
                    .as_deref()
                    .and_then(parse_routeros_bool)
                    == Some(false)
                && routes_match;
            if !matches {
                if server.comment.as_deref() == Some(MANAGED_COMMENT) {
                    actions.push(format!("Update managed OVPN server {SERVER_NAME}"));
                } else {
                    conflicts.push(format!(
                        "OVPN server {SERVER_NAME} differs from the requested setup and is not marked as portal-managed."
                    ));
                }
            } else if server.comment.as_deref() != Some(MANAGED_COMMENT) {
                notes.push(format!(
                    "Existing OVPN server {SERVER_NAME} matches the requested values and will be read-only adopted."
                ));
            }
        }
        _ => conflicts.push(format!("OVPN server name {SERVER_NAME} is duplicated.")),
    }

    if !actions.is_empty() && snapshot.active_sessions > 0 {
        conflicts.push(
            "Active PPP sessions were found; setup changes are paused to avoid disconnecting users."
                .to_owned(),
        );
    }

    let plan_id = serde_json::to_vec(&(settings, snapshot))
        .ok()
        .map(|payload| {
            Sha256::digest(payload)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        });
    let ready = actions.is_empty() && conflicts.is_empty();
    OpenVpnSetupPlanResponse {
        configured: true,
        backend_ready: ready,
        applicable: !actions.is_empty() && conflicts.is_empty() && plan_id.is_some(),
        plan_id,
        actions,
        conflicts,
        notes,
    }
}

fn normalize_routeros_routes(value: Option<&str>) -> Vec<routeros_setup::Ipv4Network> {
    value
        .unwrap_or_default()
        .split(',')
        .filter_map(|route| {
            let route = route.trim();
            if route.is_empty() {
                return None;
            }
            if route.contains('/') {
                return routeros_setup::Ipv4Network::parse(route);
            }
            let (address, mask) = route.split_once(' ')?;
            let mask = mask.trim().parse::<std::net::Ipv4Addr>().ok()?;
            let bits = u32::from(mask);
            let prefix = bits.leading_ones() as u8;
            if bits
                != (if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                })
            {
                return None;
            }
            routeros_setup::Ipv4Network::parse(&format!("{address}/{prefix}"))
        })
        .collect()
}

fn routeros_pool_matches(
    snapshot: &OpenVpnSetupSnapshot,
    settings: &routeros_setup::Settings,
) -> bool {
    use routeros_setup::POOL_NAME;
    let mut matching = snapshot
        .pools
        .iter()
        .filter(|pool| pool.name.as_deref() == Some(POOL_NAME));
    matching.next().is_some_and(|pool| {
        pool.ranges.as_deref() == Some(settings.pool_ranges().as_str()) && matching.next().is_none()
    })
}

fn routeros_profile_matches(
    snapshot: &OpenVpnSetupSnapshot,
    settings: &routeros_setup::Settings,
) -> bool {
    use routeros_setup::{POOL_NAME, PROFILE_NAME};
    let mut matching = snapshot
        .profiles
        .iter()
        .filter(|profile| profile.name.as_deref() == Some(PROFILE_NAME));
    matching.next().is_some_and(|profile| {
        profile.local_address.as_deref() == Some(settings.local_address.to_string().as_str())
            && profile.remote_address.as_deref() == Some(POOL_NAME)
            && matching.next().is_none()
    })
}

fn routeros_server_matches(
    snapshot: &OpenVpnSetupSnapshot,
    settings: &routeros_setup::Settings,
) -> bool {
    use routeros_setup::{PROFILE_NAME, SERVER_NAME};
    let mut matching = snapshot
        .servers
        .iter()
        .filter(|server| server.name.as_deref() == Some(SERVER_NAME));
    matching.next().is_some_and(|server| {
        server.disabled.as_deref().and_then(parse_routeros_bool) == Some(false)
            && server.protocol.as_deref() == Some(settings.protocol.as_str())
            && server.port.as_deref() == Some(settings.port.to_string().as_str())
            && server.mode.as_deref() == Some("ip")
            && server.tls_version.as_deref() == Some("only-1.2")
            && server.auth.as_deref() == Some("sha256")
            && server.cipher.as_deref() == Some("aes256-gcm")
            && server.certificate.as_deref() == Some(settings.certificate.as_str())
            && server.default_profile.as_deref() == Some(PROFILE_NAME)
            && server
                .require_client_certificate
                .as_deref()
                .and_then(parse_routeros_bool)
                == Some(false)
            && normalize_routeros_routes(server.push_routes.as_deref()) == settings.push_routes
            && matching.next().is_none()
    })
}

async fn apply_openvpn_setup(
    routeros: &RouterOsClient,
    settings: &routeros_setup::Settings,
    initial: &OpenVpnSetupSnapshot,
) -> Result<(), ()> {
    use routeros_setup::{MANAGED_COMMENT, POOL_NAME, PROFILE_NAME, SERVER_NAME};

    let mut snapshot = initial.clone();
    if !routeros_pool_matches(&snapshot, settings) {
        let body = serde_json::json!({"name": POOL_NAME, "ranges": settings.pool_ranges()});
        routeros
            .write_setup_resource(Method::PUT, "ip/pool", None, &body)
            .await?;
        snapshot = routeros.read_openvpn_setup_snapshot().await?;
        if !routeros_pool_matches(&snapshot, settings) {
            return Err(());
        }
    }

    if !routeros_profile_matches(&snapshot, settings) {
        let existing = snapshot
            .profiles
            .iter()
            .find(|profile| profile.name.as_deref() == Some(PROFILE_NAME));
        let body = serde_json::json!({
            "name": PROFILE_NAME,
            "local-address": settings.local_address.to_string(),
            "remote-address": POOL_NAME,
            "comment": MANAGED_COMMENT,
            "only-one": "yes",
            "change-tcp-mss": "yes",
            "use-ipv6": "no"
        });
        if let Some(profile) = existing {
            if profile.comment.as_deref() != Some(MANAGED_COMMENT) {
                return Err(());
            }
            let id = profile.id.as_deref().ok_or(())?;
            routeros
                .write_setup_resource(
                    Method::PATCH,
                    "ppp/profile",
                    Some(id),
                    &serde_json::json!({
                        "local-address": settings.local_address.to_string(),
                        "remote-address": POOL_NAME,
                        "comment": MANAGED_COMMENT,
                        "only-one": "yes",
                        "change-tcp-mss": "yes",
                        "use-ipv6": "no"
                    }),
                )
                .await?;
        } else {
            routeros
                .write_setup_resource(Method::PUT, "ppp/profile", None, &body)
                .await?;
        }
        snapshot = routeros.read_openvpn_setup_snapshot().await?;
        if !routeros_profile_matches(&snapshot, settings) {
            return Err(());
        }
    }

    if !routeros_server_matches(&snapshot, settings) {
        let existing = snapshot
            .servers
            .iter()
            .find(|server| server.name.as_deref() == Some(SERVER_NAME));
        let body = serde_json::json!({
            "name": SERVER_NAME,
            "disabled": "no",
            "protocol": settings.protocol.as_str(),
            "port": settings.port.to_string(),
            "mode": "ip",
            "default-profile": PROFILE_NAME,
            "certificate": settings.certificate,
            "require-client-certificate": "no",
            "tls-version": "only-1.2",
            "auth": "sha256",
            "cipher": "aes256-gcm",
            "push-routes": settings.push_routes_routeros(),
            "comment": MANAGED_COMMENT
        });
        if let Some(server) = existing {
            if server.comment.as_deref() != Some(MANAGED_COMMENT) {
                return Err(());
            }
            let id = server.id.as_deref().ok_or(())?;
            let mut patch = body.as_object().cloned().ok_or(())?;
            patch.remove("name");
            routeros
                .write_setup_resource(
                    Method::PATCH,
                    "interface/ovpn-server/server",
                    Some(id),
                    &patch,
                )
                .await?;
        } else {
            routeros
                .write_setup_resource(Method::PUT, "interface/ovpn-server/server", None, &body)
                .await?;
        }
        snapshot = routeros.read_openvpn_setup_snapshot().await?;
        if !routeros_server_matches(&snapshot, settings) {
            return Err(());
        }
    }
    Ok(())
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
        if !is_managed_ppp_secret(&secret, id, username, marker) {
            return Ok(false);
        }
        if !disable_and_verify_managed_secret(routeros, id, username, marker).await? {
            return Ok(false);
        }
        if !routeros.disconnect_openvpn_sessions(username).await? {
            return Ok(false);
        }
        let before_delete = routeros.read_ppp_secrets().await?;
        let still_owned_and_disabled = before_delete.iter().any(|current| {
            is_managed_ppp_secret(current, id, username, marker)
                && current.disabled.as_deref().and_then(parse_routeros_bool) == Some(true)
        });
        if !still_owned_and_disabled {
            return Ok(false);
        }
        let _ = routeros.delete_ppp_secret(id).await;
        let remaining = routeros.read_ppp_secrets().await?;
        if remaining.iter().any(|current| {
            current.id.as_deref() == Some(id)
                || (current.name.as_deref() == Some(username)
                    && current.comment.as_deref() == Some(marker))
        }) || !routeros.disconnect_openvpn_sessions(username).await?
        {
            return Ok(false);
        }
    }
    let remaining = routeros.read_ppp_secrets().await?;
    Ok(!remaining.iter().any(|secret| {
        secret.name.as_deref() == Some(username) && secret.comment.as_deref() == Some(marker)
    }))
}

fn is_managed_ppp_secret(secret: &RouterPppSecret, id: &str, username: &str, marker: &str) -> bool {
    secret.id.as_deref() == Some(id)
        && secret.name.as_deref() == Some(username)
        && secret
            .service
            .as_deref()
            .is_some_and(|service| service.eq_ignore_ascii_case("ovpn"))
        && secret.comment.as_deref() == Some(marker)
}

async fn disable_and_verify_managed_secret(
    routeros: &RouterOsClient,
    id: &str,
    username: &str,
    marker: &str,
) -> Result<bool, ()> {
    let before = routeros.read_ppp_secrets().await?;
    let Some(secret) = before
        .iter()
        .find(|secret| secret.id.as_deref() == Some(id))
    else {
        return Ok(false);
    };
    if !is_managed_ppp_secret(secret, id, username, marker) {
        return Ok(false);
    }
    if secret.disabled.as_deref().and_then(parse_routeros_bool) != Some(true) {
        let _ = routeros.set_ppp_secret_disabled(id, true).await;
    }
    let after = routeros.read_ppp_secrets().await?;
    Ok(after.iter().any(|secret| {
        is_managed_ppp_secret(secret, id, username, marker)
            && secret.disabled.as_deref().and_then(parse_routeros_bool) == Some(true)
    }))
}

async fn delete_and_verify_secret(
    routeros: &RouterOsClient,
    id: &str,
    username: &str,
    marker: &str,
) -> Result<bool, ()> {
    if !disable_and_verify_managed_secret(routeros, id, username, marker).await? {
        return Ok(false);
    }
    if !routeros.disconnect_openvpn_sessions(username).await? {
        return Ok(false);
    }
    let before_delete = routeros.read_ppp_secrets().await?;
    if !before_delete.iter().any(|secret| {
        is_managed_ppp_secret(secret, id, username, marker)
            && secret.disabled.as_deref().and_then(parse_routeros_bool) == Some(true)
    }) {
        return Ok(false);
    }
    let _ = routeros.delete_ppp_secret(id).await;
    let remaining = routeros.read_ppp_secrets().await?;
    let secret_absent = !remaining.iter().any(|secret| {
        secret.id.as_deref() == Some(id)
            || (secret.name.as_deref() == Some(username)
                && secret.comment.as_deref() == Some(marker))
    });
    Ok(secret_absent && routeros.disconnect_openvpn_sessions(username).await?)
}

fn map_certificate_revocation_status(
    settings: Vec<RouterCertificateSettings>,
    webserver_settings: Option<serde_json::Value>,
) -> CertificateRevocationStatus {
    let settings = if settings.len() == 1 {
        settings.into_iter().next()
    } else {
        None
    };
    CertificateRevocationStatus {
        crl_use: settings
            .as_ref()
            .and_then(|settings| settings.crl_use.as_deref())
            .and_then(parse_routeros_bool),
        crl_download: settings
            .as_ref()
            .and_then(|settings| settings.crl_download.as_deref())
            .and_then(parse_routeros_bool),
        crl_http_enabled: webserver_settings
            .as_ref()
            .and_then(single_routeros_record)
            .and_then(|settings| settings.get("crl-plain"))
            .and_then(routeros_json_bool),
    }
}

fn single_routeros_record(value: &serde_json::Value) -> Option<&serde_json::Value> {
    match value {
        serde_json::Value::Object(_) => Some(value),
        serde_json::Value::Array(records) if records.len() == 1 => records.first(),
        _ => None,
    }
}

fn deserialize_single_routeros_record<T>(value: serde_json::Value) -> Result<T, ()>
where
    T: for<'de> Deserialize<'de>,
{
    let record = match value {
        serde_json::Value::Object(object) if !object.is_empty() => {
            serde_json::Value::Object(object)
        }
        serde_json::Value::Array(mut records) if records.len() == 1 => records.remove(0),
        _ => return Err(()),
    };
    serde_json::from_value(record).map_err(|_| ())
}

fn routeros_json_bool(value: &serde_json::Value) -> Option<bool> {
    match value {
        serde_json::Value::Bool(value) => Some(*value),
        serde_json::Value::String(value) => parse_routeros_bool(value),
        _ => None,
    }
}

fn project_router_device(resource: RouterResource) -> RouterDevice {
    let cpu_usage_percent = resource
        .cpu_load
        .as_deref()
        .and_then(|value| value.parse::<u8>().ok())
        .filter(|value| *value <= 100);
    let memory = resource
        .total_memory
        .as_deref()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|total| *total > 0)
        .zip(
            resource
                .free_memory
                .as_deref()
                .and_then(|value| value.parse::<u64>().ok()),
        )
        .and_then(|(total, free)| total.checked_sub(free).map(|used| (used, total)));
    RouterDevice {
        model: resource.model,
        architecture: resource.architecture,
        version: resource.version,
        uptime: resource.uptime,
        cpu_usage_percent,
        memory_used_bytes: memory.map(|(used, _)| used),
        memory_total_bytes: memory.map(|(_, total)| total),
        wan_tx_bytes: None,
        wan_rx_bytes: None,
    }
}

fn parse_byte_counter(value: Option<&str>) -> Option<u64> {
    let value = value
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))?;
    value.parse().ok()
}

fn project_wan_counters(
    records: Vec<RouterInterfaceCounters>,
    interface: &str,
) -> Option<WanByteCounters> {
    let mut matching = records
        .into_iter()
        .filter(|record| record.name.as_deref() == Some(interface));
    let record = matching.next()?;
    if matching.next().is_some() {
        return None;
    }
    Some(WanByteCounters {
        tx_bytes: parse_byte_counter(record.tx_bytes.as_deref()),
        rx_bytes: parse_byte_counter(record.rx_bytes.as_deref()),
    })
}

fn map_router_inventory(
    resources: Vec<RouterResource>,
    servers: Vec<RouterOpenVpnServer>,
    sessions: Vec<RouterActiveVpnSession>,
    users: Vec<RouterPppSecret>,
    certificate_settings: Vec<RouterCertificateSettings>,
    webserver_settings: Option<serde_json::Value>,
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
            // RouterOS reports bytes from the router's perspective as tx/rx.
            // Reverse those directions for the VPN client: upload=router rx,
            // download=router tx.
            upload_bytes: session
                .bytes
                .as_deref()
                .and_then(|value| value.split_once('/'))
                .and_then(|(_, rx)| rx.parse::<u64>().ok())
                .map(|value| value.to_string()),
            download_bytes: session
                .bytes
                .as_deref()
                .and_then(|value| value.split_once('/'))
                .and_then(|(tx, _)| tx.parse::<u64>().ok())
                .map(|value| value.to_string()),
            username: session.name,
            service: session.service,
            uptime: session.uptime,
            address: session.address,
            caller_id: session.caller_id,
            encoding: session.encoding,
        })
        .collect();
    Ok(RouterInventoryResponse {
        router: project_router_device(resource),
        ovpn_servers: {
            let portal_ready_index = select_ovpn_server(&servers).and_then(|ready| {
                servers
                    .iter()
                    .position(|server| std::ptr::eq(ready, server))
            });
            servers
                .into_iter()
                .enumerate()
                .map(|(index, server)| OpenVpnServer {
                    name: server.name,
                    enabled: server
                        .disabled
                        .as_deref()
                        .and_then(parse_routeros_bool)
                        .map(|disabled| !disabled),
                    protocol: server.protocol,
                    port: server.port,
                    mode: server.mode,
                    tls_version: server.tls_version,
                    auth: server.auth,
                    cipher: server.cipher,
                    certificate: server.certificate,
                    default_profile: server.default_profile,
                    requires_client_certificate: server
                        .require_client_certificate
                        .as_deref()
                        .and_then(parse_routeros_bool),
                    portal_ready: portal_ready_index == Some(index),
                })
                .collect()
        },
        certificate_revocation: map_certificate_revocation_status(
            certificate_settings,
            webserver_settings,
        ),
        available_profiles: None,
        vpn_users: users
            .into_iter()
            .filter(|user| is_openvpn_secret_service(user.service.as_deref()))
            .map(|user| VpnUser {
                expires_at: None,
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
    // Apply this before loading credentials, private keys or database state.
    process_security::harden_process()?;
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| std::io::Error::other("TLS provider initialization failed"))?;
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(tracing_subscriber::filter::filter_fn(
            process_security::diagnostic_event_allowed,
        ))
        .with(tracing_subscriber::fmt::layer().json())
        .init();

    let config = Config::from_env()?;
    let state = build_state(&config).await?;
    let listen_addr = config.listen_addr;
    let tls_settings = config.tls.clone();
    // Drop redundant startup copies of credentials. The active RouterOS client,
    // Redis pool and one-time setup state still retain the values they need.
    drop(config);
    let usage_worker = usage::start(state.clone());
    let expiry_worker = account_expiry::start_worker(state.clone());
    let telegram_worker = telegram_notifications::spawn(state.clone());
    let session_store = RedisStore::new(
        state
            .redis
            .clone()
            .expect("Redis connection verified at startup"),
    );
    let service = app(state, session_store).into_make_service_with_connect_info::<SocketAddr>();
    if let Some(tls) = &tls_settings {
        let rustls = axum_server::tls_rustls::RustlsConfig::from_pem_chain_file(
            &tls.certificate_path,
            &tls.private_key_path,
        )
        .await
        .map_err(|_| ConfigError::TlsConfigurationInvalid)?;
        let handle = axum_server::Handle::new();
        let shutdown_handle = handle.clone();
        let shutdown_task = task::spawn(async move {
            shutdown_signal().await;
            shutdown_handle.graceful_shutdown(Some(Duration::from_secs(10)));
        });
        tracing::info!(address = %listen_addr, "VPN portal HTTPS listener starting");
        let result = axum_server::bind_rustls(listen_addr, rustls)
            .handle(handle)
            .serve(service)
            .await;
        shutdown_task.abort();
        result?;
    } else {
        let listener = TcpListener::bind(listen_addr).await?;
        tracing::info!(address = %listen_addr, "VPN portal HTTP listener starting");
        axum::serve(listener, service)
            .with_graceful_shutdown(shutdown_signal())
            .await?;
    }
    usage_worker.abort();
    expiry_worker.abort();
    telegram_worker.abort();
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
        extract::{ConnectInfo, Path, State},
        http::{Request, StatusCode, header},
        response::{IntoResponse, Response},
        routing::{delete, get, post},
    };
    use serde_json::json;
    use sqlx::sqlite::SqlitePoolOptions;
    use tower::ServiceExt;
    use tower_sessions::MemoryStore;

    use super::device_http::{
        DeviceBackendError, DeviceBackendFuture, DeviceIssueRequest, DeviceLifecycleBackend,
        DeviceLifecycleCapabilities, DeviceRevokeRequest, IssuedDeviceCertificate,
    };
    use super::{
        AppState, ConfigError, CreateVpnUserRequest, RouterOsClient, RouterReadError,
        TEST_OWNER_EMAIL, app, hash_password, login_attempt_limit_exceeded,
        login_attempt_ttl_needed, login_rate_limit_key, login_source_rate_limit_key,
        new_csrf_token, read_secret_file, record_audit_event, tls_settings,
        validate_vpn_user_request,
    };
    use reqwest::Url;
    use std::{
        collections::HashMap,
        net::SocketAddr,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
    };
    use tokio::{net::TcpListener, sync::Mutex, task::JoinHandle};
    use zeroize::Zeroizing;

    const PROFILE_TEST_CA: &[u8] = include_bytes!("../tests/fixtures/profile-test-ca.pem");
    const PROFILE_TEST_CLIENT_CERT: &[u8] =
        include_bytes!("../tests/fixtures/profile-issued-client.pem");
    const PROFILE_TEST_CLIENT_KEY: &[u8] =
        include_bytes!("../tests/fixtures/profile-issued-client-key.pem");

    fn test_connect_info() -> ConnectInfo<SocketAddr> {
        ConnectInfo("192.0.2.10:54321".parse().unwrap())
    }

    fn validated_test_profile() -> super::profile::ValidatedProfile {
        let options = super::profile::ProfileOptions {
            remote_address: "vpn.example.test",
            port: 1194,
            protocol: "tcp",
            mode: "ip",
            cipher: "aes256-gcm",
            authentication: "sha256",
            tls_version: "min-1.2",
            client_common_name: "vpn-device-test",
        };
        super::profile::assemble(
            &options,
            std::str::from_utf8(PROFILE_TEST_CA).unwrap(),
            std::str::from_utf8(PROFILE_TEST_CLIENT_CERT).unwrap(),
            std::str::from_utf8(PROFILE_TEST_CLIENT_KEY).unwrap(),
        )
        .expect("valid assembled test profile")
    }

    #[test]
    fn tls_certificate_and_key_paths_must_be_configured_together() {
        assert!(tls_settings(None, None).unwrap().is_none());
        assert!(matches!(
            tls_settings(Some("chain.pem".to_owned()), None),
            Err(ConfigError::TlsConfigurationIncomplete)
        ));

        let tls = tls_settings(Some("chain.pem".to_owned()), Some("key.pem".to_owned()))
            .unwrap()
            .unwrap();
        assert_eq!(tls.certificate_path, std::path::PathBuf::from("chain.pem"));
        assert_eq!(tls.private_key_path, std::path::PathBuf::from("key.pem"));
    }

    #[test]
    fn secret_file_accepts_one_terminal_line_ending_and_preserves_spaces() {
        let path = std::env::temp_dir().join(format!(
            "mikrotik-openvpn-secret-{}.txt",
            uuid::Uuid::new_v4()
        ));
        std::fs::write(&path, b"  test secret  \r\n").unwrap();

        let secret = read_secret_file(&path).unwrap();
        assert_eq!(secret.as_str(), "  test secret  ");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn secret_file_rejects_missing_empty_and_multiline_values() {
        let missing = std::env::temp_dir().join(format!(
            "mikrotik-openvpn-secret-missing-{}.txt",
            uuid::Uuid::new_v4()
        ));
        assert!(matches!(
            read_secret_file(&missing),
            Err(ConfigError::SecretFileInvalid)
        ));

        let path = std::env::temp_dir().join(format!(
            "mikrotik-openvpn-secret-invalid-{}.txt",
            uuid::Uuid::new_v4()
        ));
        for value in [b"".as_slice(), b"one\ntwo", b"one\0two"] {
            std::fs::write(&path, value).unwrap();
            assert!(matches!(
                read_secret_file(&path),
                Err(ConfigError::SecretFileInvalid)
            ));
        }
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn tls_server_rejects_mismatched_certificate_and_key_files() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let valid = axum_server::tls_rustls::RustlsConfig::from_pem_chain_file(
            "tests/fixtures/profile-test-cert.pem",
            "tests/fixtures/profile-test-key.pem",
        )
        .await;
        assert!(valid.is_ok());

        let mismatched = axum_server::tls_rustls::RustlsConfig::from_pem_chain_file(
            "tests/fixtures/profile-test-cert.pem",
            "tests/fixtures/profile-other-key.pem",
        )
        .await;
        assert!(mismatched.is_err());
    }

    #[derive(Clone, Default)]
    struct MockRouterState {
        policy_skip_patch: Arc<Mutex<bool>>,
        secrets: Arc<Mutex<Vec<serde_json::Value>>>,
        credential_override: Arc<Mutex<Option<Vec<u8>>>>,
        credential_chunked: Arc<Mutex<bool>>,
        credential_reads: Arc<Mutex<Vec<String>>>,
        active_sessions: Arc<Mutex<Vec<serde_json::Value>>>,
        ovpn_servers: Arc<Mutex<Vec<serde_json::Value>>>,
        ip_pools: Arc<Mutex<Vec<serde_json::Value>>>,
        ppp_profiles: Arc<Mutex<Vec<serde_json::Value>>>,
        ip_addresses: Arc<Mutex<Vec<serde_json::Value>>>,
        ip_routes: Arc<Mutex<Vec<serde_json::Value>>>,
        certificate_settings: Arc<Mutex<Vec<serde_json::Value>>>,
        webserver_settings: Arc<Mutex<Vec<serde_json::Value>>>,
        next_id: Arc<Mutex<u64>>,
        operations: Arc<Mutex<Vec<String>>>,
        secret_queries: Arc<Mutex<Vec<String>>>,
        fail_create_after_save: Arc<Mutex<bool>>,
        mutate_secret_identity_after_disable: Arc<Mutex<bool>>,
        active_delete_read_delay: Arc<Mutex<usize>>,
        pending_active_deletes: Arc<Mutex<HashMap<String, usize>>>,
        active_read_delay: Arc<Mutex<std::time::Duration>>,
        resource_reads: Arc<AtomicUsize>,
        interface_counters: Arc<Mutex<Vec<serde_json::Value>>>,
        ovpn_interfaces: Arc<Mutex<Vec<serde_json::Value>>>,
        interface_queries: Arc<Mutex<Vec<String>>>,
        interface_forbidden: Arc<AtomicBool>,
        active_stats_requests: Arc<Mutex<Vec<serde_json::Value>>>,
    }

    #[derive(Default)]
    struct MockDeviceLifecycleBackend {
        issue_calls: AtomicUsize,
        reconcile_calls: AtomicUsize,
        revoke_calls: AtomicUsize,
        profile_ca_fail: AtomicBool,
        server_certificate_fail: AtomicBool,
    }

    impl DeviceLifecycleBackend for MockDeviceLifecycleBackend {
        fn capabilities(&self) -> DeviceLifecycleCapabilities {
            DeviceLifecycleCapabilities {
                issuance_available: true,
                revocation_available: true,
            }
        }

        fn profile_ca_pem<'a>(
            &'a self,
            _expected_remote_address: &'a str,
        ) -> DeviceBackendFuture<'a, Result<String, DeviceBackendError>> {
            Box::pin(async move {
                if self.profile_ca_fail.load(Ordering::SeqCst) {
                    Err(DeviceBackendError::Unavailable)
                } else {
                    Ok(std::str::from_utf8(PROFILE_TEST_CA).unwrap().to_owned())
                }
            })
        }

        fn verify_server_certificate<'a>(
            &'a self,
            _certificate_name: &'a str,
            _expected_remote_address: &'a str,
        ) -> DeviceBackendFuture<'a, Result<(), DeviceBackendError>> {
            Box::pin(async move {
                if self.server_certificate_fail.load(Ordering::SeqCst) {
                    Err(DeviceBackendError::Rejected)
                } else {
                    Ok(())
                }
            })
        }

        fn issue<'a>(
            &'a self,
            _request: DeviceIssueRequest,
        ) -> DeviceBackendFuture<'a, Result<IssuedDeviceCertificate, DeviceBackendError>> {
            Box::pin(async move {
                self.issue_calls.fetch_add(1, Ordering::SeqCst);
                Err(DeviceBackendError::Uncertain)
            })
        }

        fn reconcile_issue<'a>(
            &'a self,
            _request: DeviceIssueRequest,
        ) -> DeviceBackendFuture<'a, Result<IssuedDeviceCertificate, DeviceBackendError>> {
            Box::pin(async move {
                self.reconcile_calls.fetch_add(1, Ordering::SeqCst);
                Err(DeviceBackendError::Uncertain)
            })
        }

        fn revoke_and_verify<'a>(
            &'a self,
            _request: DeviceRevokeRequest,
        ) -> DeviceBackendFuture<'a, Result<(), DeviceBackendError>> {
            Box::pin(async move {
                self.revoke_calls.fetch_add(1, Ordering::SeqCst);
                Err(DeviceBackendError::Uncertain)
            })
        }
    }

    #[derive(Default)]
    struct SuccessfulMockDeviceLifecycleBackend {
        issue_calls: AtomicUsize,
        revoke_calls: AtomicUsize,
        issued_identity: Mutex<Option<(String, String)>>,
        remote_address_override: Mutex<Option<String>>,
        revocation_verified: AtomicBool,
    }

    impl DeviceLifecycleBackend for SuccessfulMockDeviceLifecycleBackend {
        fn capabilities(&self) -> DeviceLifecycleCapabilities {
            DeviceLifecycleCapabilities {
                issuance_available: true,
                revocation_available: true,
            }
        }

        fn issue<'a>(
            &'a self,
            request: DeviceIssueRequest,
        ) -> DeviceBackendFuture<'a, Result<IssuedDeviceCertificate, DeviceBackendError>> {
            Box::pin(async move {
                self.issue_calls.fetch_add(1, Ordering::SeqCst);
                let mut certificate = sign_mock_client_csr(&request)?;
                if let Some(remote_address) = self.remote_address_override.lock().await.clone() {
                    certificate.remote_address = remote_address;
                }
                *self.issued_identity.lock().await = Some((
                    certificate.certificate_id.clone(),
                    certificate.certificate_fingerprint.clone(),
                ));
                Ok(certificate)
            })
        }

        fn reconcile_issue<'a>(
            &'a self,
            _request: DeviceIssueRequest,
        ) -> DeviceBackendFuture<'a, Result<IssuedDeviceCertificate, DeviceBackendError>> {
            Box::pin(async { Err(DeviceBackendError::Uncertain) })
        }

        fn revoke_and_verify<'a>(
            &'a self,
            request: DeviceRevokeRequest,
        ) -> DeviceBackendFuture<'a, Result<(), DeviceBackendError>> {
            Box::pin(async move {
                self.revoke_calls.fetch_add(1, Ordering::SeqCst);
                let identity_matches = self.issued_identity.lock().await.as_ref().is_some_and(
                    |(certificate_id, fingerprint)| {
                        certificate_id == &request.certificate_id
                            && fingerprint == &request.certificate_fingerprint
                    },
                );
                if !identity_matches {
                    return Err(DeviceBackendError::Rejected);
                }
                self.revocation_verified.store(true, Ordering::SeqCst);
                Ok(())
            })
        }
    }

    #[derive(Clone)]
    struct MockStoredDeviceIssue {
        request: DeviceIssueRequest,
        reconciled_common_name: String,
        certificate: IssuedDeviceCertificate,
    }

    #[derive(Default)]
    struct LostResponseMockDeviceLifecycleBackend {
        issue_calls: AtomicUsize,
        reconcile_calls: AtomicUsize,
        issued: Mutex<Option<MockStoredDeviceIssue>>,
    }

    impl LostResponseMockDeviceLifecycleBackend {
        async fn mismatch_reconciled_common_name(&self) {
            if let Some(issued) = self.issued.lock().await.as_mut() {
                issued.reconciled_common_name = "unexpected-device-certificate".to_owned();
            }
        }
    }

    impl DeviceLifecycleBackend for LostResponseMockDeviceLifecycleBackend {
        fn capabilities(&self) -> DeviceLifecycleCapabilities {
            DeviceLifecycleCapabilities {
                issuance_available: true,
                revocation_available: true,
            }
        }

        fn issue<'a>(
            &'a self,
            request: DeviceIssueRequest,
        ) -> DeviceBackendFuture<'a, Result<IssuedDeviceCertificate, DeviceBackendError>> {
            Box::pin(async move {
                if self.issue_calls.fetch_add(1, Ordering::SeqCst) != 0 {
                    return Err(DeviceBackendError::Rejected);
                }
                let certificate = sign_mock_client_csr(&request)?;
                *self.issued.lock().await = Some(MockStoredDeviceIssue {
                    reconciled_common_name: request.common_name.clone(),
                    request,
                    certificate,
                });
                // Simulate RouterOS committing the signature while its response
                // is lost before the portal can persist the certificate identity.
                Err(DeviceBackendError::Uncertain)
            })
        }

        fn reconcile_issue<'a>(
            &'a self,
            request: DeviceIssueRequest,
        ) -> DeviceBackendFuture<'a, Result<IssuedDeviceCertificate, DeviceBackendError>> {
            Box::pin(async move {
                self.reconcile_calls.fetch_add(1, Ordering::SeqCst);
                let issued = self
                    .issued
                    .lock()
                    .await
                    .clone()
                    .ok_or(DeviceBackendError::Uncertain)?;
                if issued.request.device_id != request.device_id
                    || issued.request.operation_id != request.operation_id
                    || issued.request.common_name != request.common_name
                    || issued.request.csr_pem != request.csr_pem
                    || issued.request.expected_remote_address != request.expected_remote_address
                    || issued.reconciled_common_name != request.common_name
                {
                    return Err(DeviceBackendError::Rejected);
                }
                Ok(issued.certificate)
            })
        }

        fn revoke_and_verify<'a>(
            &'a self,
            _request: DeviceRevokeRequest,
        ) -> DeviceBackendFuture<'a, Result<(), DeviceBackendError>> {
            Box::pin(async { Ok(()) })
        }
    }

    fn sign_mock_client_csr(
        request: &DeviceIssueRequest,
    ) -> Result<IssuedDeviceCertificate, DeviceBackendError> {
        use rcgen::{
            BasicConstraints, CertificateParams, CertificateSigningRequestParams, CertifiedIssuer,
            IsCa, KeyPair, KeyUsagePurpose,
        };
        use sha2::Digest;

        let now = time::OffsetDateTime::now_utc();
        let mut ca_params = CertificateParams::default();
        ca_params.not_before = now - time::Duration::days(1);
        ca_params.not_after = now + time::Duration::days(3650);
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_key = KeyPair::generate().map_err(|_| DeviceBackendError::Rejected)?;
        let issuer = CertifiedIssuer::self_signed(ca_params, ca_key)
            .map_err(|_| DeviceBackendError::Rejected)?;

        let mut csr = CertificateSigningRequestParams::from_pem(&request.csr_pem)
            .map_err(|_| DeviceBackendError::Rejected)?;
        csr.params.not_before = now - time::Duration::days(1);
        csr.params.not_after = now + time::Duration::days(365);
        let certificate = csr
            .signed_by(&issuer)
            .map_err(|_| DeviceBackendError::Rejected)?;
        let fingerprint = sha2::Sha256::digest(certificate.der().as_ref());
        let fingerprint = fingerprint
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();

        Ok(IssuedDeviceCertificate {
            certificate_id: format!("mock-cert-{}", request.device_id),
            certificate_fingerprint: format!("sha256:{fingerprint}"),
            ca_pem: issuer.pem(),
            client_certificate_pem: certificate.pem(),
            remote_address: request.expected_remote_address.clone(),
        })
    }

    async fn mock_list_secrets(
        State(state): State<MockRouterState>,
        request: Request<Body>,
    ) -> impl IntoResponse {
        state
            .secret_queries
            .lock()
            .await
            .push(request.uri().query().unwrap_or_default().to_owned());
        axum::Json(state.secrets.lock().await.clone())
    }

    struct ChunkedCredentialBody(Option<Vec<u8>>);

    // Send an oversized frame without ever finishing the HTTP body. Readers
    // must stop at their cap, rather than collecting until EOF or timeout.
    struct OversizedUnfinishedBody(Option<Vec<u8>>);

    impl http_body::Body for OversizedUnfinishedBody {
        type Data = axum::body::Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            match self.get_mut().0.take() {
                Some(bytes) => std::task::Poll::Ready(Some(Ok(http_body::Frame::data(
                    axum::body::Bytes::from(bytes),
                )))),
                None => std::task::Poll::Pending,
            }
        }
    }

    pub(super) async fn start_oversized_chunked_routeros(
        max_bytes: usize,
    ) -> (Arc<RouterOsClient>, JoinHandle<()>) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let service = axum::Router::new().fallback(move || async move {
            Response::new(Body::new(OversizedUnfinishedBody(Some(vec![
                b' ';
                max_bytes + 1
            ]))))
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });
        let client = Arc::new(RouterOsClient {
            base_url: Url::parse(&format!("http://{address}/rest/")).unwrap(),
            username: "local-test".to_owned(),
            password: Zeroizing::new(test_credential()),
            wan_interface: None,
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(8))
                .build()
                .unwrap(),
        });
        (client, task)
    }

    #[tokio::test]
    async fn routeros_read_and_write_stop_oversized_chunked_bodies_before_eof() {
        let (client, task) = start_oversized_chunked_routeros(2 * 1024 * 1024).await;
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.get_json::<serde_json::Value>("response", "name"),
        )
        .await
        .expect("read must stop before the unfinished body or HTTP timeout");
        assert!(result.is_err());
        task.abort();

        let (client, task) = start_oversized_chunked_routeros(64 * 1024).await;
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.write_json::<serde_json::Value>(
                reqwest::Method::POST,
                client.base_url.join("response").unwrap(),
                None,
            ),
        )
        .await
        .expect("write must stop before the unfinished body or HTTP timeout");
        assert!(result.is_err());
        task.abort();
    }

    #[test]
    fn routeros_read_retries_only_transient_failures() {
        assert!(RouterReadError::Transport.retryable());
        assert!(RouterReadError::Server.retryable());
        for (status, error) in [
            (StatusCode::UNAUTHORIZED, RouterReadError::Unauthorized),
            (StatusCode::FORBIDDEN, RouterReadError::Forbidden),
            (StatusCode::TOO_MANY_REQUESTS, RouterReadError::RateLimited),
            (StatusCode::NOT_FOUND, RouterReadError::UnexpectedStatus),
        ] {
            assert_eq!(RouterReadError::from_status(status), error);
            assert!(!error.retryable());
        }
    }

    #[tokio::test]
    async fn routeros_read_recovers_from_one_server_error_without_retrying_authentication() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        for (first_status, expected, expected_calls) in [
            (StatusCode::SERVICE_UNAVAILABLE, Ok(()), 2),
            (
                StatusCode::UNAUTHORIZED,
                Err(RouterReadError::Unauthorized),
                1,
            ),
        ] {
            let calls = Arc::new(AtomicUsize::new(0));
            let counter = calls.clone();
            let service = axum::Router::new().route(
                "/rest/system/resource",
                get(move || {
                    let request = counter.fetch_add(1, Ordering::SeqCst);
                    async move {
                        if request == 0 {
                            (first_status, axum::Json(json!({"error":"fixture"}))).into_response()
                        } else {
                            (
                                StatusCode::OK,
                                axum::Json(json!({"board-name":"fixture-router"})),
                            )
                                .into_response()
                        }
                    }
                }),
            );
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let task = tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });
            let client = RouterOsClient {
                base_url: Url::parse(&format!("http://{address}/rest/")).unwrap(),
                username: "local-test".to_owned(),
                password: Zeroizing::new(test_credential()),
                wan_interface: None,
                http: reqwest::Client::new(),
            };
            assert_eq!(client.check_connectivity_diagnostic().await, expected);
            assert_eq!(calls.load(Ordering::SeqCst), expected_calls);
            task.abort();
        }
    }

    impl http_body::Body for ChunkedCredentialBody {
        type Data = axum::body::Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            std::task::Poll::Ready(
                self.get_mut()
                    .0
                    .take()
                    .map(|bytes| Ok(http_body::Frame::data(axum::body::Bytes::from(bytes)))),
            )
        }
    }

    async fn mock_get_secret(
        State(state): State<MockRouterState>,
        Path(id): Path<String>,
        request: Request<Body>,
    ) -> Response {
        let url = reqwest::Url::parse(&format!("http://mock{}", request.uri())).unwrap();
        let properties = url.query_pairs().find(|(key, _)| key == ".proplist");
        let fields = properties.as_ref().map(|(_, value)| value.as_ref());
        if !matches!(
            fields,
            Some(
                ".id,name,service,disabled,comment,password"
                    | ".id,name,service,disabled,comment,password,profile"
            )
        ) {
            return StatusCode::BAD_REQUEST.into_response();
        }
        state.credential_reads.lock().await.push(id.clone());
        if let Some(bytes) = state.credential_override.lock().await.clone() {
            if *state.credential_chunked.lock().await {
                return Response::new(Body::new(ChunkedCredentialBody(Some(bytes))));
            }
            return ([(header::CONTENT_TYPE, "application/json")], bytes).into_response();
        }
        match state
            .secrets
            .lock()
            .await
            .iter()
            .find(|secret| secret[".id"].as_str() == Some(id.as_str()))
        {
            Some(secret) => {
                // RouterOS returns only explicitly requested properties. Do
                // not accidentally supply profile metadata to credential reads
                // that omit it; the download/onboarding regression binds both.
                let mut projected = serde_json::Map::new();
                for field in fields.unwrap().split(',') {
                    if let Some(value) = secret.get(field) {
                        projected.insert(field.to_owned(), value.clone());
                    }
                }
                axum::Json(serde_json::Value::Object(projected)).into_response()
            }
            None => StatusCode::NOT_FOUND.into_response(),
        }
    }

    async fn mock_list_active_sessions(State(state): State<MockRouterState>) -> impl IntoResponse {
        tokio::time::sleep(*state.active_read_delay.lock().await).await;
        let mut pending = state.pending_active_deletes.lock().await;
        let mut sessions = state.active_sessions.lock().await;
        pending.retain(|id, remaining| {
            if *remaining == 0 {
                sessions.retain(|session| session[".id"].as_str() != Some(id.as_str()));
                false
            } else {
                *remaining -= 1;
                true
            }
        });
        axum::Json(sessions.clone())
    }

    async fn mock_print_active_stats(
        State(state): State<MockRouterState>,
        request: Request<Body>,
    ) -> impl IntoResponse {
        let body = to_bytes(request.into_body(), 4096).await.unwrap();
        let query: serde_json::Value = serde_json::from_slice(&body).unwrap();
        state.active_stats_requests.lock().await.push(query);
        tokio::time::sleep(*state.active_read_delay.lock().await).await;
        let mut pending = state.pending_active_deletes.lock().await;
        let mut sessions = state.active_sessions.lock().await;
        pending.retain(|id, remaining| {
            if *remaining == 0 {
                sessions.retain(|session| session[".id"].as_str() != Some(id.as_str()));
                false
            } else {
                *remaining -= 1;
                true
            }
        });
        axum::Json(sessions.clone())
    }

    async fn mock_list_ovpn_servers(State(state): State<MockRouterState>) -> impl IntoResponse {
        axum::Json(state.ovpn_servers.lock().await.clone())
    }

    async fn mock_list_setup_pools(State(state): State<MockRouterState>) -> impl IntoResponse {
        axum::Json(state.ip_pools.lock().await.clone())
    }

    async fn mock_list_setup_profiles(State(state): State<MockRouterState>) -> impl IntoResponse {
        axum::Json(state.ppp_profiles.lock().await.clone())
    }

    async fn mock_list_setup_addresses(State(state): State<MockRouterState>) -> impl IntoResponse {
        axum::Json(state.ip_addresses.lock().await.clone())
    }

    async fn mock_list_setup_routes(State(state): State<MockRouterState>) -> impl IntoResponse {
        axum::Json(state.ip_routes.lock().await.clone())
    }

    async fn next_mock_routeros_id(state: &MockRouterState) -> String {
        let mut next_id = state.next_id.lock().await;
        *next_id += 1;
        format!("*{:X}", *next_id)
    }

    async fn mock_create_setup_pool(
        State(state): State<MockRouterState>,
        request: Request<Body>,
    ) -> Response {
        state.operations.lock().await.push("PUT ip/pool".to_owned());
        let bytes = to_bytes(request.into_body(), 64 * 1024).await.unwrap();
        let mut record: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        record[".id"] = json!(next_mock_routeros_id(&state).await);
        state.ip_pools.lock().await.push(record.clone());
        (StatusCode::CREATED, axum::Json(record)).into_response()
    }

    async fn mock_create_setup_profile(
        State(state): State<MockRouterState>,
        request: Request<Body>,
    ) -> Response {
        state
            .operations
            .lock()
            .await
            .push("PUT ppp/profile".to_owned());
        let bytes = to_bytes(request.into_body(), 64 * 1024).await.unwrap();
        let mut record: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        record[".id"] = json!(next_mock_routeros_id(&state).await);
        state.ppp_profiles.lock().await.push(record.clone());
        (StatusCode::CREATED, axum::Json(record)).into_response()
    }

    async fn mock_patch_policy_profile(
        State(state): State<MockRouterState>,
        Path(id): Path<String>,
        axum::Json(update): axum::Json<serde_json::Value>,
    ) -> StatusCode {
        state
            .operations
            .lock()
            .await
            .push(format!("PATCH ppp/profile/{id}"));
        if *state.policy_skip_patch.lock().await {
            return StatusCode::OK;
        }
        let mut rows = state.ppp_profiles.lock().await;
        let Some(row) = rows.iter_mut().find(|row| row[".id"].as_str() == Some(&id)) else {
            return StatusCode::NOT_FOUND;
        };
        for (key, value) in update.as_object().unwrap() {
            row[key] = value.clone();
        }
        StatusCode::OK
    }
    async fn mock_delete_policy_profile(
        State(state): State<MockRouterState>,
        Path(id): Path<String>,
    ) -> StatusCode {
        state
            .operations
            .lock()
            .await
            .push(format!("DELETE ppp/profile/{id}"));
        state
            .ppp_profiles
            .lock()
            .await
            .retain(|row| row[".id"].as_str() != Some(&id));
        StatusCode::NO_CONTENT
    }

    async fn mock_create_setup_server(
        State(state): State<MockRouterState>,
        request: Request<Body>,
    ) -> Response {
        state
            .operations
            .lock()
            .await
            .push("PUT interface/ovpn-server/server".to_owned());
        let bytes = to_bytes(request.into_body(), 64 * 1024).await.unwrap();
        let mut record: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        record[".id"] = json!(next_mock_routeros_id(&state).await);
        state.ovpn_servers.lock().await.push(record.clone());
        (StatusCode::CREATED, axum::Json(record)).into_response()
    }

    async fn mock_system_resource(State(state): State<MockRouterState>) -> impl IntoResponse {
        state.resource_reads.fetch_add(1, Ordering::SeqCst);
        axum::Json(json!({"board-name":"RB5009","uptime":"10m"}))
    }

    async fn mock_interface_counters(
        State(state): State<MockRouterState>,
        request: Request<Body>,
    ) -> Response {
        state
            .interface_queries
            .lock()
            .await
            .push(request.uri().query().unwrap_or_default().to_owned());
        if state.interface_forbidden.load(Ordering::SeqCst) {
            return StatusCode::FORBIDDEN.into_response();
        }
        axum::Json(state.interface_counters.lock().await.clone()).into_response()
    }

    async fn mock_list_certificate_settings(
        State(state): State<MockRouterState>,
    ) -> impl IntoResponse {
        axum::Json(state.certificate_settings.lock().await.clone())
    }

    async fn mock_list_webserver_settings(
        State(state): State<MockRouterState>,
    ) -> impl IntoResponse {
        axum::Json(state.webserver_settings.lock().await.clone())
    }

    async fn mock_create_secret(
        State(state): State<MockRouterState>,
        request: Request<Body>,
    ) -> Response {
        let body = to_bytes(request.into_body(), 64 * 1024).await.unwrap();
        let mut secret: serde_json::Value = serde_json::from_slice(&body).unwrap();
        secret
            .as_object_mut()
            .unwrap()
            .entry("disabled")
            .or_insert_with(|| json!("false"));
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

    async fn mock_patch_secret(
        State(state): State<MockRouterState>,
        Path(id): Path<String>,
        axum::Json(update): axum::Json<serde_json::Value>,
    ) -> StatusCode {
        state.operations.lock().await.push(format!("PATCH {id}"));
        let mut secrets = state.secrets.lock().await;
        let Some(secret) = secrets
            .iter_mut()
            .find(|secret| secret[".id"].as_str() == Some(id.as_str()))
        else {
            return StatusCode::NOT_FOUND;
        };
        if let Some(disabled) = update.get("disabled") {
            secret["disabled"] = json!(disabled.as_bool().unwrap_or(false).to_string());
        }
        if let Some(password) = update.get("password") {
            secret["password"] = password.clone();
        }
        if let Some(profile) = update.get("profile") {
            secret["profile"] = profile.clone();
        }
        if *state.mutate_secret_identity_after_disable.lock().await
            && update.get("disabled").and_then(serde_json::Value::as_bool) == Some(true)
        {
            secret["comment"] = json!("changed-out-of-band");
        }
        StatusCode::OK
    }

    async fn mock_delete_active_session(
        State(state): State<MockRouterState>,
        Path(id): Path<String>,
    ) -> StatusCode {
        state
            .operations
            .lock()
            .await
            .push(format!("DELETE ACTIVE {id}"));
        let delay = *state.active_delete_read_delay.lock().await;
        if delay > 0 {
            state.pending_active_deletes.lock().await.insert(id, delay);
            return StatusCode::NO_CONTENT;
        }
        let mut sessions = state.active_sessions.lock().await;
        let before = sessions.len();
        sessions.retain(|session| session[".id"].as_str() != Some(id.as_str()));
        if sessions.len() == before {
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
                "protocol": "tcp",
                "port": "1194",
                "mode": "ip",
                "tls-version": "only-1.2",
                "auth": "null",
                "cipher": "aes256-gcm",
                "certificate": "server-cert",
                "default-profile": "vpn-default",
                "require-client-certificate": "true"
            })])),
            certificate_settings: Arc::new(Mutex::new(vec![json!({
                "crl-use": "no",
                "crl-download": "no"
            })])),
            webserver_settings: Arc::new(Mutex::new(vec![json!({"crl-plain":"yes"})])),
            ..MockRouterState::default()
        };
        let service = axum::Router::new()
            .route(
                "/rest/ppp/secret",
                get(mock_list_secrets).put(mock_create_secret),
            )
            .route(
                "/rest/interface/ovpn-server/server",
                get(mock_list_ovpn_servers).put(mock_create_setup_server),
            )
            .route(
                "/rest/ip/pool",
                get(mock_list_setup_pools).put(mock_create_setup_pool),
            )
            .route(
                "/rest/ppp/profile",
                get(mock_list_setup_profiles).put(mock_create_setup_profile),
            )
            .route(
                "/rest/ppp/profile/{id}",
                axum::routing::patch(mock_patch_policy_profile).delete(mock_delete_policy_profile),
            )
            .route(
                "/rest/interface/pppoe-server/server",
                get(|| async { axum::Json(json!([])) }),
            )
            .route(
                "/rest/interface/pptp-server/server",
                get(|| async { axum::Json(json!([])) }),
            )
            .route(
                "/rest/interface/l2tp-server/server",
                get(|| async { axum::Json(json!([])) }),
            )
            .route(
                "/rest/interface/sstp-server/server",
                get(|| async { axum::Json(json!([])) }),
            )
            .route("/rest/ip/address", get(mock_list_setup_addresses))
            .route("/rest/ip/route", get(mock_list_setup_routes))
            .route("/rest/system/resource", get(mock_system_resource))
            .route("/rest/interface", get(mock_interface_counters))
            .route(
                "/rest/interface/ovpn-server",
                get(|State(state): State<MockRouterState>| async move {
                    axum::Json(state.ovpn_interfaces.lock().await.clone())
                }),
            )
            .route(
                "/rest/certificate/settings",
                get(mock_list_certificate_settings),
            )
            .route(
                "/rest/ip/service/webserver",
                get(mock_list_webserver_settings),
            )
            .route("/rest/ppp/active", get(mock_list_active_sessions))
            .route("/rest/ppp/active/print", post(mock_print_active_stats))
            .route(
                "/rest/ppp/secret/{id}",
                get(mock_get_secret)
                    .patch(mock_patch_secret)
                    .delete(mock_delete_secret),
            )
            .route("/rest/ppp/active/{id}", delete(mock_delete_active_session))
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
            wan_interface: None,
            http: reqwest::Client::builder()
                .https_only(false)
                .build()
                .unwrap(),
        });
        (client, state, task)
    }

    async fn add_mock_managed_vpn_user(
        state: &MockRouterState,
        username: &str,
        routeros_id: &str,
        account_id: &str,
        disabled: &str,
    ) {
        state.secrets.lock().await.push(json!({
            ".id": routeros_id,
            "name": username,
            "service": "ovpn",
            "profile": "vpn-default",
            "disabled": disabled,
            "comment": format!("vpn-portal-managed:{account_id}")
        }));
    }

    async fn enable_mock_crl_enforcement(state: &MockRouterState) {
        *state.certificate_settings.lock().await = vec![json!({
            "crl-use": "yes",
            "crl-download": "yes"
        })];
    }

    async fn insert_test_owner(
        app: &axum::Router,
        database: &sqlx::SqlitePool,
    ) -> (String, String) {
        let password = test_credential();
        let password_hash = hash_password(Zeroizing::new(password.clone()))
            .await
            .expect("owner test password hash");
        sqlx::query("INSERT INTO owner_account (id,email,password_hash) VALUES (1,?,?)")
            .bind(TEST_OWNER_EMAIL)
            .bind(password_hash)
            .execute(database)
            .await
            .expect("insert test owner");
        authenticate(app, TEST_OWNER_EMAIL, &password).await
    }

    async fn insert_test_vpn_account(
        database: &sqlx::SqlitePool,
        routeros_state: &MockRouterState,
        username: &str,
        routeros_id: &str,
    ) -> String {
        let account_id = uuid::Uuid::new_v4().simple().to_string();
        let password_hash = hash_password(Zeroizing::new(test_credential()))
            .await
            .expect("client test password hash");
        let email = format!("{username}@example.test");
        sqlx::query(
            "INSERT INTO vpn_account \
                (username,email,password_hash,routeros_id,account_id,status) \
             VALUES (?,?,?,?,?,'active')",
        )
        .bind(username)
        .bind(email)
        .bind(password_hash)
        .bind(routeros_id)
        .bind(&account_id)
        .execute(database)
        .await
        .expect("insert test VPN account");
        add_mock_managed_vpn_user(routeros_state, username, routeros_id, &account_id, "false")
            .await;
        account_id
    }

    fn test_credential() -> String {
        format!("test-{}", uuid::Uuid::new_v4().simple())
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
                    .extension(test_connect_info())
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
        test_app_with_router_and_vault(setup_token, routeros, None).await
    }

    async fn test_app_with_router_and_vault(
        setup_token: Option<&str>,
        routeros: Option<Arc<RouterOsClient>>,
        profile_vault: Option<Arc<super::profile_vault::ProfileVault>>,
    ) -> (axum::Router, sqlx::SqlitePool) {
        test_app_with_device_backend(setup_token, routeros, profile_vault, None).await
    }

    async fn test_app_with_device_backend(
        setup_token: Option<&str>,
        routeros: Option<Arc<RouterOsClient>>,
        profile_vault: Option<Arc<super::profile_vault::ProfileVault>>,
        device_backend: Option<Arc<dyn super::device_http::DeviceLifecycleBackend>>,
    ) -> (axum::Router, sqlx::SqlitePool) {
        test_app_with_device_backend_and_host(
            setup_token,
            routeros,
            profile_vault,
            device_backend,
            "vpn.example.test",
        )
        .await
    }

    async fn test_app_with_device_backend_and_host(
        setup_token: Option<&str>,
        routeros: Option<Arc<RouterOsClient>>,
        profile_vault: Option<Arc<super::profile_vault::ProfileVault>>,
        device_backend: Option<Arc<dyn super::device_http::DeviceLifecycleBackend>>,
        openvpn_public_host: &str,
    ) -> (axum::Router, sqlx::SqlitePool) {
        test_app_with_openvpn_setup(
            setup_token,
            routeros,
            profile_vault,
            device_backend,
            openvpn_public_host,
            None,
        )
        .await
    }

    async fn test_app_with_openvpn_setup(
        setup_token: Option<&str>,
        routeros: Option<Arc<RouterOsClient>>,
        profile_vault: Option<Arc<super::profile_vault::ProfileVault>>,
        device_backend: Option<Arc<dyn super::device_http::DeviceLifecycleBackend>>,
        openvpn_public_host: &str,
        openvpn_setup: Option<super::routeros_setup::Settings>,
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
            owner_email: TEST_OWNER_EMAIL.to_owned(),
            owner_security: None,
            openvpn_public_host: openvpn_public_host.to_owned(),
            profile_vault,
            device_backend,
            openvpn_setup,
            setup_token: Arc::new(Mutex::new(
                setup_token.map(|value| Zeroizing::new(value.to_owned())),
            )),
            account_lifecycle_lock: Arc::new(Mutex::new(())),
            routeros_setup_lock: Arc::new(Mutex::new(())),
            readiness: Arc::new(Mutex::new(None)),
            telegram: Arc::new(crate::telegram_notifications::Notifications::disabled()),
            api_access: Arc::new(crate::management_api::ApiAccess::default()),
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
    async fn readiness_reports_database_sessions_and_live_routeros_connectivity() {
        let (routeros, _, server_task) = start_mock_routeros().await;
        let (app, _) = test_app_with_router(None, Some(routeros)).await;
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let readiness: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(readiness["database"], "ok");
        assert_eq!(readiness["sessions"], "unavailable");
        assert_eq!(readiness["routeros_configured"], true);
        assert_eq!(readiness["routeros_connected"], true);
        server_task.abort();

        let (unconfigured_app, _) = test_app(None).await;
        let response = unconfigured_app
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let readiness: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(readiness["routeros_configured"], false);
        assert_eq!(readiness["routeros_connected"], false);
    }

    #[tokio::test]
    async fn concurrent_public_readiness_calls_share_a_cached_upstream_probe() {
        let (routeros, mock, task) = start_mock_routeros().await;
        let (app, _) = test_app_with_router(None, Some(routeros)).await;
        let mut requests = tokio::task::JoinSet::new();
        for _ in 0..32 {
            let app = app.clone();
            requests.spawn(async move {
                app.oneshot(
                    Request::builder()
                        .uri("/readyz")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
            });
        }
        while let Some(status) = requests.join_next().await {
            // This fixture intentionally has no Redis, so cached readiness is
            // degraded while the RouterOS probe still runs exactly once.
            assert_eq!(status.unwrap(), StatusCode::SERVICE_UNAVAILABLE);
        }
        assert_eq!(mock.resource_reads.load(Ordering::SeqCst), 1);
        tokio::time::sleep(std::time::Duration::from_millis(5010)).await;
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(mock.resource_reads.load(Ordering::SeqCst), 2);
        task.abort();
    }

    #[tokio::test]
    async fn device_issuance_and_reconciliation_reject_password_only_server_before_writes() {
        let (routeros, mock, task) = start_mock_routeros().await;
        let backend = super::routeros_device::RouterOsDeviceLifecycleBackend::new(
            routeros,
            "vpn.example.test".to_owned(),
            true,
        );
        let request = DeviceIssueRequest {
            device_id: "device-test".to_owned(),
            operation_id: "operation-test".to_owned(),
            common_name: "vpn-device-test".to_owned(),
            csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\ntest".to_owned(),
            expected_remote_address: "vpn.example.test".to_owned(),
        };
        for value in [Some("false"), Some("no"), None, Some("invalid")] {
            let mut servers = mock.ovpn_servers.lock().await;
            if let Some(value) = value {
                servers[0]["require-client-certificate"] = json!(value);
            } else {
                servers[0]
                    .as_object_mut()
                    .unwrap()
                    .remove("require-client-certificate");
            }
            drop(servers);
            assert!(matches!(
                backend.issue(request.clone()).await,
                Err(DeviceBackendError::Unavailable)
            ));
            assert!(matches!(
                backend.reconcile_issue(request.clone()).await,
                Err(DeviceBackendError::Unavailable)
            ));
        }
        assert!(
            mock.operations.lock().await.is_empty(),
            "no certificate API call or write is permitted"
        );
        task.abort();
    }

    #[tokio::test]
    async fn device_issue_route_requires_owner_and_csrf_and_disabled_backend_is_read_only() {
        let (routeros, router_state, server_task) = start_mock_routeros().await;
        let (app, database) = test_app_with_router(None, Some(routeros)).await;
        let password = test_credential();
        let account_id = uuid::Uuid::new_v4().simple().to_string();
        let password_hash = hash_password(Zeroizing::new(password.clone()))
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO vpn_account \
                (username,email,password_hash,routeros_id,account_id,status) \
             VALUES ('client-one','client-one@example.test',?,'*1',?,'active')",
        )
        .bind(password_hash)
        .bind(&account_id)
        .execute(&database)
        .await
        .unwrap();
        add_mock_managed_vpn_user(&router_state, "client-one", "*1", &account_id, "false").await;
        let (client_cookie, client_csrf) = authenticate(&app, "client-one", &password).await;

        let client_attempt = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vpn-users/client-one/devices")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &client_cookie)
                    .header("x-csrf-token", &client_csrf)
                    .header("idempotency-key", test_credential())
                    .body(Body::from(json!({"device_name":"Work laptop"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(client_attempt.status(), StatusCode::FORBIDDEN);

        let (owner_cookie, owner_csrf) = insert_test_owner(&app, &database).await;
        let missing_csrf = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vpn-users/client-one/devices")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &owner_cookie)
                    .header("idempotency-key", test_credential())
                    .body(Body::from(json!({"device_name":"Work laptop"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);

        let capability_status = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/vpn-users/client-one/devices")
                    .header(header::COOKIE, &owner_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(capability_status.status(), StatusCode::OK);
        let capability_body = to_bytes(capability_status.into_body(), usize::MAX)
            .await
            .unwrap();
        let capability_json: serde_json::Value = serde_json::from_slice(&capability_body).unwrap();
        assert_eq!(capability_json["issuance_available"], false);
        assert_eq!(capability_json["revocation_available"], false);

        let disabled_backend = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vpn-users/client-one/devices")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .header("idempotency-key", test_credential())
                    .body(Body::from(json!({"device_name":"Work laptop"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disabled_backend.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(disabled_backend.into_body(), usize::MAX)
            .await
            .unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "device_issuance_unavailable");
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vpn_device")
            .fetch_one(&database)
            .await
            .unwrap();
        assert_eq!(count, 0);
        let issuance_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM vpn_device_issuance_material")
                .fetch_one(&database)
                .await
                .unwrap();
        assert_eq!(issuance_count, 0);
        server_task.abort();
    }

    #[tokio::test]
    async fn uncertain_issue_keeps_one_pending_reservation_and_retry_never_signs_twice() {
        let (routeros, router_state, server_task) = start_mock_routeros().await;
        enable_mock_crl_enforcement(&router_state).await;
        let vault = Arc::new(super::profile_vault::ProfileVault::new(&[0x5a; 32]).unwrap());
        let backend = Arc::new(MockDeviceLifecycleBackend::default());
        let (app, database) =
            test_app_with_device_backend(None, Some(routeros), Some(vault), Some(backend.clone()))
                .await;
        let (owner_cookie, owner_csrf) = insert_test_owner(&app, &database).await;
        let account_id =
            insert_test_vpn_account(&database, &router_state, "client-one", "*CAFE").await;
        let idempotency_key = uuid::Uuid::new_v4().to_string();
        let create_request = |key: &str| {
            Request::builder()
                .method("POST")
                .uri("/api/vpn-users/client-one/devices")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &owner_cookie)
                .header("x-csrf-token", &owner_csrf)
                .header("idempotency-key", key)
                .body(Body::from(json!({"device_name":"Work laptop"}).to_string()))
                .unwrap()
        };

        let first = app
            .clone()
            .oneshot(create_request(&idempotency_key))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::SERVICE_UNAVAILABLE);
        let first_body = to_bytes(first.into_body(), usize::MAX).await.unwrap();
        let first_error: serde_json::Value = serde_json::from_slice(&first_body).unwrap();
        assert_eq!(first_error["error"], "device_issue_unverified");
        assert_eq!(backend.issue_calls.load(Ordering::SeqCst), 1);

        let pending = sqlx::query_as::<_, (String, String, String)>(
            "SELECT id,status,operation_id FROM vpn_device WHERE account_id = ?",
        )
        .bind(&account_id)
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(pending.1, "pending");
        assert!(pending.2.starts_with("op-"));
        let sign_requested: i64 = sqlx::query_scalar(
            "SELECT sign_requested FROM vpn_device_issuance_material WHERE device_id = ?",
        )
        .bind(&pending.0)
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(sign_requested, 1);

        let second_key = uuid::Uuid::new_v4().to_string();
        let second_device = app
            .clone()
            .oneshot(create_request(&second_key))
            .await
            .unwrap();
        assert_eq!(second_device.status(), StatusCode::CONFLICT);
        let second_body = to_bytes(second_device.into_body(), usize::MAX)
            .await
            .unwrap();
        let second_error: serde_json::Value = serde_json::from_slice(&second_body).unwrap();
        assert_eq!(second_error["error"], "device_pending_exists");

        let retry = app.oneshot(create_request(&idempotency_key)).await.unwrap();
        assert_eq!(retry.status(), StatusCode::SERVICE_UNAVAILABLE);
        let retry_body = to_bytes(retry.into_body(), usize::MAX).await.unwrap();
        let retry_error: serde_json::Value = serde_json::from_slice(&retry_body).unwrap();
        assert_eq!(retry_error["error"], "device_issue_unverified");
        assert_eq!(backend.issue_calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.reconcile_calls.load(Ordering::SeqCst), 1);
        let pending_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM vpn_device WHERE account_id = ? AND status = 'pending'",
        )
        .bind(&account_id)
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(pending_count, 1);
        server_task.abort();
    }

    #[tokio::test]
    async fn uncertain_issue_reconciles_matching_certificate_without_signing_twice() {
        let (routeros, router_state, server_task) = start_mock_routeros().await;
        enable_mock_crl_enforcement(&router_state).await;
        let vault = Arc::new(super::profile_vault::ProfileVault::new(&[0x5a; 32]).unwrap());
        let backend = Arc::new(LostResponseMockDeviceLifecycleBackend::default());
        let (app, database) =
            test_app_with_device_backend(None, Some(routeros), Some(vault), Some(backend.clone()))
                .await;
        let (owner_cookie, owner_csrf) = insert_test_owner(&app, &database).await;
        let client_password = test_credential();
        let client_password_hash = hash_password(Zeroizing::new(client_password.clone()))
            .await
            .unwrap();
        let account_id = uuid::Uuid::new_v4().simple().to_string();
        sqlx::query(
            "INSERT INTO vpn_account \
                (username,email,password_hash,routeros_id,account_id,status) \
             VALUES ('client-one','client-one@example.test',?,'*CAFE',?,'active')",
        )
        .bind(client_password_hash)
        .bind(&account_id)
        .execute(&database)
        .await
        .unwrap();
        add_mock_managed_vpn_user(&router_state, "client-one", "*CAFE", &account_id, "false").await;
        let (client_cookie, _) = authenticate(&app, "client-one", &client_password).await;

        let idempotency_key = uuid::Uuid::new_v4().to_string();
        let create_request = |key: &str| {
            Request::builder()
                .method("POST")
                .uri("/api/vpn-users/client-one/devices")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &owner_cookie)
                .header("x-csrf-token", &owner_csrf)
                .header("idempotency-key", key)
                .body(Body::from(json!({"device_name":"Work laptop"}).to_string()))
                .unwrap()
        };

        let first = app
            .clone()
            .oneshot(create_request(&idempotency_key))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(backend.issue_calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.reconcile_calls.load(Ordering::SeqCst), 0);
        let pending = sqlx::query_as::<_, (String, String, Option<String>, Option<String>)>(
            "SELECT id,status,certificate_id,certificate_fingerprint FROM vpn_device \
             WHERE account_id = ?",
        )
        .bind(&account_id)
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(pending.1, "pending");
        assert_eq!(pending.2, None);
        assert_eq!(pending.3, None);
        let sign_requested: i64 = sqlx::query_scalar(
            "SELECT sign_requested FROM vpn_device_issuance_material WHERE device_id = ?",
        )
        .bind(&pending.0)
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(sign_requested, 1);
        let profiles_before_reconciliation: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM vpn_device_profile WHERE device_id = ?")
                .bind(&pending.0)
                .fetch_one(&database)
                .await
                .unwrap();
        assert_eq!(profiles_before_reconciliation, 0);

        let different_key = uuid::Uuid::new_v4().to_string();
        let duplicate = app
            .clone()
            .oneshot(create_request(&different_key))
            .await
            .unwrap();
        assert_eq!(duplicate.status(), StatusCode::CONFLICT);

        let retry = app
            .clone()
            .oneshot(create_request(&idempotency_key))
            .await
            .unwrap();
        assert_eq!(retry.status(), StatusCode::OK);
        let retry_body = to_bytes(retry.into_body(), usize::MAX).await.unwrap();
        let retry_json: serde_json::Value = serde_json::from_slice(&retry_body).unwrap();
        assert_eq!(retry_json["id"], pending.0);
        assert_eq!(retry_json["status"], "active");
        assert_eq!(retry_json["profile_available"], true);
        assert_eq!(backend.issue_calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.reconcile_calls.load(Ordering::SeqCst), 1);

        let stored = sqlx::query_as::<_, (String, Option<String>, Option<String>)>(
            "SELECT status,certificate_id,certificate_fingerprint FROM vpn_device \
             WHERE id = ? AND account_id = ?",
        )
        .bind(&pending.0)
        .bind(&account_id)
        .fetch_one(&database)
        .await
        .unwrap();
        let issued = backend.issued.lock().await.clone().unwrap();
        assert_eq!(stored.0, "active");
        assert_eq!(
            stored.1.as_deref(),
            Some(issued.certificate.certificate_id.as_str())
        );
        assert_eq!(
            stored.2.as_deref(),
            Some(issued.certificate.certificate_fingerprint.as_str())
        );

        let downloaded = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/me/devices/{}/profile", pending.0))
                    .header(header::COOKIE, &client_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(downloaded.status(), StatusCode::OK);
        let profile_bytes = to_bytes(downloaded.into_body(), usize::MAX).await.unwrap();
        let profile_text = std::str::from_utf8(&profile_bytes).unwrap();
        assert!(profile_text.contains("remote vpn.example.test 1194\n"));
        assert!(profile_text.contains("<cert>\n"));
        assert!(profile_text.contains("<key>\n"));

        let idempotent_retry = app.oneshot(create_request(&idempotency_key)).await.unwrap();
        assert_eq!(idempotent_retry.status(), StatusCode::OK);
        assert_eq!(backend.issue_calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.reconcile_calls.load(Ordering::SeqCst), 1);
        server_task.abort();
    }

    #[tokio::test]
    async fn mismatched_reconciliation_identity_keeps_device_pending_without_profile() {
        let (routeros, router_state, server_task) = start_mock_routeros().await;
        enable_mock_crl_enforcement(&router_state).await;
        let vault = Arc::new(super::profile_vault::ProfileVault::new(&[0x5a; 32]).unwrap());
        let backend = Arc::new(LostResponseMockDeviceLifecycleBackend::default());
        let (app, database) =
            test_app_with_device_backend(None, Some(routeros), Some(vault), Some(backend.clone()))
                .await;
        let (owner_cookie, owner_csrf) = insert_test_owner(&app, &database).await;
        let client_password = test_credential();
        let client_password_hash = hash_password(Zeroizing::new(client_password.clone()))
            .await
            .unwrap();
        let account_id = uuid::Uuid::new_v4().simple().to_string();
        sqlx::query(
            "INSERT INTO vpn_account \
                (username,email,password_hash,routeros_id,account_id,status) \
             VALUES ('client-one','client-one@example.test',?,'*CAFE',?,'active')",
        )
        .bind(client_password_hash)
        .bind(&account_id)
        .execute(&database)
        .await
        .unwrap();
        add_mock_managed_vpn_user(&router_state, "client-one", "*CAFE", &account_id, "false").await;
        let (client_cookie, _) = authenticate(&app, "client-one", &client_password).await;
        let idempotency_key = uuid::Uuid::new_v4().to_string();
        let create_request = || {
            Request::builder()
                .method("POST")
                .uri("/api/vpn-users/client-one/devices")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &owner_cookie)
                .header("x-csrf-token", &owner_csrf)
                .header("idempotency-key", &idempotency_key)
                .body(Body::from(json!({"device_name":"Work laptop"}).to_string()))
                .unwrap()
        };

        let first = app.clone().oneshot(create_request()).await.unwrap();
        assert_eq!(first.status(), StatusCode::SERVICE_UNAVAILABLE);
        backend.mismatch_reconciled_common_name().await;

        let retry = app.clone().oneshot(create_request()).await.unwrap();
        assert_eq!(retry.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(backend.issue_calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.reconcile_calls.load(Ordering::SeqCst), 1);
        let pending = sqlx::query_as::<_, (String, String, Option<String>, Option<String>)>(
            "SELECT id,status,certificate_id,certificate_fingerprint FROM vpn_device \
             WHERE account_id = ?",
        )
        .bind(&account_id)
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(pending.1, "pending");
        assert_eq!(pending.2, None);
        assert_eq!(pending.3, None);
        let profile_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM vpn_device_profile WHERE device_id = ?")
                .bind(&pending.0)
                .fetch_one(&database)
                .await
                .unwrap();
        assert_eq!(profile_count, 0);
        let download = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/me/devices/{}/profile", pending.0))
                    .header(header::COOKIE, &client_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(download.status(), StatusCode::NOT_FOUND);
        server_task.abort();
    }

    #[tokio::test]
    async fn profile_issuance_fails_when_server_identity_does_not_match_configured_vpn_host() {
        let (routeros, router_state, server_task) = start_mock_routeros().await;
        enable_mock_crl_enforcement(&router_state).await;
        let vault = Arc::new(super::profile_vault::ProfileVault::new(&[0x5a; 32]).unwrap());
        let backend = Arc::new(SuccessfulMockDeviceLifecycleBackend::default());
        *backend.remote_address_override.lock().await = Some("vpn.example.test".to_owned());
        let (app, database) = test_app_with_device_backend_and_host(
            None,
            Some(routeros),
            Some(vault),
            Some(backend.clone()),
            "other.example.test",
        )
        .await;
        let (owner_cookie, owner_csrf) = insert_test_owner(&app, &database).await;

        let client_password = test_credential();
        let client_password_hash = hash_password(Zeroizing::new(client_password))
            .await
            .unwrap();
        let account_id = uuid::Uuid::new_v4().simple().to_string();
        sqlx::query(
            "INSERT INTO vpn_account \
                (username,email,password_hash,routeros_id,account_id,status) \
             VALUES ('client-one','client-one@example.test',?,'*CAFE',?,'active')",
        )
        .bind(client_password_hash)
        .bind(&account_id)
        .execute(&database)
        .await
        .unwrap();
        add_mock_managed_vpn_user(&router_state, "client-one", "*CAFE", &account_id, "false").await;

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vpn-users/client-one/devices")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .header("idempotency-key", uuid::Uuid::new_v4().to_string())
                    .body(Body::from(json!({"device_name":"Work laptop"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "ovpn_public_host_certificate_mismatch");
        assert_eq!(backend.issue_calls.load(Ordering::SeqCst), 1);

        let (status, certificate_id): (String, Option<String>) =
            sqlx::query_as("SELECT status,certificate_id FROM vpn_device WHERE account_id = ?")
                .bind(&account_id)
                .fetch_one(&database)
                .await
                .unwrap();
        assert_eq!(status, "pending");
        assert_eq!(certificate_id, None);
        let profile_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vpn_device_profile")
            .fetch_one(&database)
            .await
            .unwrap();
        assert_eq!(profile_count, 0);
        server_task.abort();
    }

    #[tokio::test]
    async fn successful_device_issue_download_and_confirmed_revocation_follow_lifecycle() {
        let (routeros, router_state, server_task) = start_mock_routeros().await;
        enable_mock_crl_enforcement(&router_state).await;
        let vault = Arc::new(super::profile_vault::ProfileVault::new(&[0x5a; 32]).unwrap());
        let backend = Arc::new(SuccessfulMockDeviceLifecycleBackend::default());
        let (app, database) = test_app_with_device_backend_and_host(
            None,
            Some(routeros),
            Some(vault),
            Some(backend.clone()),
            "vpn.owner-domain.example.com",
        )
        .await;
        let (owner_cookie, owner_csrf) = insert_test_owner(&app, &database).await;

        let client_password = test_credential();
        let client_password_hash = hash_password(Zeroizing::new(client_password.clone()))
            .await
            .unwrap();
        let account_id = uuid::Uuid::new_v4().simple().to_string();
        sqlx::query(
            "INSERT INTO vpn_account \
                (username,email,password_hash,routeros_id,account_id,status) \
             VALUES ('client-one','client-one@example.test',?,'*CAFE',?,'active')",
        )
        .bind(client_password_hash)
        .bind(&account_id)
        .execute(&database)
        .await
        .unwrap();
        add_mock_managed_vpn_user(&router_state, "client-one", "*CAFE", &account_id, "false").await;
        let (client_cookie, _) = authenticate(&app, "client-one", &client_password).await;

        let created = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vpn-users/client-one/devices")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .header("idempotency-key", uuid::Uuid::new_v4().to_string())
                    .body(Body::from(json!({"device_name":"Work laptop"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::CREATED);
        let created_body = to_bytes(created.into_body(), usize::MAX).await.unwrap();
        let created_json: serde_json::Value = serde_json::from_slice(&created_body).unwrap();
        assert_eq!(created_json["status"], "active");
        assert_eq!(created_json["profile_available"], true);
        assert_eq!(backend.issue_calls.load(Ordering::SeqCst), 1);
        let device_id = created_json["id"].as_str().unwrap().to_owned();

        let stored = sqlx::query_as::<_, (String, Option<String>, Option<String>)>(
            "SELECT status,certificate_id,certificate_fingerprint FROM vpn_device \
             WHERE id = ? AND account_id = ?",
        )
        .bind(&device_id)
        .bind(&account_id)
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(stored.0, "active");
        assert!(
            stored
                .1
                .as_deref()
                .is_some_and(|id| id.starts_with("mock-cert-"))
        );
        assert!(
            stored
                .2
                .as_deref()
                .is_some_and(|fingerprint| fingerprint.starts_with("sha256:"))
        );

        let downloaded = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/me/devices/{device_id}/profile"))
                    .header(header::COOKIE, &client_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(downloaded.status(), StatusCode::OK);
        assert_eq!(
            downloaded.headers()[header::CONTENT_TYPE],
            "application/x-openvpn-profile"
        );
        assert_eq!(
            downloaded.headers()[header::CACHE_CONTROL],
            "no-store, private"
        );
        let profile_bytes = to_bytes(downloaded.into_body(), usize::MAX).await.unwrap();
        let profile_text = std::str::from_utf8(&profile_bytes).unwrap();
        assert!(profile_text.contains("remote vpn.owner-domain.example.com 1194\n"));
        assert!(profile_text.contains("<ca>\n"));
        assert!(profile_text.contains("<cert>\n"));
        assert!(profile_text.contains("<key>\n"));

        let revoked = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/vpn-users/client-one/devices/{device_id}"))
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(revoked.status(), StatusCode::NO_CONTENT);
        assert_eq!(backend.revoke_calls.load(Ordering::SeqCst), 1);
        assert!(backend.revocation_verified.load(Ordering::SeqCst));

        let stored_status: String =
            sqlx::query_scalar("SELECT status FROM vpn_device WHERE id = ?")
                .bind(&device_id)
                .fetch_one(&database)
                .await
                .unwrap();
        assert_eq!(stored_status, "revoked");
        let profile_rows: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM vpn_device_profile WHERE device_id = ?")
                .bind(&device_id)
                .fetch_one(&database)
                .await
                .unwrap();
        assert_eq!(profile_rows, 0);

        let blocked_download = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/me/devices/{device_id}/profile"))
                    .header(header::COOKIE, &client_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked_download.status(), StatusCode::NOT_FOUND);
        server_task.abort();
    }

    #[tokio::test]
    async fn uncertain_revocation_keeps_downloads_blocked_and_device_revoking() {
        let (routeros, router_state, server_task) = start_mock_routeros().await;
        enable_mock_crl_enforcement(&router_state).await;
        let vault = Arc::new(super::profile_vault::ProfileVault::new(&[0xa5; 32]).unwrap());
        let backend = Arc::new(MockDeviceLifecycleBackend::default());
        let (app, database) = test_app_with_device_backend(
            None,
            Some(routeros),
            Some(vault.clone()),
            Some(backend.clone()),
        )
        .await;
        let (owner_cookie, owner_csrf) = insert_test_owner(&app, &database).await;
        let account_id =
            insert_test_vpn_account(&database, &router_state, "client-one", "*BEEF").await;
        let device_id = uuid::Uuid::new_v4().simple().to_string();
        sqlx::query(
            "INSERT INTO vpn_device \
                (id,account_id,device_name,certificate_id,certificate_fingerprint,status,operation_id) \
             VALUES (?,?,?,'router-cert-one','sha256:fixture','active','issue-op-one')",
        )
        .bind(&device_id)
        .bind(&account_id)
        .bind("Work laptop")
        .execute(&database)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO vpn_device_profile (device_id,nonce,ciphertext,key_version) \
             VALUES (?,?,?,1)",
        )
        .bind(&device_id)
        .bind(vec![0u8; 12])
        .bind(vec![1u8; 17])
        .execute(&database)
        .await
        .unwrap();

        let revoked = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/vpn-users/client-one/devices/{device_id}"))
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(revoked.status(), StatusCode::SERVICE_UNAVAILABLE);
        let revoked_body = to_bytes(revoked.into_body(), usize::MAX).await.unwrap();
        let error: serde_json::Value = serde_json::from_slice(&revoked_body).unwrap();
        assert_eq!(error["error"], "device_revoke_unverified");
        assert_eq!(backend.revoke_calls.load(Ordering::SeqCst), 1);

        let status: String = sqlx::query_scalar("SELECT status FROM vpn_device WHERE id = ?")
            .bind(&device_id)
            .fetch_one(&database)
            .await
            .unwrap();
        assert_eq!(status, "revoking");
        let profile_rows: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM vpn_device_profile WHERE device_id = ?")
                .bind(&device_id)
                .fetch_one(&database)
                .await
                .unwrap();
        assert_eq!(profile_rows, 0);
        assert!(matches!(
            super::profile_vault::load_active_profile(&database, &vault, &account_id, &device_id)
                .await,
            Err(super::profile_vault::ProfileVaultError::NotFound)
        ));
        server_task.abort();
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
        .bind(TEST_OWNER_EMAIL)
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
            .bind(TEST_OWNER_EMAIL)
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
                    .extension(test_connect_info())
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(
                        json!({"identity":TEST_OWNER_EMAIL,"password":password}).to_string(),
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
                    .extension(test_connect_info())
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", csrf)
                    .body(Body::from(
                        json!({"identity":TEST_OWNER_EMAIL,"password":password}).to_string(),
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

    #[tokio::test]
    async fn logout_rejects_the_previous_cookie_and_clears_the_browser_cookie() {
        let (app, database) = test_app(None).await;
        let (cookie, csrf) = insert_test_owner(&app, &database).await;
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/session")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(
            response.headers()[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .contains("Max-Age=0")
        );
        let rejected = app
            .oneshot(
                Request::builder()
                    .uri("/api/routeros/inventory")
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn csrf_tokens_are_distinct() {
        assert_ne!(new_csrf_token(), new_csrf_token());
    }

    #[test]
    fn vpn_user_inputs_and_routeros_ids_are_narrowly_validated() {
        assert!(super::valid_vpn_username("client-01.test_name"));
        assert!(super::valid_vpn_username("a".repeat(27).as_str()));
        assert!(!super::valid_vpn_username("a".repeat(28).as_str()));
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
    fn ovpn_server_selection_requires_one_unambiguous_profile_compatible_server() {
        let ready = json!({
            "name": "main",
            "disabled": "false",
            "protocol": "tcp",
            "port": "1194",
            "mode": "ip",
            "tls-version": "only-1.2",
            "auth": "null",
            "cipher": "aes256-gcm",
            "certificate": "server-cert",
            "default-profile": "vpn-default",
            "require-client-certificate": "true"
        });
        let mut no_server_certificate = ready.clone();
        no_server_certificate["certificate"] = json!("none");
        let mut invalid_port = ready.clone();
        invalid_port["port"] = json!("65536");
        let mut weak_tls = ready.clone();
        weak_tls["tls-version"] = json!("any");
        let mut unsupported_mode = ready.clone();
        unsupported_mode["mode"] = json!("ethernet");
        let mut unsupported_crypto = ready.clone();
        unsupported_crypto["cipher"] = json!("blowfish128");
        let cases = [
            (json!([]), false),
            (json!([{"name":"disabled","disabled":"true"}]), false),
            (
                json!([ready.clone(), {"name":"old","disabled":"true"}]),
                true,
            ),
            (json!([ready.clone(), ready.clone()]), false),
            (json!([{"name":"main","disabled":"false"}]), false),
            (json!([no_server_certificate]), false),
            (json!([invalid_port]), false),
            (json!([weak_tls]), false),
            (json!([unsupported_mode]), false),
            (json!([unsupported_crypto]), false),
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

    #[test]
    fn certificate_revocation_status_requires_one_explicit_routeros_setting() {
        let enabled: Vec<super::RouterCertificateSettings> = serde_json::from_value(json!([{
            "crl-use": "yes",
            "crl-download": "true"
        }]))
        .unwrap();
        let enabled =
            super::map_certificate_revocation_status(enabled, Some(json!([{"crl-plain":"yes"}])));
        assert_eq!(enabled.crl_use, Some(true));
        assert_eq!(enabled.crl_download, Some(true));
        assert_eq!(enabled.crl_http_enabled, Some(true));

        let disabled: Vec<super::RouterCertificateSettings> = serde_json::from_value(json!([{
            "crl-use": "no",
            "crl-download": "false"
        }]))
        .unwrap();
        let disabled =
            super::map_certificate_revocation_status(disabled, Some(json!({"crl-plain":"no"})));
        assert_eq!(disabled.crl_use, Some(false));
        assert_eq!(disabled.crl_download, Some(false));
        assert_eq!(disabled.crl_http_enabled, Some(false));

        let missing: Vec<super::RouterCertificateSettings> = Vec::new();
        let missing = super::map_certificate_revocation_status(missing, None);
        assert_eq!(missing.crl_use, None);
        assert_eq!(missing.crl_download, None);
        assert_eq!(missing.crl_http_enabled, None);

        let ambiguous: Vec<super::RouterCertificateSettings> = serde_json::from_value(json!([
            {"crl-use":"yes","crl-download":"yes"},
            {"crl-use":"no","crl-download":"no"}
        ]))
        .unwrap();
        let ambiguous = super::map_certificate_revocation_status(ambiguous, Some(json!([])));
        assert_eq!(ambiguous.crl_use, None);
        assert_eq!(ambiguous.crl_download, None);
        assert_eq!(ambiguous.crl_http_enabled, None);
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
        let owner_password = test_credential();
        let owner_hash = hash_password(Zeroizing::new(owner_password.clone()))
            .await
            .unwrap();
        sqlx::query("INSERT INTO owner_account (id,email,password_hash) VALUES (1,?,?)")
            .bind(TEST_OWNER_EMAIL)
            .bind(owner_hash)
            .execute(&database)
            .await
            .unwrap();
        let (owner_cookie, owner_csrf) =
            authenticate(&app, TEST_OWNER_EMAIL, &owner_password).await;
        let client_password = test_credential();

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
                            "password":client_password,
                            "password_confirmation":client_password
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
    async fn owner_add_is_rejected_before_routeros_write_when_profile_certificate_is_unverified() {
        let (routeros, mock, server_task) = start_mock_routeros().await;
        mock.ovpn_servers.lock().await[0]["require-client-certificate"] = json!("false");
        let backend = Arc::new(MockDeviceLifecycleBackend::default());
        backend.profile_ca_fail.store(true, Ordering::SeqCst);
        let (app, database) =
            test_app_with_device_backend(None, Some(routeros), None, Some(backend)).await;
        let owner_password = test_credential();
        let owner_hash = hash_password(Zeroizing::new(owner_password.clone()))
            .await
            .unwrap();
        sqlx::query("INSERT INTO owner_account (id,email,password_hash) VALUES (1,?,?)")
            .bind(TEST_OWNER_EMAIL)
            .bind(owner_hash)
            .execute(&database)
            .await
            .unwrap();
        let (owner_cookie, owner_csrf) =
            authenticate(&app, TEST_OWNER_EMAIL, &owner_password).await;
        let client_password = test_credential();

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
                            "username":"client-unverified-cert",
                            "email":"unverified-cert@example.test",
                            "password":client_password,
                            "password_confirmation":client_password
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
            "SELECT COUNT(*) FROM vpn_account WHERE username = 'client-unverified-cert'",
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
        mock_router.ovpn_servers.lock().await[0]["require-client-certificate"] = json!("false");
        let backend = Arc::new(MockDeviceLifecycleBackend::default());
        let (app, database) =
            test_app_with_device_backend(None, Some(routeros.clone()), None, Some(backend)).await;
        let owner_password = test_credential();
        let owner_hash = hash_password(Zeroizing::new(owner_password.clone()))
            .await
            .unwrap();
        sqlx::query("INSERT INTO owner_account (id,email,password_hash) VALUES (1,?,?)")
            .bind(TEST_OWNER_EMAIL)
            .bind(owner_hash)
            .execute(&database)
            .await
            .unwrap();
        let (owner_cookie, owner_csrf) =
            authenticate(&app, TEST_OWNER_EMAIL, &owner_password).await;
        let client_password = test_credential();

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
            .oneshot(create(&client_password, "client@example.test"))
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::CREATED);
        let created_body = to_bytes(created.into_body(), usize::MAX).await.unwrap();
        assert!(!String::from_utf8_lossy(&created_body).contains(&client_password));
        let stored = sqlx::query_as::<_, (String, String, String)>(
            "SELECT account_id, routeros_id, status FROM vpn_account WHERE username = 'client-one'",
        )
        .fetch_one(&database)
        .await
        .unwrap();
        assert!(stored.0.len() > 20);
        assert_eq!(stored.1, "*1");
        *mock_router.ppp_profiles.lock().await =
            vec![json!({"name":"vpn-default"}), json!({"name":"vpn-premium"})];
        assert!(
            mock_router
                .secret_queries
                .lock()
                .await
                .iter()
                .all(|query| query.contains(".id"))
        );
        assert_eq!(stored.2, "active");
        let (client_cookie, client_csrf) = authenticate(&app, "client-one", &client_password).await;
        for (method, uri, body) in [
            (
                "PATCH",
                "/api/vpn-users/client-one",
                json!({"profile":"vpn-default"}),
            ),
            (
                "PATCH",
                "/api/vpn-users/client-one/state",
                json!({"enabled":false}),
            ),
            (
                "PUT",
                "/api/vpn-users/client-one/password",
                json!({"password":"new-password-123","password_confirmation":"new-password-123"}),
            ),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::COOKIE, &client_cookie)
                        .header("x-csrf-token", &client_csrf)
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {uri}");
        }
        let missing_csrf = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/vpn-users/client-one/state")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &owner_cookie)
                    .body(Body::from(json!({"enabled":false}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);
        let suspend = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/vpn-users/client-one/state")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .body(Body::from(json!({"enabled":false}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(suspend.status(), StatusCode::OK);
        assert_eq!(mock_router.secrets.lock().await[0]["disabled"], "true");
        let changed_password = test_credential();
        let change_password = app.clone().oneshot(Request::builder()
            .method("PUT").uri("/api/vpn-users/client-one/password")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, &owner_cookie).header("x-csrf-token", &owner_csrf)
            .body(Body::from(json!({"password":changed_password,"password_confirmation":changed_password}).to_string())).unwrap()).await.unwrap();
        assert_eq!(change_password.status(), StatusCode::OK);
        assert_eq!(
            mock_router.secrets.lock().await[0]["password"],
            changed_password
        );
        assert_eq!(mock_router.secrets.lock().await[0]["disabled"], "true");

        let edit_profile = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/vpn-users/client-one")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .body(Body::from(json!({"profile":"vpn-premium"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(edit_profile.status(), StatusCode::OK);
        assert_eq!(
            mock_router.secrets.lock().await[0]["profile"],
            "vpn-premium"
        );
        assert_eq!(
            mock_router.secrets.lock().await[0]["password"],
            changed_password
        );

        let invalid_profile = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/vpn-users/client-one")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .body(Body::from(json!({"profile":"missing-profile"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid_profile.status(), StatusCode::BAD_REQUEST);
        let failed_edit = sqlx::query_as::<_, (String, String, String, String)>(
            "SELECT actor, actor_role, target, outcome FROM portal_audit_event WHERE action = 'edit_user_profile' ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(
            failed_edit,
            (
                TEST_OWNER_EMAIL.to_owned(),
                "owner".to_owned(),
                "client-one".to_owned(),
                "failure".to_owned()
            )
        );

        let activate = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/vpn-users/client-one/state")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .body(Body::from(json!({"enabled":true}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(activate.status(), StatusCode::OK);
        assert_eq!(mock_router.secrets.lock().await[0]["disabled"], "false");
        let stored_password_hash: String =
            sqlx::query_scalar("SELECT password_hash FROM vpn_account WHERE account_id = ?")
                .bind(&stored.0)
                .fetch_one(&database)
                .await
                .unwrap();
        assert!(
            super::verify_password(
                stored_password_hash,
                Zeroizing::new(changed_password.clone())
            )
            .await
        );
        let (updated_client_cookie, updated_client_csrf) =
            authenticate(&app, "client-one", &changed_password).await;
        // A session authenticated before the reset cannot obtain the replacement credential.
        let stale_download = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/me/profile")
                    .header(header::COOKIE, &client_cookie)
                    .header("x-csrf-token", &client_csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stale_download.status(), StatusCode::UNAUTHORIZED);
        let downloaded_profile = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/me/profile")
                    .header(header::COOKIE, &updated_client_cookie)
                    .header("x-csrf-token", &updated_client_csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(downloaded_profile.status(), StatusCode::OK);
        let downloaded_profile = String::from_utf8(
            to_bytes(downloaded_profile.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(downloaded_profile.contains("<auth-user-pass>\nclient-one\n"));
        assert!(downloaded_profile.contains(&format!("\n{changed_password}\n</auth-user-pass>")));
        // Failure after the remote password write durably blocks client access until owner retry.
        sqlx::raw_sql("CREATE TRIGGER fail_password_completion BEFORE UPDATE OF password_hash ON vpn_account BEGIN SELECT RAISE(FAIL, 'test completion failure'); END;")
            .execute(&database).await.unwrap();
        let retry_password = test_credential();
        let reset_request = || {
            Request::builder()
                .method("PUT")
                .uri("/api/vpn-users/client-one/password")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &owner_cookie)
                .header("x-csrf-token", &owner_csrf)
                .body(Body::from(
                    json!({"password":retry_password,"password_confirmation":retry_password})
                        .to_string(),
                ))
                .unwrap()
        };
        let failed_completion = app.clone().oneshot(reset_request()).await.unwrap();
        assert_eq!(failed_completion.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            mock_router.secrets.lock().await[0]["password"],
            retry_password
        );
        let pending: i64 = sqlx::query_scalar(
            "SELECT password_update_pending FROM vpn_account WHERE account_id = ?",
        )
        .bind(&stored.0)
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(pending, 1);
        let blocked_download = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/me/profile")
                    .header(header::COOKIE, &updated_client_cookie)
                    .header("x-csrf-token", &updated_client_csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked_download.status(), StatusCode::UNAUTHORIZED);
        sqlx::raw_sql("DROP TRIGGER fail_password_completion;")
            .execute(&database)
            .await
            .unwrap();
        let repaired = app.clone().oneshot(reset_request()).await.unwrap();
        assert_eq!(repaired.status(), StatusCode::OK);
        let pending: i64 = sqlx::query_scalar(
            "SELECT password_update_pending FROM vpn_account WHERE account_id = ?",
        )
        .bind(&stored.0)
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(pending, 0);
        // Restore the test's subsequent client credential through the same endpoint.
        let restored = app.clone().oneshot(Request::builder().method("PUT")
            .uri("/api/vpn-users/client-one/password")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, &owner_cookie).header("x-csrf-token", &owner_csrf)
            .body(Body::from(json!({"password":changed_password,"password_confirmation":changed_password}).to_string())).unwrap()).await.unwrap();
        assert_eq!(restored.status(), StatusCode::OK);
        mock_router.operations.lock().await.clear();

        sqlx::query(
            "INSERT INTO vpn_device (id,account_id,device_name,certificate_id,certificate_fingerprint,status) VALUES ('device-one',?,'Work laptop','cert-one','sha256:test','active')",
        )
        .bind(&stored.0)
        .execute(&database)
        .await
        .unwrap();
        let (client_cookie, client_csrf) =
            authenticate(&app, "client-one", &changed_password).await;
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

        sqlx::query("UPDATE vpn_device SET status = 'revoked', revoked_at = CURRENT_TIMESTAMP WHERE id = 'device-one'")
            .execute(&database)
            .await
            .unwrap();
        mock_router.active_sessions.lock().await.push(json!({
            ".id": "*100",
            "name": "client-one",
            "service": "ovpn",
            "uptime": "00:12:34"
        }));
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
        assert!(mock_router.active_sessions.lock().await.is_empty());
        assert_eq!(
            mock_operations,
            vec!["PATCH *1", "DELETE ACTIVE *100", "DELETE *1"]
        );

        let recreated = app
            .clone()
            .oneshot(create(&test_credential(), "client@example.test"))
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
    async fn owner_delete_refuses_a_secret_whose_marker_changes_after_disable() {
        let (routeros, mock, server_task) = start_mock_routeros().await;
        *mock.mutate_secret_identity_after_disable.lock().await = true;
        let (app, database) = test_app_with_router(None, Some(routeros)).await;
        let owner_password = test_credential();
        let owner_hash = hash_password(Zeroizing::new(owner_password.clone()))
            .await
            .unwrap();
        sqlx::query("INSERT INTO owner_account (id,email,password_hash) VALUES (1,?,?)")
            .bind(TEST_OWNER_EMAIL)
            .bind(owner_hash)
            .execute(&database)
            .await
            .unwrap();
        let (owner_cookie, owner_csrf) =
            authenticate(&app, TEST_OWNER_EMAIL, &owner_password).await;
        let account_id = "managed-account";
        add_mock_managed_vpn_user(&mock, "client-one", "*1", account_id, "false").await;
        let client_password = test_credential();
        let password_hash = hash_password(Zeroizing::new(client_password))
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO vpn_account (username,email,password_hash,routeros_id,account_id,status) VALUES ('client-one','client@example.test',?,'*1',?,'active')",
        )
        .bind(password_hash)
        .bind(account_id)
        .execute(&database)
        .await
        .unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/vpn-users/client-one")
                    .header(header::COOKIE, owner_cookie)
                    .header("x-csrf-token", owner_csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "vpn_user_delete_unverified");
        let account_status: String =
            sqlx::query_scalar("SELECT status FROM vpn_account WHERE account_id = ?")
                .bind(account_id)
                .fetch_one(&database)
                .await
                .unwrap();
        assert_eq!(account_status, "revoking");
        assert_eq!(mock.operations.lock().await.as_slice(), ["PATCH *1"]);
        assert_eq!(mock.secrets.lock().await[0][".id"], "*1");
        server_task.abort();
    }

    #[tokio::test]
    async fn owner_add_compensates_when_routeros_saves_but_loses_the_create_response() {
        let (routeros, mock_router, server_task) = start_mock_routeros().await;
        *mock_router.fail_create_after_save.lock().await = true;
        mock_router.ovpn_servers.lock().await[0]["require-client-certificate"] = json!("false");
        *mock_router.active_sessions.lock().await = vec![json!({
            ".id": "*100",
            "name": "client-timeout",
            "service": "ovpn",
            "uptime": "00:00:30"
        })];
        let backend = Arc::new(MockDeviceLifecycleBackend::default());
        let (app, database) =
            test_app_with_device_backend(None, Some(routeros), None, Some(backend)).await;
        let owner_password = test_credential();
        let owner_hash = hash_password(Zeroizing::new(owner_password.clone()))
            .await
            .unwrap();
        sqlx::query("INSERT INTO owner_account (id,email,password_hash) VALUES (1,?,?)")
            .bind(TEST_OWNER_EMAIL)
            .bind(owner_hash)
            .execute(&database)
            .await
            .unwrap();
        let (owner_cookie, owner_csrf) =
            authenticate(&app, TEST_OWNER_EMAIL, &owner_password).await;
        let client_password = test_credential();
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
                            "password":client_password,
                            "password_confirmation":client_password
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(mock_router.secrets.lock().await.is_empty());
        let active_after = mock_router.active_sessions.lock().await.clone();
        assert!(
            active_after.is_empty(),
            "sessions={active_after:?}; operations={:?}",
            mock_router.operations.lock().await
        );
        assert_eq!(
            mock_router.operations.lock().await.as_slice(),
            ["PATCH *1", "DELETE ACTIVE *100", "DELETE *1"]
        );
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
        let key = login_rate_limit_key("Owner@example.test");
        assert_eq!(key, login_rate_limit_key("owner@example.test"));
        assert!(!key.contains("example.test"));
    }

    #[test]
    fn login_source_rate_limit_keys_hide_addresses_and_group_ipv6_subnets() {
        let ipv4: SocketAddr = "192.0.2.10:1234".parse().unwrap();
        let ipv4_other_port: SocketAddr = "192.0.2.10:4321".parse().unwrap();
        let ipv4_mapped: SocketAddr = "[::ffff:192.0.2.10]:9999".parse().unwrap();
        let ipv6_a: SocketAddr = "[2001:db8:1:2:1111::1]:1234".parse().unwrap();
        let ipv6_same_prefix: SocketAddr = "[2001:db8:1:2:ffff::2]:4321".parse().unwrap();
        let ipv6_other_prefix: SocketAddr = "[2001:db8:1:3::1]:1234".parse().unwrap();

        let ipv4_key = login_source_rate_limit_key(ipv4);
        assert_eq!(ipv4_key, login_source_rate_limit_key(ipv4_other_port));
        assert_eq!(ipv4_key, login_source_rate_limit_key(ipv4_mapped));
        assert!(!ipv4_key.contains("192.0.2.10"));
        assert_eq!(
            login_source_rate_limit_key(ipv6_a),
            login_source_rate_limit_key(ipv6_same_prefix)
        );
        assert_ne!(
            login_source_rate_limit_key(ipv6_a),
            login_source_rate_limit_key(ipv6_other_prefix)
        );
    }

    #[test]
    fn login_attempt_limits_and_expiry_repair_are_explicit() {
        assert!(!login_attempt_limit_exceeded(10, 100));
        assert!(login_attempt_limit_exceeded(11, 0));
        assert!(login_attempt_limit_exceeded(0, 101));
        assert!(login_attempt_ttl_needed(1, -2));
        assert!(!login_attempt_ttl_needed(2, 899));
        assert!(login_attempt_ttl_needed(2, -1));
        assert!(login_attempt_ttl_needed(2, -2));
    }

    #[tokio::test]
    async fn stalled_redis_commands_and_readiness_finish_with_finite_deadlines() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tower_sessions_redis_store::fred::{
            interfaces::ClientLike, prelude::Config as RedisConfig,
        };

        let performance = super::redis_performance_config();
        assert_eq!(
            performance.default_command_timeout,
            std::time::Duration::from_secs(5)
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let stall = Arc::new(AtomicBool::new(false));
        let server_stall = stall.clone();
        // Speak enough real RESP2 for fred's connection handshake, then keep
        // the TCP connection open without answering application commands.
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            loop {
                let mut line = String::new();
                if socket.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                let count = line
                    .trim()
                    .strip_prefix('*')
                    .unwrap()
                    .parse::<usize>()
                    .unwrap();
                let mut arguments = Vec::new();
                for _ in 0..count {
                    line.clear();
                    socket.read_line(&mut line).await.unwrap();
                    let length = line
                        .trim()
                        .strip_prefix('$')
                        .unwrap()
                        .parse::<usize>()
                        .unwrap();
                    let mut bytes = vec![0; length + 2];
                    socket.read_exact(&mut bytes).await.unwrap();
                    arguments.push(String::from_utf8(bytes[..length].to_vec()).unwrap());
                }
                if server_stall.load(Ordering::SeqCst) {
                    std::future::pending::<()>().await;
                }
                let response = match arguments[0].to_ascii_uppercase().as_str() {
                    "PING" => "+PONG\r\n".to_owned(),
                    "CLIENT" => ":1\r\n".to_owned(),
                    "INFO" => {
                        let version = "redis_version:7.0.0\r\n";
                        format!("${}\r\n{version}\r\n", version.len())
                    }
                    _ => "+OK\r\n".to_owned(),
                };
                socket
                    .get_mut()
                    .write_all(response.as_bytes())
                    .await
                    .unwrap();
            }
        });
        let redis = super::redis_pool(
            RedisConfig::from_url(&format!("redis://{address}")).unwrap(),
            1,
        )
        .unwrap();
        let connection = redis.connect();
        tokio::time::timeout(std::time::Duration::from_secs(2), redis.wait_for_connect())
            .await
            .expect("test RESP handshake must complete")
            .unwrap();
        stall.store(true, Ordering::SeqCst);
        let ping = tokio::time::timeout(
            std::time::Duration::from_secs(6),
            redis.ping::<String>(None),
        )
        .await
        .expect("Redis command deadline must be finite");
        assert!(ping.is_err());

        let (_, database) = test_app(None).await;
        let state = AppState {
            database,
            redis: Some(redis),
            routeros: None,
            owner_email: TEST_OWNER_EMAIL.to_owned(),
            owner_security: None,
            openvpn_public_host: "vpn.example.test".to_owned(),
            profile_vault: None,
            device_backend: None,
            openvpn_setup: None,
            setup_token: Arc::new(Mutex::new(None)),
            account_lifecycle_lock: Arc::new(Mutex::new(())),
            routeros_setup_lock: Arc::new(Mutex::new(())),
            readiness: Arc::new(Mutex::new(None)),
            telegram: Arc::new(crate::telegram_notifications::Notifications::disabled()),
            api_access: Arc::new(crate::management_api::ApiAccess::default()),
            dummy_password_hash: test_credential(),
        };
        let app = app(state, MemoryStore::default());
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(6),
            app.clone().oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            ),
        )
        .await
        .expect("readiness must terminate even when connected Redis stalls")
        .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let response = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            app.oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            ),
        )
        .await
        .expect("completed degraded probe must release the cache mutex")
        .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        connection.abort();
        server.abort();
    }

    #[tokio::test]
    #[ignore = "requires an explicitly provisioned isolated Redis at TEST_REDIS_URL"]
    async fn redis_integration_login_limits_sessions_recover_after_all_pool_connections_are_killed()
    {
        use tower_sessions_redis_store::{
            RedisStore,
            fred::{
                interfaces::{ClientLike, KeysInterface},
                prelude::Config as RedisConfig,
                types::{ClusterHash, CustomCommand},
            },
        };

        let redis_url = std::env::var("TEST_REDIS_URL")
            .expect("provision an isolated test Redis and set TEST_REDIS_URL explicitly");
        let redis = super::redis_pool(RedisConfig::from_url(&redis_url).unwrap(), 2).unwrap();
        let connection = redis.connect();
        tokio::time::timeout(std::time::Duration::from_secs(5), redis.wait_for_connect())
            .await
            .expect("isolated Redis connection timed out")
            .unwrap();
        let namespace = uuid::Uuid::new_v4().simple().to_string();
        let prefix = format!("vpn-test-{namespace}:");
        let identity = format!("{namespace}@example.test");
        let peer = SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(uuid::Uuid::new_v4().as_u128())),
            54321,
        );
        let peer_key = login_source_rate_limit_key(peer);
        let identity_key = login_rate_limit_key(&identity);
        let (_, database) = test_app(None).await;
        let password = test_credential();
        sqlx::query("INSERT INTO owner_account (id,email,password_hash) VALUES (1,?,?)")
            .bind(&identity)
            .bind(
                hash_password(Zeroizing::new(password.clone()))
                    .await
                    .unwrap(),
            )
            .execute(&database)
            .await
            .unwrap();
        let state = AppState {
            database,
            redis: Some(redis.clone()),
            routeros: None,
            owner_email: identity.clone(),
            owner_security: None,
            openvpn_public_host: "vpn.example.test".to_owned(),
            profile_vault: None,
            device_backend: None,
            openvpn_setup: None,
            setup_token: Arc::new(Mutex::new(None)),
            account_lifecycle_lock: Arc::new(Mutex::new(())),
            routeros_setup_lock: Arc::new(Mutex::new(())),
            readiness: Arc::new(Mutex::new(None)),
            telegram: Arc::new(crate::telegram_notifications::Notifications::disabled()),
            api_access: Arc::new(crate::management_api::ApiAccess::default()),
            dummy_password_hash: hash_password(Zeroizing::new(test_credential()))
                .await
                .unwrap(),
        };
        let app = app(
            state,
            RedisStore::with_prefix(redis.clone(), prefix.clone()),
        );
        for _ in 0..99 {
            super::count_login_attempt(Some(&redis), &peer_key)
                .await
                .unwrap();
        }
        for _ in 0..5 {
            super::count_login_attempt(Some(&redis), &identity_key)
                .await
                .unwrap();
        }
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
        let anonymous_cookie = initial.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(initial.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        let logged_in = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/session")
                    .extension(ConnectInfo(peer))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &anonymous_cookie)
                    .header("x-csrf-token", body["csrf_token"].as_str().unwrap())
                    .body(Body::from(
                        json!({"identity":identity,"password":password}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(logged_in.status(), StatusCode::OK);
        let cookie = logged_in.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(logged_in.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        let csrf = body["csrf_token"].as_str().unwrap();
        assert_eq!(redis.get::<i64, _>(&peer_key).await.unwrap(), 100);
        assert!(redis.ttl::<i64, _>(&peer_key).await.unwrap() > 0);
        assert_eq!(
            redis.get::<Option<i64>, _>(&identity_key).await.unwrap(),
            None
        );

        // Kill only this fixture's exact pooled connection IDs from a distinct
        // control connection. Keeping any subject connection alive would let
        // prefer_connected mask a missing reconnect policy.
        let client_command = || CustomCommand::new("CLIENT", ClusterHash::Random, false);
        let mut original_ids = Vec::new();
        for client in redis.clients() {
            original_ids.push(
                client
                    .custom::<i64, _>(client_command(), vec!["ID"])
                    .await
                    .unwrap(),
            );
        }
        assert_eq!(original_ids.len(), 2);
        assert_ne!(original_ids[0], original_ids[1]);
        let control = super::redis_pool(RedisConfig::from_url(&redis_url).unwrap(), 1).unwrap();
        let control_connection = control.connect();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            control.wait_for_connect(),
        )
        .await
        .expect("isolated Redis control connection timed out")
        .unwrap();
        let control_id = control
            .custom::<i64, _>(client_command(), vec!["ID"])
            .await
            .unwrap();
        assert!(!original_ids.contains(&control_id));
        for id in &original_ids {
            let killed = control
                .custom::<i64, _>(
                    client_command(),
                    vec![
                        "KILL".to_owned(),
                        "ID".to_owned(),
                        id.to_string(),
                        "SKIPME".to_owned(),
                        "yes".to_owned(),
                    ],
                )
                .await
                .unwrap();
            assert_eq!(
                killed, 1,
                "every original subject connection must be dropped"
            );
        }
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            loop {
                let mut reconnected_ids = Vec::new();
                for client in redis.clients() {
                    if let Ok(id) = client.custom::<i64, _>(client_command(), vec!["ID"]).await {
                        reconnected_ids.push(id);
                    }
                }
                if reconnected_ids.len() == original_ids.len()
                    && reconnected_ids.iter().all(|id| !original_ids.contains(id))
                    && matches!(redis.ping::<String>(None).await, Ok(value) if value == "PONG")
                {
                    // This is the original Router/AppState/RedisStore and the
                    // original browser cookie; no application or pool rebuild.
                    let response = app
                        .clone()
                        .oneshot(
                            Request::builder()
                                .uri("/api/session")
                                .header(header::COOKIE, &cookie)
                                .body(Body::empty())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    assert_eq!(response.status(), StatusCode::OK);
                    let session: serde_json::Value = serde_json::from_slice(
                        &to_bytes(response.into_body(), usize::MAX).await.unwrap(),
                    )
                    .unwrap();
                    assert_eq!(session["authenticated"], true);
                    assert_eq!(session["role"], "owner");
                    assert_eq!(session["user_id"], identity);
                    assert_eq!(session["csrf_token"], csrf);
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("the same pool and authenticated session must recover after socket loss");

        let limited = app.clone().oneshot(
            Request::builder().method("POST").uri("/api/session")
                .extension(ConnectInfo(peer)).header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie).header("x-csrf-token", csrf)
                .body(Body::from(json!({"identity":format!("other-{identity}"),"password":test_credential()}).to_string())).unwrap(),
        ).await.unwrap();
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        let logout = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/session")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(logout.status(), StatusCode::NO_CONTENT);
        let old_cookie = app
            .oneshot(
                Request::builder()
                    .uri("/api/routeros/inventory")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(old_cookie.status(), StatusCode::UNAUTHORIZED);

        // Remove only this test's known, randomized keys. Never flush a DB.
        for key in [
            peer_key,
            identity_key,
            format!("{prefix}{}", anonymous_cookie.split_once('=').unwrap().1),
            format!("{prefix}{}", cookie.split_once('=').unwrap().1),
        ] {
            let _: i64 = redis.del(key).await.unwrap();
        }
        redis.quit().await.unwrap();
        control.quit().await.unwrap();
        connection.abort();
        control_connection.abort();
    }

    #[test]
    fn client_email_cannot_reuse_the_owner_sign_in_identity() {
        let password = test_credential();
        let request = CreateVpnUserRequest {
            username: "client-one".to_owned(),
            email: "OWNER@EXAMPLE.TEST".to_owned(),
            password: Zeroizing::new(password.clone()),
            password_confirmation: Zeroizing::new(password),
        };
        let (status, error) = validate_vpn_user_request(&request, TEST_OWNER_EMAIL).unwrap_err();
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(error.0.error, "vpn_email_reserved");
    }

    #[tokio::test]
    async fn client_login_fails_when_the_routeros_secret_is_disabled() {
        let (routeros, mock, server_task) = start_mock_routeros().await;
        add_mock_managed_vpn_user(&mock, "client-one", "*1", "account-one", "true").await;
        let (app, database) = test_app_with_router(None, Some(routeros)).await;
        let client_password = test_credential();
        let password_hash = hash_password(Zeroizing::new(client_password.clone()))
            .await
            .expect("client password hash");
        sqlx::query(
            "INSERT INTO vpn_account (username,email,password_hash,routeros_id,account_id,status) \
             VALUES ('client-one','client@example.test',?,'*1','account-one','active')",
        )
        .bind(password_hash)
        .execute(&database)
        .await
        .unwrap();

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
        let login = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/session")
                    .extension(test_connect_info())
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .header("x-csrf-token", initial_json["csrf_token"].as_str().unwrap())
                    .body(Body::from(
                        json!({
                            "identity":"client-one",
                            "password":client_password
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login.status(), StatusCode::UNAUTHORIZED);
        let body = to_bytes(login.into_body(), usize::MAX).await.unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "credentials_invalid");
        server_task.abort();
    }

    #[tokio::test]
    async fn active_session_inventory_requests_routeros_stats_and_keeps_counters_lossless() {
        let (routeros, mock, server_task) = start_mock_routeros().await;
        *mock.active_sessions.lock().await = vec![json!({
            ".id":"*100",
            "name":"client-one",
            "service":"ovpn",
            "uptime":"00:12:34",
            "address":"10.20.30.4",
            "caller-id":"203.0.113.44",
            "encoding":"AES-128-GCM",
            "bytes":"18446744073709551615/12345678901234567890"
        })];
        let sessions = routeros.read_active_sessions().await.unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(
            sessions[0].bytes.as_deref(),
            Some("18446744073709551615/12345678901234567890")
        );
        let requests = mock.active_stats_requests.lock().await;
        assert_eq!(requests.len(), 1);
        assert!(requests[0].get("stats").is_none());
        assert_eq!(
            requests[0][".proplist"],
            ".id,name,service,uptime,address,caller-id,encoding,bytes"
        );
        drop(requests);
        server_task.abort();
    }

    #[test]
    fn interface_counters_bind_only_unambiguous_openvpn_users() {
        let session = || {
            serde_json::from_value::<super::RouterActiveVpnSession>(
                json!({".id":"*100","name":"client-one","service":"ovpn"}),
            )
            .unwrap()
        };
        let interfaces = vec![
            serde_json::from_value::<super::RouterOpenVpnInterface>(
                json!({"name":"custom-tunnel","user":"client-one","running":"true"}),
            )
            .unwrap(),
        ];
        let counters = vec![serde_json::from_value::<super::RouterInterfaceCounters>(json!({"name":"custom-tunnel","tx-byte":"18446744073709551615","rx-byte":"9007199254740993"})).unwrap()];
        let mut sessions = vec![session()];
        super::bind_session_counters(&mut sessions, &interfaces, &counters);
        assert_eq!(
            sessions[0].bytes.as_deref(),
            Some("18446744073709551615/9007199254740993")
        );
        sessions.push(session());
        super::bind_session_counters(&mut sessions, &interfaces, &counters);
        assert!(sessions.iter().all(|s| s.bytes.is_none()));
        let mut sessions = vec![session()];
        let wrong_user = vec![
            serde_json::from_value::<super::RouterOpenVpnInterface>(
                json!({"name":"custom-tunnel","user":"other-client","running":"true"}),
            )
            .unwrap(),
        ];
        super::bind_session_counters(&mut sessions, &wrong_user, &counters);
        assert!(sessions[0].bytes.is_none());
    }

    #[tokio::test]
    async fn audit_history_is_owner_only_filterable_paginated_and_sanitized() {
        let (routeros, mock, server_task) = start_mock_routeros().await;
        let (app, database) = test_app_with_router(None, Some(routeros)).await;
        let (owner_cookie, owner_csrf) = insert_test_owner(&app, &database).await;
        let client_password = test_credential();
        let client_hash = hash_password(Zeroizing::new(client_password.clone()))
            .await
            .unwrap();
        sqlx::query("INSERT INTO vpn_account (username,email,password_hash,routeros_id,account_id,status) VALUES ('client-one','client@example.test',?,'*1','audit-client-one','active')")
            .bind(client_hash)
            .execute(&database)
            .await
            .unwrap();
        add_mock_managed_vpn_user(&mock, "client-one", "*1", "audit-client-one", "false").await;
        let (client_cookie, client_csrf) = authenticate(&app, "client-one", &client_password).await;

        let unauthenticated = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/audit-history")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);
        let client_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/audit-history")
                    .header(header::COOKIE, &client_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(client_response.status(), StatusCode::FORBIDDEN);
        for path in [
            "/api/usage",
            "/api/audit-history/export.csv",
            "/api/connection-history",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .header(header::COOKIE, &client_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }

        let failed_sign_in = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/session")
                    .extension(test_connect_info())
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .body(Body::from(
                        json!({
                            "identity":"owner@example.test",
                            "password":"incorrect-test-password"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            failed_sign_in.status(),
            StatusCode::UNAUTHORIZED,
            "{}",
            String::from_utf8_lossy(
                &to_bytes(failed_sign_in.into_body(), usize::MAX)
                    .await
                    .unwrap()
            )
        );

        let signed_out = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/session")
                    .header(header::COOKIE, &client_cookie)
                    .header("x-csrf-token", &client_csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(signed_out.status(), StatusCode::NO_CONTENT);
        let sign_in_outcomes = sqlx::query_as::<_, (String, String, String)>(
            "SELECT actor, action, outcome FROM portal_audit_event WHERE action = 'sign_in'",
        )
        .fetch_all(&database)
        .await
        .unwrap();
        assert!(sign_in_outcomes.iter().any(|(actor, action, outcome)| {
            actor == TEST_OWNER_EMAIL && action == "sign_in" && outcome == "success"
        }));
        assert!(sign_in_outcomes.iter().any(|(actor, action, outcome)| {
            actor == "owner@example.test" && action == "sign_in" && outcome == "failure"
        }));
        assert!(sign_in_outcomes.iter().any(|(actor, action, outcome)| {
            actor == "client-one" && action == "sign_in" && outcome == "success"
        }));
        let client_sign_outs = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM portal_audit_event WHERE actor = 'client-one' AND action = 'sign_out' AND outcome = 'success'",
        )
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(client_sign_outs, 1);
        let audit_text: Vec<String> = sqlx::query_scalar(
            "SELECT actor || COALESCE(target, '') || COALESCE(metadata, '') FROM portal_audit_event",
        )
        .fetch_all(&database)
        .await
        .unwrap();
        assert!(audit_text.iter().all(|value| {
            !value.contains(&client_password) && !value.contains("incorrect-test-password")
        }));

        record_audit_event(
            &database,
            " owner\r\nInjected ",
            "owner",
            "sign_in",
            Some("client\n-one"),
            "failure",
            Some("bad\r\ninput"),
        )
        .await
        .unwrap();
        record_audit_event(
            &database,
            "owner@example.test",
            "owner",
            "sign_in",
            Some("owner@example.test"),
            "failure",
            None,
        )
        .await
        .unwrap();
        record_audit_event(
            &database,
            "owner@example.test",
            "owner",
            "create_user",
            Some("client-one"),
            "success",
            None,
        )
        .await
        .unwrap();

        let first = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/audit-history?limit=1&action=sign_in&outcome=failure")
                    .header(header::COOKIE, &owner_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let first: serde_json::Value =
            serde_json::from_slice(&to_bytes(first.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(first["events"].as_array().unwrap().len(), 1);
        assert_eq!(first["events"][0]["actor"], "owner@example.test");
        let cursor = first["next_before"].as_i64().unwrap();

        let second = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/audit-history?limit=1&action=sign_in&outcome=failure&before={cursor}"
                    ))
                    .header(header::COOKIE, &owner_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::OK);
        let second: serde_json::Value =
            serde_json::from_slice(&to_bytes(second.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(second["events"].as_array().unwrap().len(), 1);
        assert_eq!(second["events"][0]["actor"], "ownerInjected");
        assert_eq!(second["events"][0]["target"], "client-one");
        assert_eq!(second["events"][0]["metadata"], "badinput");
        let third_cursor = second["next_before"].as_i64().unwrap();
        let third = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/audit-history?limit=1&action=sign_in&outcome=failure&before={third_cursor}"
                    ))
                    .header(header::COOKIE, &owner_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(third.status(), StatusCode::OK);
        let third: serde_json::Value =
            serde_json::from_slice(&to_bytes(third.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(third["events"][0]["actor"], "owner@example.test");
        assert!(third["next_before"].is_null());

        let invalid_filter = app
            .oneshot(
                Request::builder()
                    .uri("/api/audit-history?action=password")
                    .header(header::COOKIE, owner_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid_filter.status(), StatusCode::BAD_REQUEST);
        server_task.abort();
    }

    #[tokio::test]
    async fn audit_history_retention_keeps_only_the_newest_ten_thousand_events() {
        let (_, database) = test_app(None).await;
        sqlx::query(
            "WITH RECURSIVE sequence(value) AS (
                SELECT 1
                UNION ALL SELECT value + 1 FROM sequence WHERE value < 10001
             )
             INSERT INTO portal_audit_event (actor, actor_role, action, target, outcome)
             SELECT 'owner@example.test', 'owner', 'create_user', 'client-' || value, 'success'
             FROM sequence",
        )
        .execute(&database)
        .await
        .unwrap();

        record_audit_event(
            &database,
            "owner@example.test",
            "owner",
            "delete_user",
            Some("client-final"),
            "success",
            None,
        )
        .await
        .unwrap();

        let count = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM portal_audit_event")
            .fetch_one(&database)
            .await
            .unwrap();
        let latest_target = sqlx::query_scalar::<_, String>(
            "SELECT target FROM portal_audit_event ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(count, 10_000);
        assert_eq!(latest_target, "client-final");
    }

    #[tokio::test]
    async fn incomplete_active_session_records_fail_closed() {
        let (routeros, mock, server_task) = start_mock_routeros().await;
        *mock.active_sessions.lock().await =
            vec![json!({"name":"client-one","service":"ovpn","uptime":"00:00:10"})];
        assert!(routeros.read_active_sessions().await.is_err());
        assert_eq!(
            routeros.disconnect_openvpn_sessions("client-one").await,
            Err(())
        );
        server_task.abort();
    }

    #[tokio::test]
    async fn disconnect_waits_for_routeros_readback_and_preserves_unrelated_sessions() {
        let (routeros, mock, server_task) = start_mock_routeros().await;
        *mock.active_delete_read_delay.lock().await = 3;
        *mock.active_sessions.lock().await = vec![
            json!({".id":"*100","name":"client-one","service":"ovpn"}),
            json!({".id":"*101","name":"client-one","service":"pppoe"}),
            json!({".id":"*102","name":"client-two","service":"ovpn"}),
        ];
        assert_eq!(
            routeros.disconnect_openvpn_sessions("client-one").await,
            Ok(true)
        );
        let remaining = mock.active_sessions.lock().await.clone();
        assert_eq!(remaining.len(), 2);
        assert_eq!(remaining[0][".id"], "*101");
        assert_eq!(remaining[1][".id"], "*102");
        assert_eq!(
            mock.operations.lock().await.as_slice(),
            ["DELETE ACTIVE *100"]
        );
        server_task.abort();
    }

    #[tokio::test]
    async fn disconnect_deadline_also_bounds_a_slow_routeros_request() {
        let (routeros, mock, server_task) = start_mock_routeros().await;
        *mock.active_read_delay.lock().await = std::time::Duration::from_secs(7);
        let started = tokio::time::Instant::now();
        assert_eq!(
            routeros.disconnect_openvpn_sessions("client-one").await,
            Ok(false)
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(6));
        assert!(mock.operations.lock().await.is_empty());
        server_task.abort();
    }

    #[tokio::test]
    async fn owner_delete_timeout_keeps_credentials_disabled_and_retry_finishes_cleanup() {
        let (routeros, mock, server_task) = start_mock_routeros().await;
        *mock.active_delete_read_delay.lock().await = usize::MAX;
        let (app, database) = test_app_with_router(None, Some(routeros)).await;
        let (owner_cookie, owner_csrf) = insert_test_owner(&app, &database).await;
        add_mock_managed_vpn_user(&mock, "client-one", "*1", "managed-account", "false").await;
        sqlx::query("INSERT INTO vpn_account (username,email,password_hash,routeros_id,account_id,status) VALUES ('client-one','client@example.test','unused','*1','managed-account','active')")
            .execute(&database).await.unwrap();
        *mock.active_sessions.lock().await =
            vec![json!({".id":"*100","name":"client-one","service":"ovpn"})];
        let request = || {
            Request::builder()
                .method("DELETE")
                .uri("/api/vpn-users/client-one")
                .header(header::COOKIE, &owner_cookie)
                .header("x-csrf-token", &owner_csrf)
                .body(Body::empty())
                .unwrap()
        };
        let response = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"],
            "vpn_user_disconnect_unverified"
        );
        let state: String =
            sqlx::query_scalar("SELECT status FROM vpn_account WHERE account_id='managed-account'")
                .fetch_one(&database)
                .await
                .unwrap();
        assert_eq!(state, "revoking");
        assert_eq!(mock.secrets.lock().await[0]["disabled"], "true");
        assert_eq!(
            mock.operations.lock().await.as_slice(),
            ["PATCH *1", "DELETE ACTIVE *100"]
        );

        mock.active_sessions.lock().await.clear();
        let response = app.oneshot(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM vpn_account WHERE account_id='managed-account'",
        )
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(count, 0);
        assert!(mock.secrets.lock().await.is_empty());
        server_task.abort();
    }

    #[tokio::test]
    async fn client_vpn_status_is_self_only_and_rejects_owner_inventory_access() {
        let (routeros, mock, server_task) = start_mock_routeros().await;
        *mock.active_sessions.lock().await = vec![
            json!({".id":"*101","name":"client-one","service":"ovpn","uptime":"00:12:34"}),
            json!({".id":"*102","name":"client-two","service":"ovpn","uptime":"00:01:00"}),
            json!({".id":"*103","name":"client-one","service":"pppoe","uptime":"00:45:00"}),
        ];
        let (app, database) = test_app_with_router(None, Some(routeros)).await;
        let client_password = test_credential();
        for (username, email, account_id) in [
            ("client-one", "one@example.test", "account-one"),
            ("client-two", "two@example.test", "account-two"),
        ] {
            let password_hash = hash_password(Zeroizing::new(client_password.clone()))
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
            add_mock_managed_vpn_user(&mock, username, "*1", account_id, "false").await;
        }

        let (client_cookie, _) = authenticate(&app, "client-one", &client_password).await;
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
            vec![json!({".id":"*104","name":"client-two","service":"ovpn","uptime":"00:03:00"})];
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
        let (routeros, mock, server_task) = start_mock_routeros().await;
        let (app, database) = test_app_with_router(None, Some(routeros)).await;
        let client_password = test_credential();
        for (username, email, account_id) in [
            ("client-one", "one@example.test", "account-one"),
            ("client-two", "two@example.test", "account-two"),
        ] {
            let password_hash = hash_password(Zeroizing::new(client_password.clone()))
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
            add_mock_managed_vpn_user(&mock, username, "*1", account_id, "false").await;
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

        let (client_one_cookie, _) = authenticate(&app, "client-one", &client_password).await;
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

        let owner_password = test_credential();
        let owner_password_hash = hash_password(Zeroizing::new(owner_password.clone()))
            .await
            .expect("owner password hash");
        sqlx::query("INSERT INTO owner_account (id,email,password_hash) VALUES (1,?,?)")
            .bind("owner@example.test")
            .bind(owner_password_hash)
            .execute(&database)
            .await
            .unwrap();
        let (owner_cookie, _) = authenticate(&app, "owner@example.test", &owner_password).await;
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

        let (client_two_cookie, _) = authenticate(&app, "client-two", &client_password).await;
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
        server_task.abort();
    }

    #[tokio::test]
    async fn password_profile_download_is_client_authenticated_and_never_cached() {
        let (routeros, mock, server_task) = start_mock_routeros().await;
        mock.ovpn_servers.lock().await[0]["require-client-certificate"] =
            serde_json::Value::String("false".to_owned());
        let backend: Arc<dyn DeviceLifecycleBackend> =
            Arc::new(MockDeviceLifecycleBackend::default());
        let (app, database) =
            test_app_with_device_backend(None, Some(routeros), None, Some(backend)).await;
        let password = test_credential();
        let password_hash = hash_password(Zeroizing::new(password.clone()))
            .await
            .expect("client test password hash");
        sqlx::query(
            "INSERT INTO vpn_account \
                (username,email,password_hash,routeros_id,account_id,status) \
             VALUES ('client-one','one@example.test',?,'*1','account-one','active')",
        )
        .bind(password_hash)
        .execute(&database)
        .await
        .expect("insert client account");
        add_mock_managed_vpn_user(&mock, "client-one", "*1", "account-one", "false").await;
        let (cookie, _) = authenticate(&app, "client-one", &password).await;

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me/profile")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("profile response");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/x-openvpn-profile"
        );
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "no-store, private"
        );
        assert_eq!(
            response.headers()[header::CONTENT_DISPOSITION],
            "attachment; filename=\"client-one.ovpn\""
        );
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("profile bytes");
        let profile_text = String::from_utf8(body.to_vec()).expect("UTF-8 profile");
        assert!(profile_text.contains("remote vpn.example.test 1194\n"));
        assert!(profile_text.contains("auth-user-pass\nsetenv CLIENT_CERT 0\n"));
        assert!(profile_text.contains("remote-cert-tls server\n"));
        assert!(!profile_text.contains("<cert>"));
        assert!(!profile_text.contains("<key>"));
        assert!(!profile_text.contains(&password));

        let unauthenticated = app
            .oneshot(
                Request::builder()
                    .uri("/api/me/profile")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("unauthenticated response");
        assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);
        server_task.abort();
    }

    #[tokio::test]
    async fn ready_import_is_csrf_protected_self_scoped_and_fails_closed() {
        let (routeros, mock, server_task) = start_mock_routeros().await;
        let credential_endpoint = routeros.base_url.join("ppp/secret/*1").unwrap();
        mock.ovpn_servers.lock().await[0]["require-client-certificate"] = json!("false");
        let backend: Arc<dyn DeviceLifecycleBackend> =
            Arc::new(MockDeviceLifecycleBackend::default());
        let (app, database) =
            test_app_with_device_backend(None, Some(routeros), None, Some(backend)).await;
        let password = format!(" {} #;\"\\ ", test_credential());
        let other_password = test_credential();
        let hash = hash_password(Zeroizing::new(password.clone()))
            .await
            .unwrap();
        sqlx::query("INSERT INTO vpn_account (username,email,password_hash,routeros_id,account_id,status) VALUES ('client-one','one@example.test',?,'*1','account-one','active')")
            .bind(&hash).execute(&database).await.unwrap();
        add_mock_managed_vpn_user(&mock, "client-one", "*1", "account-one", "false").await;
        add_mock_managed_vpn_user(&mock, "client-two", "*2", "account-two", "false").await;
        mock.secrets.lock().await[0]["password"] = json!(password);
        mock.secrets.lock().await[1]["password"] = json!(other_password);
        let (cookie, csrf) = authenticate(&app, "client-one", &password).await;

        for token in ["", "wrong-token"] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/me/profile")
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", token)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
        let anonymous = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/me/profile")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(anonymous.status(), StatusCode::FORBIDDEN);
        sqlx::query("INSERT INTO owner_account (id,email,password_hash) VALUES (1,?,?)")
            .bind(TEST_OWNER_EMAIL)
            .bind(&hash)
            .execute(&database)
            .await
            .unwrap();
        let (owner_cookie, owner_csrf) = authenticate(&app, TEST_OWNER_EMAIL, &password).await;
        let forbidden = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/me/profile")
                    .header(header::COOKIE, owner_cookie)
                    .header("x-csrf-token", owner_csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
        assert!(mock.credential_reads.lock().await.is_empty());

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/me/profile")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(r#"{"username":"client-two"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "no-store, private"
        );
        assert_eq!(
            response.headers()[header::CONTENT_DISPOSITION],
            "attachment; filename=\"client-one.ovpn\""
        );
        assert_eq!(response.headers()["x-profile-account-id"], "account-one");
        let prepared_revision = response.headers()["x-profile-revision"]
            .to_str()
            .unwrap()
            .to_owned();
        let metadata_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me/onboarding")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(metadata_response.status(), StatusCode::OK);
        let metadata: serde_json::Value = serde_json::from_slice(
            &to_bytes(metadata_response.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(metadata["profile_revision"], prepared_revision);
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.contains(&format!(
            "<auth-user-pass>\nclient-one\n{password}\n</auth-user-pass>\n"
        )));
        assert!(!text.contains(&other_password));
        assert_eq!(*mock.credential_reads.lock().await, ["*1"]);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me/profile")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.headers()["x-profile-account-id"], "account-one");
        assert_eq!(
            response.headers()["x-profile-revision"].to_str().unwrap(),
            prepared_revision
        );
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert!(!std::str::from_utf8(&bytes).unwrap().contains(&password));
        assert!(
            !std::str::from_utf8(&bytes)
                .unwrap()
                .contains("<auth-user-pass>")
        );
        assert_eq!(*mock.credential_reads.lock().await, ["*1"]);
        mock.secrets.lock().await[0]["profile"] = json!("limited-policy");
        let mut changed_revision = None;
        for (method, uri) in [
            ("POST", "/api/me/profile"),
            ("GET", "/api/me/profile"),
            ("GET", "/api/me/onboarding"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let revision = if uri == "/api/me/onboarding" {
                let metadata: serde_json::Value = serde_json::from_slice(
                    &to_bytes(response.into_body(), usize::MAX).await.unwrap(),
                )
                .unwrap();
                metadata["profile_revision"].as_str().unwrap().to_owned()
            } else {
                response.headers()["x-profile-revision"]
                    .to_str()
                    .unwrap()
                    .to_owned()
            };
            if let Some(expected) = &changed_revision {
                assert_eq!(&revision, expected);
            } else {
                assert_ne!(revision, prepared_revision);
                changed_revision = Some(revision);
            }
            // Only POST may read saved credentials; both GETs stay public-field-only.
            assert_eq!(*mock.credential_reads.lock().await, ["*1", "*1"]);
        }

        let good = mock.secrets.lock().await[0].clone();
        for (field, value) in [
            (".id", json!("*2")),
            ("name", json!("client-two")),
            ("comment", json!("different-owner")),
            ("service", json!("l2tp")),
            ("disabled", json!("true")),
            ("disabled", json!("unknown")),
            ("password", serde_json::Value::Null),
            ("password", json!(test_credential())),
        ] {
            let mut changed = good.clone();
            changed[field] = value;
            *mock.credential_override.lock().await = Some(serde_json::to_vec(&changed).unwrap());
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/me/profile")
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            assert!(!std::str::from_utf8(&bytes).unwrap().contains(&password));
        }
        for malformed in [b"not json".to_vec(), vec![b' '; 4097]] {
            *mock.credential_override.lock().await = Some(malformed);
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/me/profile")
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        *mock.credential_chunked.lock().await = true;
        let probe = reqwest::Client::new()
            .get(credential_endpoint)
            .query(&[(
                ".proplist",
                ".id,name,service,disabled,comment,password,profile",
            )])
            .send()
            .await
            .unwrap();
        assert_eq!(probe.status(), StatusCode::OK);
        assert!(probe.content_length().is_none());
        assert_eq!(probe.headers()[header::TRANSFER_ENCODING], "chunked");
        drop(probe);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/me/profile")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        *mock.credential_override.lock().await = None;
        sqlx::query("UPDATE vpn_account SET status = 'revoking' WHERE account_id = 'account-one'")
            .execute(&database)
            .await
            .unwrap();
        let reads = mock.credential_reads.lock().await.len();
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/me/profile")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(mock.credential_reads.lock().await.len(), reads);
        server_task.abort();
    }

    #[tokio::test]
    async fn owner_device_inventory_is_owner_only_and_hides_certificate_identity() {
        let (routeros, mock, server_task) = start_mock_routeros().await;
        let (app, database) = test_app_with_router(None, Some(routeros)).await;
        let client_password = test_credential();
        for (username, email, account_id, routeros_id) in [
            ("client-one", "one@example.test", "account-one", "*1"),
            ("client-two", "two@example.test", "account-two", "*2"),
        ] {
            let password_hash = hash_password(Zeroizing::new(client_password.clone()))
                .await
                .expect("client password hash");
            sqlx::query(
                "INSERT INTO vpn_account (username,email,password_hash,routeros_id,account_id,status) VALUES (?,?,?,?,?,'active')",
            )
            .bind(username)
            .bind(email)
            .bind(password_hash)
            .bind(routeros_id)
            .bind(account_id)
            .execute(&database)
            .await
            .unwrap();
            add_mock_managed_vpn_user(&mock, username, routeros_id, account_id, "false").await;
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
                    .uri("/api/vpn-users/client-one/devices")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

        let owner_password = test_credential();
        let owner_hash = hash_password(Zeroizing::new(owner_password.clone()))
            .await
            .expect("owner password hash");
        sqlx::query("INSERT INTO owner_account (id,email,password_hash) VALUES (1,?,?)")
            .bind("owner@example.test")
            .bind(owner_hash)
            .execute(&database)
            .await
            .unwrap();
        let (owner_cookie, _) = authenticate(&app, "owner@example.test", &owner_password).await;
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/vpn-users/CLIENT-ONE/devices")
                    .header(header::COOKIE, &owner_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let devices: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(devices["username"], "client-one");
        assert_eq!(devices["devices"].as_array().unwrap().len(), 1);
        assert_eq!(devices["devices"][0]["id"], "device-one");
        assert_eq!(devices["devices"][0]["device_name"], "Work laptop");
        assert_eq!(devices["devices"][0]["profile_available"], false);
        let body_text = String::from_utf8_lossy(&body);
        assert!(!body_text.contains("device-two"));
        assert!(!body_text.contains("router-cert-one"));
        assert!(!body_text.contains("sha256:test"));

        let (client_cookie, _) = authenticate(&app, "client-one", &client_password).await;
        let forbidden = app
            .oneshot(
                Request::builder()
                    .uri("/api/vpn-users/client-one/devices")
                    .header(header::COOKIE, client_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
        server_task.abort();
    }

    #[tokio::test]
    async fn client_profile_download_is_self_scoped_and_never_cached() {
        let vault = Arc::new(super::profile_vault::ProfileVault::new(&[0x37; 32]).unwrap());
        let (routeros, mock, server_task) = start_mock_routeros().await;
        let (app, database) =
            test_app_with_router_and_vault(None, Some(routeros), Some(Arc::clone(&vault))).await;
        let client_password = test_credential();
        for (username, email, account_id) in [
            ("client-one", "one@example.test", "account-one"),
            ("client-two", "two@example.test", "account-two"),
        ] {
            let password_hash = hash_password(Zeroizing::new(client_password.clone()))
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
            add_mock_managed_vpn_user(&mock, username, "*1", account_id, "false").await;
        }
        sqlx::query(
            "INSERT INTO vpn_device (id,account_id,device_name,certificate_id,certificate_fingerprint,status,operation_id) \
             VALUES ('device-one','account-one','Work laptop','cert-one','sha256:one','pending','op-one')",
        )
        .execute(&database)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO vpn_device (id,account_id,device_name,certificate_id,certificate_fingerprint,status) \
             VALUES ('device-two','account-two','Phone','cert-two','sha256:two','active')",
        )
        .execute(&database)
        .await
        .unwrap();

        let profile = validated_test_profile();
        let profile_bytes = profile.as_bytes().to_vec();
        super::profile_vault::store_pending_profile(
            &database,
            &vault,
            "account-one",
            "device-one",
            "op-one",
            profile,
        )
        .await
        .expect("encrypted profile storage");
        sqlx::query("UPDATE vpn_device SET status = 'active' WHERE id = 'device-one'")
            .execute(&database)
            .await
            .unwrap();

        let (client_cookie, _) = authenticate(&app, "client-one", &client_password).await;
        let listing = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me/devices")
                    .header(header::COOKIE, &client_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(listing.status(), StatusCode::OK);
        let listing_body = to_bytes(listing.into_body(), usize::MAX).await.unwrap();
        let listing_json: serde_json::Value = serde_json::from_slice(&listing_body).unwrap();
        assert_eq!(listing_json["devices"][0]["profile_available"], true);

        let download = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me/devices/device-one/profile")
                    .header(header::COOKIE, &client_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(download.status(), StatusCode::OK);
        assert_eq!(
            download.headers()[header::CONTENT_TYPE],
            "application/x-openvpn-profile"
        );
        assert_eq!(
            download.headers()[header::CONTENT_DISPOSITION],
            "attachment; filename=\"vpn-profile.ovpn\""
        );
        assert!(
            download.headers()[header::CACHE_CONTROL]
                .to_str()
                .unwrap()
                .contains("no-store")
        );
        assert_eq!(
            to_bytes(download.into_body(), usize::MAX).await.unwrap(),
            profile_bytes.as_slice()
        );

        sqlx::query(
            "UPDATE vpn_device_profile SET ciphertext = zeroblob(length(ciphertext)) WHERE device_id = 'device-one'",
        )
        .execute(&database)
        .await
        .unwrap();
        let listing = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me/devices")
                    .header(header::COOKIE, &client_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(listing.status(), StatusCode::OK);
        let listing_body = to_bytes(listing.into_body(), usize::MAX).await.unwrap();
        let listing_json: serde_json::Value = serde_json::from_slice(&listing_body).unwrap();
        assert_eq!(listing_json["devices"][0]["profile_available"], false);

        let corrupted_download = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me/devices/device-one/profile")
                    .header(header::COOKIE, &client_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(corrupted_download.status(), StatusCode::SERVICE_UNAVAILABLE);

        let foreign = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me/devices/device-two/profile")
                    .header(header::COOKIE, &client_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(foreign.status(), StatusCode::NOT_FOUND);

        mock.secrets.lock().await[0]["disabled"] = json!("true");
        let disabled_account_profile = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me/devices/device-one/profile")
                    .header(header::COOKIE, &client_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disabled_account_profile.status(), StatusCode::UNAUTHORIZED);

        let owner_password = test_credential();
        let owner_password_hash = hash_password(Zeroizing::new(owner_password.clone()))
            .await
            .expect("owner password hash");
        sqlx::query("INSERT INTO owner_account (id,email,password_hash) VALUES (1,?,?)")
            .bind("owner@example.test")
            .bind(owner_password_hash)
            .execute(&database)
            .await
            .unwrap();
        let (owner_cookie, _) = authenticate(&app, "owner@example.test", &owner_password).await;
        let owner = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me/devices/device-one/profile")
                    .header(header::COOKIE, owner_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(owner.status(), StatusCode::FORBIDDEN);

        let anonymous = app
            .oneshot(
                Request::builder()
                    .uri("/api/me/devices/device-one/profile")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
        server_task.abort();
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

    #[test]
    fn routeros_device_lifecycle_requires_an_explicit_boolean_opt_in() {
        assert_eq!(super::parse_optional_env_bool(None), Some(false));
        assert_eq!(super::parse_optional_env_bool(Some("false")), Some(false));
        assert_eq!(super::parse_optional_env_bool(Some("no")), Some(false));
        assert_eq!(super::parse_optional_env_bool(Some("true")), Some(true));
        assert_eq!(super::parse_optional_env_bool(Some("YES")), Some(true));
        assert_eq!(super::parse_optional_env_bool(Some("enabled")), None);
    }

    #[test]
    fn routeros_connect_address_accepts_only_ip_literals() {
        assert_eq!(
            super::parse_routeros_connect_address(" 192.0.2.1 "),
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)))
        );
        assert_eq!(
            super::parse_routeros_connect_address("2001:db8::1"),
            Some(std::net::IpAddr::V6(std::net::Ipv6Addr::new(
                0x2001, 0xdb8, 0, 0, 0, 0, 0, 1
            )))
        );
        assert_eq!(
            super::parse_routeros_connect_address("router.internal"),
            None
        );
    }

    #[test]
    fn configured_openvpn_public_host_is_normalized_and_rejects_invalid_values() {
        assert_eq!(
            super::parse_openvpn_public_host(" VPN.Example.Test "),
            Some("vpn.example.test".to_owned())
        );
        for invalid in [
            "",
            "vpn..example.test",
            "-vpn.example.test",
            "vpn.example.test:1194",
            "vpn.example.test/other",
            "vpn.example.test\nremote attacker.example 443",
        ] {
            assert!(super::parse_openvpn_public_host(invalid).is_none());
        }
    }

    #[tokio::test]
    async fn routeros_inventory_requires_owner_and_hides_unconfigured_state() {
        let (routeros, mock, server_task) = start_mock_routeros().await;
        let (app, database) = test_app_with_router(None, Some(routeros)).await;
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
            "INSERT INTO vpn_account (username,email,password_hash,routeros_id,account_id,status) \
             VALUES (?,?,?,?,'account-one','active')",
        )
        .bind("client-one")
        .bind("client@example.test")
        .bind(hash)
        .bind("*1")
        .execute(&database)
        .await
        .unwrap();
        add_mock_managed_vpn_user(&mock, "client-one", "*1", "account-one", "false").await;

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
                    .extension(test_connect_info())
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
        server_task.abort();
    }

    #[test]
    fn routeros_singleton_response_accepts_object_or_single_item_array() {
        let resource: super::RouterResource = super::deserialize_single_routeros_record(json!({
            "board-name": "RB5009UPr+S+",
            "architecture-name": "arm64",
            "version": "7.25.3",
            "uptime": "1d2h"
        }))
        .unwrap();
        assert_eq!(resource.model.as_deref(), Some("RB5009UPr+S+"));

        let settings: super::RouterCertificateSettings =
            super::deserialize_single_routeros_record(json!([{"crl-use":"yes"}])).unwrap();
        assert_eq!(settings.crl_use.as_deref(), Some("yes"));

        assert!(
            super::deserialize_single_routeros_record::<super::RouterResource>(json!([])).is_err()
        );
        assert!(
            super::deserialize_single_routeros_record::<super::RouterResource>(json!([{}, {}]))
                .is_err()
        );
    }

    #[test]
    fn wan_interface_configuration_is_optional_exact_and_bounded() {
        assert_eq!(super::parse_wan_interface(None).unwrap(), None);
        assert_eq!(super::parse_wan_interface(Some("  ")).unwrap(), None);
        assert_eq!(
            super::parse_wan_interface(Some("uplink + primary"))
                .unwrap()
                .as_deref(),
            Some("uplink + primary")
        );
        assert_eq!(
            super::parse_wan_interface(Some(" uplink "))
                .unwrap()
                .as_deref(),
            Some(" uplink ")
        );
        assert!(super::parse_wan_interface(Some("uplink\nprimary")).is_err());
        assert!(super::parse_wan_interface(Some("\n")).is_err());
        assert!(super::parse_wan_interface(Some(&"a".repeat(256))).is_err());
    }

    #[test]
    fn wan_byte_counters_reject_missing_invalid_and_overflow_without_inventing_zeroes() {
        assert_eq!(super::parse_byte_counter(Some("0")), Some(0));
        assert_eq!(
            super::parse_byte_counter(Some("18446744073709551615")),
            Some(u64::MAX)
        );
        assert_eq!(super::parse_byte_counter(None), None);
        for value in [
            "",
            "-1",
            "+1",
            "1.5",
            "1e3",
            " 1",
            "1 ",
            "unknown",
            "18446744073709551616",
        ] {
            assert_eq!(super::parse_byte_counter(Some(value)), None);
        }
        let records = serde_json::from_value(json!([
            {"name":"unrelated","tx-byte":"999","rx-byte":"999","comment":"WAN"},
            {"name":"uplink + primary","tx-byte":"1024","rx-byte":"2048","mac-address":"private"},
            {"name":"UPLINK + PRIMARY","tx-byte":"888","rx-byte":"888"}
        ]))
        .unwrap();
        let counters = super::project_wan_counters(records, "uplink + primary").unwrap();
        assert_eq!(
            counters,
            super::WanByteCounters {
                tx_bytes: Some(1024),
                rx_bytes: Some(2048)
            }
        );
        let duplicates = serde_json::from_value(json!([
            {"name":"uplink","tx-byte":"1","rx-byte":"2"},
            {"name":"uplink","tx-byte":"3","rx-byte":"4"}
        ]))
        .unwrap();
        assert_eq!(super::project_wan_counters(duplicates, "uplink"), None);
        let unrelated =
            serde_json::from_value(json!([{"name":"other","tx-byte":"1","rx-byte":"2"}])).unwrap();
        assert_eq!(super::project_wan_counters(unrelated, "uplink"), None);
        let partial =
            serde_json::from_value(json!([{"name":"uplink","tx-byte":"invalid","rx-byte":"0"}]))
                .unwrap();
        assert_eq!(
            super::project_wan_counters(partial, "uplink"),
            Some(super::WanByteCounters {
                tx_bytes: None,
                rx_bytes: Some(0)
            })
        );
    }

    #[tokio::test]
    async fn wan_counters_bind_encoded_interface_and_remain_owner_only_and_best_effort() {
        let (mut routeros, mock, task) = start_mock_routeros().await;
        assert!(routeros.read_wan_counters().await.is_none());
        assert!(
            mock.interface_queries.lock().await.is_empty(),
            "unset configuration must not query interfaces"
        );
        Arc::get_mut(&mut routeros).unwrap().wan_interface = Some("uplink + primary".to_owned());
        *mock.interface_counters.lock().await = vec![
            json!({"name":"unrelated","comment":"WAN","tx-byte":"7","rx-byte":"8"}),
            json!({"name":"uplink + primary","tx-byte":"18446744073709551615","rx-byte":"0","mac-address":"must-not-be-returned"}),
        ];
        let (app, database) = test_app_with_router(None, Some(routeros)).await;
        let (owner_cookie, _) = insert_test_owner(&app, &database).await;
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/routeros/inventory")
                    .header(header::COOKIE, &owner_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let inventory: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(inventory["router"]["wan_tx_bytes"], "18446744073709551615");
        assert_eq!(inventory["router"]["wan_rx_bytes"], "0");
        assert!(!String::from_utf8_lossy(&body).contains("must-not-be-returned"));
        assert!(!String::from_utf8_lossy(&body).contains("unrelated"));
        let query = mock.interface_queries.lock().await[0].clone();
        assert!(
            query.contains("%2B"),
            "a literal plus must not become a space"
        );
        let url = Url::parse(&format!("http://mock/interface?{query}")).unwrap();
        let properties: HashMap<_, _> = url.query_pairs().collect();
        assert_eq!(
            properties.get("name").map(|value| value.as_ref()),
            Some("uplink + primary")
        );
        assert_eq!(
            properties.get(".proplist").map(|value| value.as_ref()),
            Some("name,tx-byte,rx-byte")
        );

        let password = test_credential();
        sqlx::query("INSERT INTO vpn_account (username,email,password_hash,routeros_id,account_id,status) VALUES ('client-one','client@example.test',?,'*1','account-one','active')")
            .bind(hash_password(Zeroizing::new(password.clone())).await.unwrap()).execute(&database).await.unwrap();
        add_mock_managed_vpn_user(&mock, "client-one", "*1", "account-one", "false").await;
        let (client_cookie, _) = authenticate(&app, "client-one", &password).await;
        let queries_before = mock.interface_queries.lock().await.len();
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/routeros/inventory")
                    .header(header::COOKIE, client_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(mock.interface_queries.lock().await.len(), queries_before);
        mock.interface_forbidden.store(true, Ordering::SeqCst);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/routeros/inventory")
                    .header(header::COOKIE, owner_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "optional denied counters must not break owner inventory"
        );
        let inventory: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert!(inventory["router"]["wan_tx_bytes"].is_null());
        assert!(inventory["router"]["wan_rx_bytes"].is_null());
        task.abort();
    }

    #[test]
    fn router_resource_metrics_reject_invalid_readings_without_inventing_zeroes() {
        for (fields, cpu, used, total) in [
            (
                json!({"cpu-load":"0","free-memory":"512","total-memory":"1024"}),
                Some(0),
                Some(512),
                Some(1024),
            ),
            (
                json!({"cpu-load":"100","free-memory":"0","total-memory":"1024"}),
                Some(100),
                Some(1024),
                Some(1024),
            ),
            (
                json!({"free-memory":"1024","total-memory":"1024"}),
                None,
                Some(0),
                Some(1024),
            ),
            (json!({}), None, None, None),
            (
                json!({"cpu-load":"101","free-memory":"1025","total-memory":"1024"}),
                None,
                None,
                None,
            ),
            (
                json!({"cpu-load":"-1","free-memory":"0","total-memory":"0"}),
                None,
                None,
                None,
            ),
            (
                json!({"cpu-load":"unknown","free-memory":"18446744073709551616","total-memory":"1024"}),
                None,
                None,
                None,
            ),
            (
                json!({"cpu-load":"256","total-memory":"1024"}),
                None,
                None,
                None,
            ),
        ] {
            let resource = serde_json::from_value(fields).unwrap();
            let router = super::project_router_device(resource);
            assert_eq!(router.cpu_usage_percent, cpu);
            assert_eq!(router.memory_used_bytes, used);
            assert_eq!(router.memory_total_bytes, total);
        }
    }

    #[test]
    fn routeros_inventory_projects_only_allowlisted_fields() {
        let resources = serde_json::from_value(json!([{
            "board-name": "RB5009UPr+S+",
            "architecture-name": "arm64",
            "version": "7.25.3",
            "uptime": "1d2h",
            "cpu-load": "7",
            "free-memory": "805306368",
            "total-memory": "1073741824",
            "serial-number": "must-not-be-returned"
        }]))
        .unwrap();
        let servers = serde_json::from_value(json!([{
            "name": "ovpn-main",
            "disabled": "false",
            "protocol": "tcp",
            "port": "1194",
            "mode": "ip",
            "tls-version": "only-1.2",
            "auth": "sha256",
            "cipher": "aes256-gcm",
            "certificate": "server-cert",
            "default-profile": "vpn-default",
            "require-client-certificate": "true",
            "private-key": "must-not-be-returned"
        }]))
        .unwrap();
        let sessions = serde_json::from_value(json!([{
            "name": "client-one",
            "service": "ovpn",
            "uptime": "00:12:34",
            "address": "10.20.30.40",
            "bytes": "12345/67890",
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

        let certificate_settings = serde_json::from_value(json!([{
            "crl-use": "yes",
            "crl-download": "yes"
        }]))
        .unwrap();
        let output = super::map_router_inventory(
            resources,
            servers,
            sessions,
            users,
            certificate_settings,
            Some(json!([{"crl-plain":"yes"}])),
        )
        .unwrap();
        let output = serde_json::to_string(&output).unwrap();
        assert!(output.contains("RB5009UPr+S+"));
        assert!(output.contains("\"cpu_usage_percent\":7"));
        assert!(output.contains("\"memory_used_bytes\":268435456"));
        assert!(output.contains("\"memory_total_bytes\":1073741824"));
        assert!(output.contains("\"enabled\":true"));
        assert!(output.contains("\"requires_client_certificate\":true"));
        assert!(output.contains("\"mode\":\"ip\""));
        assert!(output.contains("\"tls_version\":\"only-1.2\""));
        assert!(output.contains("\"auth\":\"sha256\""));
        assert!(output.contains("\"cipher\":\"aes256-gcm\""));
        assert!(output.contains("\"certificate\":\"server-cert\""));
        assert!(output.contains("\"default_profile\":\"vpn-default\""));
        assert!(output.contains("\"portal_ready\":true"));
        assert!(
            output.contains("\"certificate_revocation\":{\"crl_use\":true,\"crl_download\":true,\"crl_http_enabled\":true}")
        );
        assert!(output.contains("client-one"));
        assert!(output.contains("\"managed_by_portal\":true"));
        assert!(output.contains("\"active\":true"));
        assert!(output.contains("\"upload_bytes\":\"67890\""));
        assert!(output.contains("\"download_bytes\":\"12345\""));
        assert!(!output.contains("must-not-be-returned"));
        assert!(output.contains("203.0.113.7"));
        assert!(!output.contains("password"));
        assert!(output.contains("caller_id"));
        assert!(!output.contains("pppoe-one"));
    }

    #[tokio::test]
    async fn pending_device_rows_can_precede_certificate_issuance() {
        let (_, database) = test_app(None).await;
        sqlx::query(
            "INSERT INTO vpn_account (username,email,password_hash,routeros_id,account_id,status) VALUES ('client-one','client@example.test','hash','*1','account-one','active')",
        )
        .execute(&database)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO vpn_device (id,account_id,device_name,certificate_id,certificate_fingerprint,status,operation_id) VALUES ('device-pending','account-one','Work laptop',NULL,NULL,'pending','operation-one')",
        )
        .execute(&database)
        .await
        .unwrap();

        let pending = sqlx::query_as::<_, (String, Option<String>, Option<String>)>(
            "SELECT status, certificate_id, certificate_fingerprint FROM vpn_device WHERE id = 'device-pending'",
        )
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(pending, ("pending".to_owned(), None, None));

        sqlx::query(
            "INSERT INTO vpn_device (id,account_id,device_name,certificate_id,certificate_fingerprint,status,operation_id) VALUES ('device-pending-issued','account-one','Tablet','cert-pending','sha256:pending','pending','operation-issued')",
        )
        .execute(&database)
        .await
        .unwrap();

        let invalid_active = sqlx::query(
            "INSERT INTO vpn_device (id,account_id,device_name,certificate_id,certificate_fingerprint,status,operation_id) VALUES ('device-invalid','account-one','Phone',NULL,NULL,'active','operation-two')",
        )
        .execute(&database)
        .await;
        assert!(invalid_active.is_err());

        let invalid_revoked_without_time = sqlx::query(
            "INSERT INTO vpn_device (id,account_id,device_name,certificate_id,certificate_fingerprint,status,operation_id) VALUES ('device-invalid-revoked','account-one','Old phone','cert-old','sha256:old','revoked','operation-three')",
        )
        .execute(&database)
        .await;
        assert!(invalid_revoked_without_time.is_err());

        let invalid_active_with_revoked_time = sqlx::query(
            "INSERT INTO vpn_device (id,account_id,device_name,certificate_id,certificate_fingerprint,status,operation_id,revoked_at) VALUES ('device-invalid-active','account-one','Active phone','cert-active','sha256:active','active','operation-four',CURRENT_TIMESTAMP)",
        )
        .execute(&database)
        .await;
        assert!(invalid_active_with_revoked_time.is_err());

        sqlx::query(
            "INSERT INTO vpn_device (id,account_id,device_name,certificate_id,certificate_fingerprint,status,operation_id,revoked_at) VALUES ('device-revoked','account-one','Old laptop','cert-revoked','sha256:revoked','revoked','operation-five',CURRENT_TIMESTAMP)",
        )
        .execute(&database)
        .await
        .expect("a verified revoked device needs its timestamp");
    }

    #[tokio::test]
    async fn device_migration_normalizes_rows_valid_under_the_previous_schema() {
        let database = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("in-memory legacy database");
        sqlx::raw_sql(
            "CREATE TABLE vpn_account (account_id TEXT PRIMARY KEY); \
             INSERT INTO vpn_account (account_id) VALUES ('account-one'); \
             CREATE TABLE vpn_device (\
                 id TEXT PRIMARY KEY, \
                 account_id TEXT NOT NULL REFERENCES vpn_account(account_id) ON DELETE CASCADE, \
                 device_name TEXT NOT NULL, \
                 certificate_id TEXT NOT NULL UNIQUE, \
                 certificate_fingerprint TEXT NOT NULL, \
                 status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('pending', 'active', 'revoking', 'revoked')), \
                 operation_id TEXT UNIQUE, \
                 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, \
                 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, \
                 revoked_at TEXT\
             ); \
             INSERT INTO vpn_device (id,account_id,device_name,certificate_id,certificate_fingerprint,status,operation_id,revoked_at) \
                 VALUES ('legacy-pending','account-one','Pending','cert-pending','sha256:pending','pending',NULL,NULL); \
             INSERT INTO vpn_device (id,account_id,device_name,certificate_id,certificate_fingerprint,status,operation_id,revoked_at) \
                 VALUES ('legacy-revoked','account-one','Revoked','cert-revoked','sha256:revoked','revoked',NULL,NULL); \
             INSERT INTO vpn_device (id,account_id,device_name,certificate_id,certificate_fingerprint,status,operation_id,revoked_at) \
                 VALUES ('legacy-active-time','account-one','Active','cert-active','sha256:active','active',NULL,'2020-01-01 00:00:00'); \
             INSERT INTO vpn_device (id,account_id,device_name,certificate_id,certificate_fingerprint,status,operation_id,revoked_at) \
                 VALUES ('legacy-revoked-time','account-one','Old','cert-old','sha256:old','revoked',NULL,'2021-01-01 00:00:00');",
        )
        .execute(&database)
        .await
        .expect("seed previous migration schema");

        sqlx::raw_sql(include_str!(
            "../migrations/0004_vpn_device_pending_issuance.sql"
        ))
        .execute(&database)
        .await
        .expect("migration should preserve legacy-valid records safely");

        let rows = sqlx::query_as::<_, (String, String, Option<String>, Option<String>)>(
            "SELECT id,status,operation_id,revoked_at FROM vpn_device ORDER BY id",
        )
        .fetch_all(&database)
        .await
        .unwrap()
        .into_iter()
        .map(|(id, status, operation_id, revoked_at)| (id, (status, operation_id, revoked_at)))
        .collect::<std::collections::HashMap<_, _>>();

        let (status, operation_id, revoked_at) = &rows["legacy-pending"];
        assert_eq!(status, "pending");
        assert!(
            operation_id
                .as_deref()
                .is_some_and(|id| id.starts_with("legacy-"))
        );
        assert!(revoked_at.is_none());

        let (status, operation_id, revoked_at) = &rows["legacy-revoked"];
        assert_eq!(status, "revoking");
        assert!(
            operation_id
                .as_deref()
                .is_some_and(|id| id.starts_with("legacy-"))
        );
        assert!(revoked_at.is_none());

        let (status, operation_id, revoked_at) = &rows["legacy-active-time"];
        assert_eq!(status, "active");
        assert!(operation_id.is_none());
        assert!(revoked_at.is_none());

        let (status, operation_id, revoked_at) = &rows["legacy-revoked-time"];
        assert_eq!(status, "revoked");
        assert!(operation_id.is_none());
        assert_eq!(revoked_at.as_deref(), Some("2021-01-01 00:00:00"));
    }

    #[tokio::test]
    async fn api_rejects_oversized_request_bodies() {
        let (app, _) = test_app(None).await;
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/session")
                    .extension(test_connect_info())
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(vec![b'x'; 16 * 1024 + 1]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    fn test_openvpn_setup_settings() -> super::routeros_setup::Settings {
        super::routeros_setup::Settings::new(super::routeros_setup::SettingsInput {
            port: 1194,
            protocol: "tcp",
            certificate: "server-cert",
            tunnel_network: "10.250.0.0/24",
            local_address: "10.250.0.1",
            pool_start: "10.250.0.2",
            pool_end: "10.250.0.254",
            push_routes: "192.168.88.0/24",
        })
        .unwrap()
    }

    #[test]
    fn openvpn_setup_plan_only_proposes_scoped_project_objects() {
        let settings = test_openvpn_setup_settings();
        let snapshot = super::OpenVpnSetupSnapshot {
            pools: Vec::new(),
            profiles: Vec::new(),
            servers: Vec::new(),
            addresses: vec![super::RouterIpAddress {
                address: Some("192.168.88.1/24".to_owned()),
                disabled: Some("false".to_owned()),
                dynamic: Some("false".to_owned()),
            }],
            routes: Vec::new(),
            active_sessions: 0,
        };

        let plan = super::routeros_setup_plan(&settings, &snapshot);
        assert!(plan.configured);
        assert!(!plan.backend_ready);
        assert!(plan.applicable);
        assert_eq!(plan.actions.len(), 3);
        assert!(plan.conflicts.is_empty());
        assert!(plan.plan_id.as_ref().is_some_and(|id| id.len() == 64));
        assert!(plan.notes.iter().any(|note| {
            note.contains("Firewall, NAT, routes, certificates, and RouterOS accounts")
        }));
    }

    #[test]
    fn openvpn_setup_plan_stops_on_subnet_overlap_and_active_sessions() {
        let settings = test_openvpn_setup_settings();
        let mut snapshot = super::OpenVpnSetupSnapshot {
            pools: Vec::new(),
            profiles: Vec::new(),
            servers: Vec::new(),
            addresses: vec![super::RouterIpAddress {
                address: Some("10.250.0.10/24".to_owned()),
                disabled: Some("false".to_owned()),
                dynamic: Some("false".to_owned()),
            }],
            routes: Vec::new(),
            active_sessions: 0,
        };
        let overlap = super::routeros_setup_plan(&settings, &snapshot);
        assert!(!overlap.applicable);
        assert!(
            overlap
                .conflicts
                .iter()
                .any(|conflict| conflict.contains("overlaps"))
        );

        snapshot.addresses = vec![super::RouterIpAddress {
            address: Some("192.168.88.1/24".to_owned()),
            disabled: Some("false".to_owned()),
            dynamic: Some("false".to_owned()),
        }];
        snapshot.active_sessions = 1;
        let active = super::routeros_setup_plan(&settings, &snapshot);
        assert!(!active.applicable);
        assert!(
            active
                .conflicts
                .iter()
                .any(|conflict| conflict.contains("Active PPP sessions"))
        );
    }

    #[tokio::test]
    async fn openvpn_setup_status_requires_an_owner_session() {
        let (routeros, _mock, server_task) = start_mock_routeros().await;
        let (app, database) = test_app_with_router(None, Some(routeros)).await;
        let anonymous = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/routeros/openvpn/setup")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

        let (cookie, _csrf) = insert_test_owner(&app, &database).await;
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/routeros/openvpn/setup")
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let plan: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(plan["configured"], false);
        assert_eq!(plan["applicable"], false);
        assert!(plan["notes"].as_array().unwrap().iter().any(|note| {
            note.as_str()
                .unwrap()
                .contains("Firewall, NAT, routes, certificates, and RouterOS accounts")
        }));

        server_task.abort();
        database.close().await;
    }

    #[tokio::test]
    async fn owner_applies_reviewed_openvpn_setup_and_verifies_readback() {
        let (routeros, mock, server_task) = start_mock_routeros().await;
        *mock.ovpn_servers.lock().await = Vec::new();
        *mock.ip_addresses.lock().await = vec![json!({
            "address": "192.168.88.1/24",
            "disabled": "false",
            "dynamic": "false"
        })];
        let certificate_backend = Arc::new(MockDeviceLifecycleBackend::default());
        let device_backend: Arc<dyn super::device_http::DeviceLifecycleBackend> =
            certificate_backend.clone();
        let setup = test_openvpn_setup_settings();
        let (app, database) = test_app_with_openvpn_setup(
            None,
            Some(routeros),
            None,
            Some(device_backend),
            "vpn.example.test",
            Some(setup),
        )
        .await;
        let (cookie, csrf) = insert_test_owner(&app, &database).await;

        let preview = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/routeros/openvpn/setup")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(preview.status(), StatusCode::OK);
        let bytes = to_bytes(preview.into_body(), usize::MAX).await.unwrap();
        let plan: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(plan["applicable"], true);
        assert_eq!(plan["actions"].as_array().unwrap().len(), 3);
        let plan_id = plan["plan_id"].as_str().unwrap();

        let applied = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/routeros/openvpn/setup/apply")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(json!({"plan_id": plan_id}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(applied.status(), StatusCode::OK);
        let bytes = to_bytes(applied.into_body(), usize::MAX).await.unwrap();
        let result: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(result["backend_ready"], true);
        assert_eq!(result["applied"], true);
        assert_eq!(mock.ip_pools.lock().await.len(), 1);
        assert_eq!(mock.ppp_profiles.lock().await.len(), 1);
        assert_eq!(mock.ovpn_servers.lock().await.len(), 1);

        let verified = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/routeros/openvpn/setup")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = to_bytes(verified.into_body(), usize::MAX).await.unwrap();
        let verified_plan: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(verified_plan["backend_ready"], true);
        assert!(verified_plan["actions"].as_array().unwrap().is_empty());

        certificate_backend
            .server_certificate_fail
            .store(true, Ordering::SeqCst);
        let rejected = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/routeros/openvpn/setup/apply")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        json!({"plan_id": verified_plan["plan_id"]}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::PRECONDITION_FAILED);
        assert_eq!(mock.operations.lock().await.len(), 3);

        server_task.abort();
        database.close().await;
    }
    #[tokio::test]
    async fn usage_and_csv_are_owner_only_and_exports_are_private() {
        let (app, database) = test_app(None).await;
        let (cookie, _) = insert_test_owner(&app, &database).await;
        for path in [
            "/api/usage",
            "/api/audit-history/export.csv",
            "/api/connection-history",
        ] {
            let response = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/usage?days=30")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(body["sampling_interval_seconds"], 30);
        assert_eq!(body["users"], json!([]));
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/usage?days=400")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        super::record_audit_event(
            &database,
            "=FORMULA()",
            "owner",
            "sign_in",
            Some("csv-user"),
            "success",
            None,
        )
        .await
        .unwrap();
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/audit-history/export.csv?username=csv-user")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/csv; charset=utf-8"
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert!(
            response.headers()[header::CONTENT_DISPOSITION]
                .to_str()
                .unwrap()
                .contains("attachment")
        );
        let csv = String::from_utf8(
            to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(csv.contains("\"'=FORMULA()\""));
        assert!(csv.contains("csv-user"));
    }
    fn expiry_test_state(database: sqlx::SqlitePool, routeros: Arc<RouterOsClient>) -> AppState {
        AppState {
            database,
            redis: None,
            routeros: Some(routeros),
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
        }
    }

    #[tokio::test]
    async fn owner_disconnect_requires_csrf_and_preserves_other_users_and_services() {
        let (routeros, mock, task) = start_mock_routeros().await;
        let (app, db) = test_app_with_router(None, Some(routeros)).await;
        let (cookie, csrf) = insert_test_owner(&app, &db).await;
        insert_test_vpn_account(&db, &mock, "client-one", "*1").await;
        *mock.active_sessions.lock().await = vec![
            json!({".id":"*100","name":"client-one","service":"ovpn"}),
            json!({".id":"*101","name":"client-one","service":"pppoe"}),
            json!({".id":"*102","name":"client-two","service":"ovpn"}),
        ];
        let request = |token: &str| {
            Request::builder()
                .method("POST")
                .uri("/api/vpn-users/client-one/disconnect")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", token)
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(
            app.clone()
                .oneshot(request("wrong"))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert!(mock.operations.lock().await.is_empty());
        assert_eq!(
            app.clone().oneshot(request(&csrf)).await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(mock.active_sessions.lock().await.len(), 2);
        mock.secrets.lock().await[0]["comment"] = json!("external");
        assert_eq!(
            app.oneshot(request(&csrf)).await.unwrap().status(),
            StatusCode::CONFLICT
        );
        let events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM portal_audit_event WHERE action='disconnect_user' AND outcome='failure'").fetch_one(&db).await.unwrap();
        assert!(events >= 1);
        task.abort();
    }

    #[tokio::test]
    async fn expiry_schedule_is_persistent_validated_and_clear_does_not_activate() {
        let (routeros, mock, task) = start_mock_routeros().await;
        let (app, db) = test_app_with_router(None, Some(routeros)).await;
        let (cookie, csrf) = insert_test_owner(&app, &db).await;
        let id = insert_test_vpn_account(&db, &mock, "client-one", "*1").await;
        mock.secrets.lock().await[0]["disabled"] = json!("true");
        let request = |expiry: serde_json::Value| {
            Request::builder()
                .method("PATCH")
                .uri("/api/vpn-users/client-one/expiry")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"expires_at":expiry}).to_string()))
                .unwrap()
        };
        assert_eq!(
            app.clone()
                .oneshot(request(json!(1)))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        let future = time::OffsetDateTime::now_utc().unix_timestamp() + 3600;
        assert_eq!(
            app.clone()
                .oneshot(request(json!(future)))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let stored: Option<i64> =
            sqlx::query_scalar("SELECT expires_at FROM vpn_account WHERE account_id=?")
                .bind(&id)
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(stored, Some(future));
        assert_eq!(
            app.oneshot(request(serde_json::Value::Null))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(mock.secrets.lock().await[0]["disabled"], "true");
        assert!(mock.operations.lock().await.is_empty());
        task.abort();
    }

    #[tokio::test]
    async fn expiry_worker_retries_ambiguous_disable_and_denies_clients_before_enforcement() {
        let (routeros, mock, task) = start_mock_routeros().await;
        let (app, db) = test_app_with_router(None, Some(routeros.clone())).await;
        let (cookie, csrf) = insert_test_owner(&app, &db).await;
        let id = insert_test_vpn_account(&db, &mock, "client-one", "*1").await;
        let state = expiry_test_state(db.clone(), routeros);
        sqlx::query("UPDATE vpn_account SET expires_at=1 WHERE account_id=?")
            .bind(&id)
            .execute(&db)
            .await
            .unwrap();
        assert!(matches!(
            super::active_routeros_client_account(&state, &id).await,
            Err((StatusCode::UNAUTHORIZED, _))
        ));
        let activate = Request::builder()
            .method("PATCH")
            .uri("/api/vpn-users/client-one/state")
            .header(header::COOKIE, &cookie)
            .header("x-csrf-token", &csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"enabled":true}).to_string()))
            .unwrap();
        assert_eq!(
            app.oneshot(activate).await.unwrap().status(),
            StatusCode::CONFLICT
        );
        *mock.mutate_secret_identity_after_disable.lock().await = true;
        assert!(super::account_expiry::enforce_due(&state).await.is_err());
        let done: Option<i64> =
            sqlx::query_scalar("SELECT expiry_enforced_at FROM vpn_account WHERE account_id=?")
                .bind(&id)
                .fetch_one(&db)
                .await
                .unwrap();
        assert!(done.is_none());
        *mock.mutate_secret_identity_after_disable.lock().await = false;
        mock.secrets.lock().await[0]["comment"] = json!(format!("vpn-portal-managed:{id}"));
        *mock.active_sessions.lock().await =
            vec![json!({".id":"*100","name":"client-one","service":"ovpn"})];
        assert!(super::account_expiry::enforce_due(&state).await.is_ok());
        assert!(mock.active_sessions.lock().await.is_empty());
        assert_eq!(mock.secrets.lock().await[0]["disabled"], "true");
        assert!(super::account_expiry::enforce_due(&state).await.is_ok());
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM portal_audit_event WHERE action='expire_user'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(count, 1);
        // A later external activation cannot evade the persisted deadline.
        mock.secrets.lock().await[0]["disabled"] = json!("false");
        assert!(super::account_expiry::enforce_due(&state).await.is_ok());
        assert_eq!(mock.secrets.lock().await[0]["disabled"], "true");
        task.abort();
    }

    #[tokio::test]
    async fn suspend_without_disconnect_keeps_tunnel_but_explicit_option_removes_it() {
        let (routeros, mock, task) = start_mock_routeros().await;
        let (app, db) = test_app_with_router(None, Some(routeros)).await;
        let (cookie, csrf) = insert_test_owner(&app, &db).await;
        insert_test_vpn_account(&db, &mock, "client-one", "*1").await;
        *mock.active_sessions.lock().await =
            vec![json!({".id":"*100","name":"client-one","service":"ovpn"})];
        let request = |disconnect: bool| {
            Request::builder()
                .method("PATCH")
                .uri("/api/vpn-users/client-one/state")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"enabled":false,"disconnect_sessions":disconnect}).to_string(),
                ))
                .unwrap()
        };
        assert_eq!(
            app.clone().oneshot(request(false)).await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(mock.active_sessions.lock().await.len(), 1);
        assert_eq!(
            app.oneshot(request(true)).await.unwrap().status(),
            StatusCode::OK
        );
        assert!(mock.active_sessions.lock().await.is_empty());
        task.abort();
    }
    #[tokio::test]
    async fn password_disconnect_failure_reports_saved_credentials_and_keeps_profile_sync() {
        let (routeros, mock, task) = start_mock_routeros().await;
        let (app, db) = test_app_with_router(None, Some(routeros)).await;
        let (cookie, csrf) = insert_test_owner(&app, &db).await;
        let id = insert_test_vpn_account(&db, &mock, "client-one", "*1").await;
        let password = test_credential();
        let request = |disconnect: bool| {
            Request::builder().method("PUT").uri("/api/vpn-users/client-one/password")
            .header(header::COOKIE,&cookie).header("x-csrf-token",&csrf).header(header::CONTENT_TYPE,"application/json")
            .body(Body::from(json!({"password":password,"password_confirmation":password,"disconnect_sessions":disconnect}).to_string())).unwrap()
        };
        *mock.active_sessions.lock().await =
            vec![json!({".id":"*100","name":"client-one","service":"ovpn"})];
        assert_eq!(
            app.clone().oneshot(request(false)).await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(mock.active_sessions.lock().await.len(), 1);
        *mock.active_delete_read_delay.lock().await = usize::MAX;
        let response = app.clone().oneshot(request(true)).await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["error"],
            "vpn_user_password_updated_disconnect_unverified"
        );
        assert_eq!(mock.secrets.lock().await[0]["password"], password);
        let (hash, pending): (String, i64) = sqlx::query_as(
            "SELECT password_hash,password_update_pending FROM vpn_account WHERE account_id=?",
        )
        .bind(id)
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(pending, 0);
        assert!(super::verify_password(hash, Zeroizing::new(password.clone())).await);
        task.abort();
    }
    #[tokio::test]
    async fn connection_history_filters_paginates_and_excludes_unauthenticated_requests() {
        let (routeros, mock, task) = start_mock_routeros().await;
        let (app, db) = test_app_with_router(None, Some(routeros)).await;
        let (cookie, _) = insert_test_owner(&app, &db).await;
        insert_test_vpn_account(&db, &mock, "client-one", "*1").await;
        let id: String =
            sqlx::query_scalar("SELECT account_id FROM vpn_account WHERE username='client-one'")
                .fetch_one(&db)
                .await
                .unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        for (key, reason) in [
            ("a", Some("not_observed")),
            ("b", Some("observation_gap")),
            ("c", None),
        ] {
            sqlx::query("INSERT INTO vpn_connection_observation(account_id,session_key,first_seen_at,last_seen_at,ended_observed_at,end_reason,router_uptime) VALUES(?,?,?,?,?,?,1000)")
                .bind(&id).bind(key).bind(now-30).bind(now).bind(reason.map(|_|now)).bind(reason).execute(&db).await.unwrap();
        }
        sqlx::query("UPDATE vpn_connection_collection SET last_sample_at=?,router_uptime=1000,available=1 WHERE id=1").bind(now).execute(&db).await.unwrap();
        let request = |path: &str| {
            Request::builder()
                .uri(path)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap()
        };
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/connection-history")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        let response = app
            .clone()
            .oneshot(request("/api/connection-history?limit=1"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(body["observations"].as_array().unwrap().len(), 1);
        assert_eq!(body["observations"][0]["id"], 3);
        assert_eq!(body["next_before"], 3);
        for (filter, expected) in [
            ("state=ended", 1),
            ("state=uncertain", 2),
            ("state=observed", 3),
            ("before=3&limit=1", 2),
        ] {
            let response = app
                .clone()
                .oneshot(request(&format!("/api/connection-history?{filter}")))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body: serde_json::Value =
                serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                    .unwrap();
            assert_eq!(body["observations"][0]["id"], expected);
        }
        for filter in [
            "days=2",
            "limit=101",
            "before=0",
            "state=active",
            "username=bad%20name",
        ] {
            assert_eq!(
                app.clone()
                    .oneshot(request(&format!("/api/connection-history?{filter}")))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::BAD_REQUEST
            );
        }
        task.abort();
    }

    #[tokio::test]
    async fn connection_history_still_observes_suspended_or_reconciling_connected_accounts() {
        let (routeros, mock, task) = start_mock_routeros().await;
        let (_, db) = test_app_with_router(None, Some(routeros.clone())).await;
        insert_test_vpn_account(&db, &mock, "client-one", "*1").await;
        // Suspension disables new authentication; an existing tunnel can remain.
        mock.secrets.lock().await[0]["disabled"] = json!("true");
        sqlx::query("UPDATE vpn_account SET status='revoking' WHERE username='client-one'")
            .execute(&db)
            .await
            .unwrap();
        *mock.active_sessions.lock().await =
            vec![json!({".id":"*A","name":"client-one","service":"ovpn","uptime":"2m"})];
        *mock.ovpn_interfaces.lock().await =
            vec![json!({"name":"tunnel","user":"client-one","running":"true"})];
        *mock.interface_counters.lock().await =
            vec![json!({"name":"tunnel","rx-byte":"100","tx-byte":"200"})];
        let state = expiry_test_state(db.clone(), routeros);
        assert!(super::usage::collect(&state).await.is_ok());
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM vpn_connection_observation WHERE ended_observed_at IS NULL"
            )
            .fetch_one(&db)
            .await
            .unwrap(),
            1
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM vpn_usage_baseline")
                .fetch_one(&db)
                .await
                .unwrap(),
            0
        );
        task.abort();
    }

    #[tokio::test]
    async fn usage_collector_reads_managed_accounts_and_skips_ambiguous_or_replaced_bindings() {
        let (routeros, mock, task) = start_mock_routeros().await;
        let (_, db) = test_app_with_router(None, Some(routeros.clone())).await;
        insert_test_vpn_account(&db, &mock, "client-one", "*1").await;
        *mock.active_sessions.lock().await =
            vec![json!({".id":"*A","name":"client-one","service":"ovpn","uptime":"2m"})];
        *mock.ovpn_interfaces.lock().await =
            vec![json!({"name":"tunnel","user":"client-one","running":"true"})];
        *mock.interface_counters.lock().await =
            vec![json!({"name":"tunnel","rx-byte":"100","tx-byte":"200"})];
        let state = expiry_test_state(db.clone(), routeros);
        assert!(super::usage::collect(&state).await.is_ok());
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM vpn_usage_baseline")
                .fetch_one(&db)
                .await
                .unwrap(),
            1
        );
        sqlx::query("UPDATE vpn_usage_baseline SET sampled_at=sampled_at-30, session_uptime=session_uptime-30,router_uptime=router_uptime-30").execute(&db).await.unwrap();
        *mock.interface_counters.lock().await =
            vec![json!({"name":"tunnel","rx-byte":"150","tx-byte":"300"})];
        assert!(super::usage::collect(&state).await.is_ok());
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT sum(upload_bytes) FROM vpn_usage_daily")
                .fetch_one(&db)
                .await
                .unwrap(),
            50
        );
        mock.active_sessions
            .lock()
            .await
            .push(json!({".id":"*B","name":"client-one","service":"ovpn","uptime":"1m"}));
        assert!(super::usage::collect(&state).await.is_ok());
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM vpn_usage_baseline")
                .fetch_one(&db)
                .await
                .unwrap(),
            0
        );
        mock.active_sessions.lock().await.pop();
        mock.secrets.lock().await[0]["comment"] = json!("vpn-portal-managed:replacement");
        assert!(super::usage::collect(&state).await.is_ok());
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM vpn_usage_baseline")
                .fetch_one(&db)
                .await
                .unwrap(),
            0
        );
        task.abort();
    }
    #[tokio::test]
    async fn owner_device_cleanup_accepts_expired_disabled_managed_account_but_client_and_issue_stay_denied()
     {
        let (routeros, mock, task) = start_mock_routeros().await;
        enable_mock_crl_enforcement(&mock).await;
        let backend = Arc::new(MockDeviceLifecycleBackend::default());
        let (app, db) = test_app_with_device_backend(
            None,
            Some(routeros.clone()),
            Some(Arc::new(
                super::profile_vault::ProfileVault::new(&[0x5a; 32]).unwrap(),
            )),
            Some(backend.clone()),
        )
        .await;
        let (cookie, csrf) = insert_test_owner(&app, &db).await;
        let id = insert_test_vpn_account(&db, &mock, "client-one", "*1").await;
        sqlx::query("UPDATE vpn_account SET expires_at=1 WHERE account_id=?")
            .bind(&id)
            .execute(&db)
            .await
            .unwrap();
        mock.secrets.lock().await[0]["disabled"] = json!("true");
        sqlx::query("INSERT INTO vpn_device (id,account_id,device_name,certificate_id,certificate_fingerprint,status) VALUES ('expired-device',?,'Old device','*CERT','sha256:test','active')")
            .bind(&id).execute(&db).await.unwrap();
        let list = || {
            Request::builder()
                .uri("/api/vpn-users/client-one/devices")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap()
        };
        let response = app.clone().oneshot(list()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let list_body = serde_json::from_slice::<serde_json::Value>(&body).unwrap();
        assert_eq!(list_body["devices"][0]["id"], "expired-device");
        assert_eq!(list_body["issuance_available"], false);
        assert_eq!(list_body["revocation_available"], true);
        let revoke = || {
            Request::builder()
                .method("DELETE")
                .uri("/api/vpn-users/client-one/devices/expired-device")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap()
        };
        let response = app.clone().oneshot(revoke()).await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"],
            "device_revoke_unverified"
        );
        assert_eq!(backend.revoke_calls.load(Ordering::SeqCst), 1);
        // Client access and new issuance still use the stricter active-access gate.
        let state = expiry_test_state(db.clone(), routeros);
        assert!(matches!(
            super::active_routeros_client_account(&state, &id).await,
            Err((StatusCode::UNAUTHORIZED, _))
        ));
        let issue = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vpn-users/client-one/devices")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header("idempotency-key", "expired-device-create")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({"device_name":"New device"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(issue.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(backend.issue_calls.load(Ordering::SeqCst), 0);
        // Ownership mismatch still blocks owner cleanup, even with a valid owner session.
        mock.secrets.lock().await[0]["comment"] = json!("external");
        assert_eq!(
            app.clone().oneshot(list()).await.unwrap().status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            app.oneshot(revoke()).await.unwrap().status(),
            StatusCode::CONFLICT
        );
        assert_eq!(backend.revoke_calls.load(Ordering::SeqCst), 1);
        task.abort();
    }
    #[test]
    fn database_permission_target_uses_sqlx_filename_and_rejects_memory_aliases() {
        assert_eq!(
            super::database_file_path("sqlite://data/portal%20db.sqlite?mode=rwc"),
            Some(std::path::PathBuf::from("data/portal db.sqlite"))
        );
        assert_eq!(
            super::database_file_path("sqlite://data/portal%3Fdb.sqlite?mode=rwc"),
            Some(std::path::PathBuf::from("data/portal?db.sqlite"))
        );
        for url in [
            "sqlite://",
            "sqlite://:memory:",
            "sqlite://%3Amemory%3A",
            "sqlite://file:memory?mode=rwc",
            "sqlite://FILE:memory?mode=rwc",
            "sqlite://data/portal.sqlite?mode=memory",
            "sqlite://data/portal.sqlite?m%6Fde=me%6Dory",
            "sqlite://data/portal.sqlite?mode=unsupported",
            "sqlite://data/portal.sqlite?mode=rwc&vfs=memdb",
            "sqlite://data/portal.sqlite?mode=rwc&v%66s=memdb",
            "sqlite://data/portal.sqlite?mode=rwc&vfs=unix",
        ] {
            assert!(super::database_file_path(url).is_none());
        }
    }
    #[tokio::test]
    async fn onboarding_metadata_rejects_anonymous_and_owner_sessions() {
        let (app, database) = test_app(None).await;
        let anonymous = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me/onboarding")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
        let (cookie, _) = insert_test_owner(&app, &database).await;
        let owner = app
            .oneshot(
                Request::builder()
                    .uri("/api/me/onboarding")
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(owner.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn onboarding_metadata_is_self_scoped_tracks_profiles_and_rejects_stale_credentials() {
        let (routeros, mock, server_task) = start_mock_routeros().await;
        let (app, database) = test_app_with_router(None, Some(routeros)).await;
        let password = test_credential();
        let hash = hash_password(Zeroizing::new(password.clone()))
            .await
            .unwrap();
        sqlx::query("INSERT INTO vpn_account (username,email,password_hash,routeros_id,account_id,status) VALUES ('client-one','client@example.test',?,'*1','onboarding-one','active')")
            .bind(&hash).execute(&database).await.unwrap();
        add_mock_managed_vpn_user(&mock, "client-one", "*1", "onboarding-one", "false").await;
        let (cookie, _) = authenticate(&app, "client-one", &password).await;
        let request = || {
            Request::builder()
                .uri("/api/me/onboarding")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap()
        };
        let response = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "no-store, private"
        );
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let metadata: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(metadata["account_id"], "onboarding-one");
        assert_eq!(metadata.as_object().unwrap().len(), 2);
        assert_eq!(metadata["profile_revision"].as_str().unwrap().len(), 64);
        let seed: String = sqlx::query_scalar(
            "SELECT profile_revision FROM vpn_account WHERE account_id='onboarding-one'",
        )
        .fetch_one(&database)
        .await
        .unwrap();
        let text = String::from_utf8_lossy(&body);
        for secret in [&password, &hash, &seed] {
            assert!(!text.contains(secret.as_str()));
        }
        mock.secrets.lock().await[0]["profile"] = json!("guest");
        let response = app.clone().oneshot(request()).await.unwrap();
        let changed: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_ne!(metadata["profile_revision"], changed["profile_revision"]);
        mock.secrets.lock().await[0]["disabled"] = json!("true");
        let response = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        mock.secrets.lock().await[0]["disabled"] = json!("false");
        sqlx::query(
            "UPDATE vpn_account SET password_hash='replaced' WHERE account_id='onboarding-one'",
        )
        .execute(&database)
        .await
        .unwrap();
        let response = app.oneshot(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        server_task.abort();
    }

    #[tokio::test]
    async fn bulk_preview_is_owner_csrf_protected_redacted_and_read_only() {
        let (routeros, mock, task) = start_mock_routeros().await;
        let (app, db) = test_app_with_router(None, Some(routeros)).await;
        let (cookie, csrf) = insert_test_owner(&app, &db).await;
        let payload = json!({"action":"import","rows":[{"username":"batch-user","email":"batch@example.test","password":"unique-import-password-123"}]}).to_string();
        let call = |cookie: String, csrf: String| {
            Request::builder()
                .method("POST")
                .uri("/api/vpn-users/bulk/preview")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .header("x-csrf-token", csrf)
                .body(Body::from(payload.clone()))
                .unwrap()
        };
        let anonymous = app
            .clone()
            .oneshot(call(String::new(), String::new()))
            .await
            .unwrap();
        assert!(matches!(
            anonymous.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ));
        let missing_csrf = app
            .clone()
            .oneshot(call(cookie.clone(), String::new()))
            .await
            .unwrap();
        assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);
        let before = mock.secrets.lock().await.clone();
        let response = app.clone().oneshot(call(cookie, csrf)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let output = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(!output.contains("unique-import-password-123"));
        assert!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["valid"]
                .as_bool()
                .unwrap()
        );
        assert_eq!(*mock.secrets.lock().await, before);
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM vpn_account")
                .fetch_one(&db)
                .await
                .unwrap(),
            0
        );
        task.abort();
        db.close().await;
    }

    #[tokio::test]
    async fn bulk_reviewed_target_cannot_modify_a_recreated_account() {
        let (routeros, mock, task) = start_mock_routeros().await;
        let (app, db) = test_app_with_router(None, Some(routeros)).await;
        let (cookie, csrf) = insert_test_owner(&app, &db).await;
        insert_test_vpn_account(&db, &mock, "same-name", "*77").await;
        let before = mock.secrets.lock().await.clone();
        for (method, suffix, body) in [
            ("PATCH", "/state", r#"{"enabled":false}"#),
            ("PATCH", "", r#"{"profile":"default"}"#),
            (
                "PUT",
                "/password",
                r#"{"password":"new-passphrase-123","password_confirmation":"new-passphrase-123"}"#,
            ),
            ("PATCH", "/expiry", r#"{"expires_at":null}"#),
            ("POST", "/disconnect", ""),
            ("DELETE", "", ""),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(format!("/api/vpn-users/same-name{suffix}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .header("x-vpn-account-id", "retired-account-id")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CONFLICT, "{method} {suffix}");
            assert_eq!(*mock.secrets.lock().await, before);
        }
        task.abort();
        db.close().await;
    }

    #[tokio::test]
    async fn access_policy_crud_verifies_readback_and_refuses_used_or_unmanaged_profiles() {
        let (router, mock, task) = start_mock_routeros().await;
        *mock.ppp_profiles.lock().await = vec![
            json!({".id":"*D","name":"default","remote-address":"vpn-pool","local-address":"10.88.0.1"}),
        ];
        let (app, db) = test_app_with_router(None, Some(router)).await;
        let (cookie, csrf) = insert_test_owner(&app, &db).await;
        let request = |method: &str, path: &str, token: &str, body: serde_json::Value| {
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-csrf-token", token)
                .body(Body::from(body.to_string()))
                .unwrap()
        };
        let input = json!({"name":"Standard","base_profile":"default","upload_mbps":10,"download_mbps":100,"session_minutes":60});
        let denied = app
            .clone()
            .oneshot(request(
                "POST",
                "/api/access-policies",
                "wrong",
                input.clone(),
            ))
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert!(mock.operations.lock().await.is_empty());
        let created = app
            .clone()
            .oneshot(request(
                "POST",
                "/api/access-policies",
                &csrf,
                input.clone(),
            ))
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::OK);
        let policy: serde_json::Value =
            serde_json::from_slice(&to_bytes(created.into_body(), 65536).await.unwrap()).unwrap();
        assert_eq!(policy["status"], "active");
        assert!(policy.get("settings_json").is_none());
        let path = format!("/api/access-policies/{}", policy["id"].as_str().unwrap());
        *mock.policy_skip_patch.lock().await = true;
        let mut changed = input.clone();
        changed["upload_mbps"] = json!(30);
        let mismatch = app
            .clone()
            .oneshot(request("PUT", &path, &csrf, changed.clone()))
            .await
            .unwrap();
        assert_eq!(mismatch.status(), StatusCode::CONFLICT);
        let pending: String = sqlx::query_scalar("SELECT status FROM access_policy")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(pending, "pending");
        *mock.policy_skip_patch.lock().await = false;
        assert_eq!(
            app.clone()
                .oneshot(request("PUT", &path, &csrf, changed))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        mock.secrets.lock().await.push(json!({".id":"*E","name":"external-user","service":"l2tp","profile":policy["profile_name"]}));
        assert_eq!(
            app.clone()
                .oneshot(request("DELETE", &path, &csrf, json!({})))
                .await
                .unwrap()
                .status(),
            StatusCode::CONFLICT
        );
        mock.secrets.lock().await.clear();
        {
            let mut rows = mock.ppp_profiles.lock().await;
            rows.iter_mut()
                .find(|row| row["name"] == policy["profile_name"])
                .unwrap()["comment"] = json!("external ownership");
        }
        assert_eq!(
            app.clone()
                .oneshot(request("DELETE", &path, &csrf, json!({})))
                .await
                .unwrap()
                .status(),
            StatusCode::CONFLICT
        );
        {
            let mut rows = mock.ppp_profiles.lock().await;
            rows.iter_mut()
                .find(|row| row["name"] == policy["profile_name"])
                .unwrap()["comment"] = json!(format!(
                "vpn-portal-policy:{}",
                policy["id"].as_str().unwrap()
            ));
        }
        assert_eq!(
            app.clone()
                .oneshot(request("DELETE", &path, &csrf, json!({})))
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(mock.ppp_profiles.lock().await.len(), 1);
        assert_eq!(mock.ppp_profiles.lock().await[0]["name"], "default");
        task.abort();
    }

    #[tokio::test]
    async fn access_policy_routes_reject_clients_and_scripted_bases_before_writes() {
        let (router, mock, task) = start_mock_routeros().await;
        *mock.ppp_profiles.lock().await =
            vec![json!({".id":"*D","name":"default","on-up":"operator-script"})];
        let (app, db) = test_app_with_router(None, Some(router)).await;
        let public = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/access-policies")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(public.status(), StatusCode::UNAUTHORIZED);
        let (owner_cookie, csrf) = insert_test_owner(&app, &db).await;
        let input = json!({"name":"Guest","base_profile":"default","upload_mbps":5,"download_mbps":20,"session_minutes":120});
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/access-policies")
                    .header(header::COOKIE, &owner_cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(input.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert!(mock.operations.lock().await.is_empty());
        insert_test_vpn_account(&db, &mock, "policy-client", "*1").await;
        let password = test_credential();
        let hash = hash_password(Zeroizing::new(password.clone()))
            .await
            .unwrap();
        sqlx::query("UPDATE vpn_account SET password_hash=? WHERE username='policy-client'")
            .bind(hash)
            .execute(&db)
            .await
            .unwrap();
        let (client_cookie, _) = authenticate(&app, "policy-client", &password).await;
        let denied = app
            .oneshot(
                Request::builder()
                    .uri("/api/access-policies")
                    .header(header::COOKIE, client_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        task.abort();
    }
    #[tokio::test]
    async fn access_policy_assignment_rejects_pending_and_drift_before_secret_writes() {
        let (router, mock, task) = start_mock_routeros().await;
        *mock.ppp_profiles.lock().await =
            vec![json!({".id":"*D","name":"default","remote-address":"vpn-pool"})];
        let (app, db) = test_app_with_router(None, Some(router)).await;
        let (cookie, csrf) = insert_test_owner(&app, &db).await;
        let req = |method: &str, path: &str, body: serde_json::Value| {
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-csrf-token", &csrf)
                .body(Body::from(body.to_string()))
                .unwrap()
        };
        let created=app.clone().oneshot(req("POST","/api/access-policies",json!({"name":"Guest","base_profile":"default","upload_mbps":5,"download_mbps":20,"session_minutes":60}))).await.unwrap();
        assert_eq!(created.status(), StatusCode::OK);
        let policy: serde_json::Value =
            serde_json::from_slice(&to_bytes(created.into_body(), 65536).await.unwrap()).unwrap();
        insert_test_vpn_account(&db, &mock, "policy-target", "*E").await;
        sqlx::query("UPDATE access_policy SET status='pending'")
            .execute(&db)
            .await
            .unwrap();
        mock.operations.lock().await.clear();
        let body = json!({"profile":policy["profile_name"]});
        assert_eq!(
            app.clone()
                .oneshot(req("PATCH", "/api/vpn-users/policy-target", body.clone()))
                .await
                .unwrap()
                .status(),
            StatusCode::CONFLICT
        );
        assert!(mock.operations.lock().await.is_empty());
        sqlx::query("UPDATE access_policy SET status='active'")
            .execute(&db)
            .await
            .unwrap();
        {
            let mut rows = mock.ppp_profiles.lock().await;
            rows.iter_mut()
                .find(|row| row["name"] == policy["profile_name"])
                .unwrap()["rate-limit"] = json!("50M/200M");
        }
        assert_eq!(
            app.clone()
                .oneshot(req("PATCH", "/api/vpn-users/policy-target", body))
                .await
                .unwrap()
                .status(),
            StatusCode::CONFLICT
        );
        assert!(mock.operations.lock().await.is_empty());
        assert_eq!(
            app.oneshot(req(
                "PATCH",
                "/api/vpn-users/policy-target",
                json!({"profile":"default"})
            ))
            .await
            .unwrap()
            .status(),
            StatusCode::OK
        );
        task.abort();
    }
}
