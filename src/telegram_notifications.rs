//! Telegram-only operational notifications. Credentials are file-backed and
//! requests/errors/updates are never logged or returned to the browser.
use super::*;

#[path = "telegram_management.rs"]
mod management;

type ApiResult<T> = Result<T, (StatusCode, Json<ApiError>)>;
const MAX_REPLY_BYTES: usize = 256 * 1024;
const PAIR_SECONDS: i64 = 600;
const MAX_ATTEMPTS: i64 = 5;
const BRAND: &str = "Mikrotik OpenVPN GUI";

pub(super) struct Notifications {
    token: Option<Zeroizing<String>>,
    client: Option<reqwest::Client>,
    bot_username: Mutex<Option<String>>,
    bot_id: Mutex<Option<i64>>,
    manager: Option<management::Manager>,
    operation: Mutex<()>,
    pairing: Mutex<Option<PairChallenge>>,
    diagnostics: health_diagnostics::Diagnostics,
    #[cfg(test)]
    test_io: Mutex<Option<TestIo>>,
}

#[cfg(test)]
#[derive(Default)]
struct TestIo {
    updates: std::collections::VecDeque<serde_json::Value>,
    calls: Vec<(&'static str, serde_json::Value)>,
    next_message: i64,
    fail_send: bool,
}

struct PairChallenge {
    id: String,
    digest: String,
    binding: String,
    created_at: i64,
    expires_at: i64,
    generation: i64,
    offset: i64,
    recipient: Option<Recipient>,
    next_check_at: i64,
}

#[derive(Clone)]
struct Recipient {
    chat_id: String,
    username: Option<String>,
}

impl Notifications {
    pub(super) fn from_env() -> Self {
        let token = optional_env("TELEGRAM_BOT_TOKEN_FILE")
            .and_then(|path| read_token(std::path::Path::new(&path)).ok());
        let client = token.as_ref().and_then(|_| {
            reqwest::Client::builder()
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(3))
                .timeout(Duration::from_secs(8))
                .build()
                .ok()
        });
        Self {
            token,
            client,
            bot_username: Mutex::new(None),
            bot_id: Mutex::new(None),
            manager: management::Manager::from_env(),
            operation: Mutex::new(()),
            pairing: Mutex::new(None),
            diagnostics: health_diagnostics::Diagnostics::from_env(),
            #[cfg(test)]
            test_io: Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub(super) fn disabled() -> Self {
        Self {
            token: None,
            client: None,
            bot_username: Mutex::new(None),
            bot_id: Mutex::new(None),
            manager: None,
            operation: Mutex::new(()),
            pairing: Mutex::new(None),
            diagnostics: health_diagnostics::Diagnostics::from_env(),
            test_io: Mutex::new(None),
        }
    }

    fn configured(&self) -> bool {
        self.token.is_some() && self.client.is_some()
    }

    // Never log a reqwest error: its URL contains the bot credential. Redirects
    // are forbidden, and the sole origin is fixed here, never supplied by users.
    async fn call(
        &self,
        database: &SqlitePool,
        method: &'static str,
        body: serde_json::Value,
    ) -> Result<serde_json::Value, DeliveryError> {
        #[cfg(test)]
        if let Some(io) = self.test_io.lock().await.as_mut() {
            io.calls.push((method, body.clone()));
            return match method {
                "getUpdates" => Ok(io
                    .updates
                    .pop_front()
                    .unwrap_or_else(|| serde_json::json!([]))),
                "getMe" => {
                    Ok(serde_json::json!({"id":9001,"is_bot":true,"username":"FixturePortalBot"}))
                }
                "getWebhookInfo" => Ok(serde_json::json!({"url":""})),
                "sendMessage" => {
                    if io.fail_send {
                        Err(DeliveryError::retry())
                    } else {
                        io.next_message += 1;
                        Ok(
                            serde_json::json!({"message_id":io.next_message,"chat":{"id":101,"type":"private"},"from":{"id":9001,"is_bot":true}}),
                        )
                    }
                }
                "deleteMessage" | "answerCallbackQuery" => Ok(serde_json::json!(true)),
                _ => Err(DeliveryError::permanent("unexpected_test_method")),
            };
        }
        let (Some(token), Some(client)) = (&self.token, &self.client) else {
            return Err(DeliveryError::permanent("telegram_token_not_configured"));
        };
        let blocked: i64 = sqlx::query_scalar(
            "SELECT delivery_not_before FROM telegram_notification_settings WHERE id=1",
        )
        .fetch_one(database)
        .await
        .map_err(|_| DeliveryError::retry())?;
        if blocked > now() {
            return Err(DeliveryError {
                code: "telegram_rate_limited",
                retry_after: blocked.saturating_sub(now()),
                permanent: false,
            });
        }
        let url = Zeroizing::new(format!(
            "https://api.telegram.org/bot{}/{method}",
            token.as_str()
        ));
        let mut response = client
            .post(url.as_str())
            .json(&body)
            .send()
            .await
            .map_err(|_| DeliveryError::retry())?;
        let status = response.status();
        if response
            .content_length()
            .is_some_and(|size| size > MAX_REPLY_BYTES as u64)
        {
            return Err(DeliveryError::retry());
        }
        let mut bytes = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.map_err(|_| DeliveryError::retry())? {
            if bytes.len().saturating_add(chunk.len()) > MAX_REPLY_BYTES {
                return Err(DeliveryError::retry());
            }
            bytes.extend_from_slice(&chunk);
        }
        let result = parse_reply(status, &bytes);
        if let Err(error) = &result
            && error.code == "telegram_rate_limited"
        {
            sqlx::query("UPDATE telegram_notification_settings SET delivery_not_before=max(delivery_not_before,?) WHERE id=1").bind(now().saturating_add(error.retry_after)).execute(database).await.map_err(|_|DeliveryError::retry())?;
        }
        result
    }

    async fn identity(&self, database: &SqlitePool) -> Result<String, DeliveryError> {
        let identity = self.call(database, "getMe", serde_json::json!({})).await?;
        let username = identity
            .get("username")
            .and_then(|v| v.as_str())
            .filter(|s| valid_bot_username(s))
            .filter(|_| identity.get("is_bot").and_then(|v| v.as_bool()) == Some(true))
            .ok_or_else(|| DeliveryError::permanent("telegram_bot_identity_invalid"))?;
        *self.bot_username.lock().await = Some(username.to_owned());
        *self.bot_id.lock().await = Some(
            identity
                .get("id")
                .and_then(|v| v.as_i64())
                .filter(|id| *id > 0)
                .ok_or_else(|| DeliveryError::permanent("telegram_bot_identity_invalid"))?,
        );
        Ok(username.to_owned())
    }

    async fn send(
        &self,
        database: &SqlitePool,
        chat_id: &str,
        body: &str,
    ) -> Result<(), DeliveryError> {
        if !valid_chat_id(chat_id) {
            return Err(DeliveryError::permanent("telegram_recipient_invalid"));
        }
        let chat = self
            .call(database, "getChat", serde_json::json!({"chat_id":chat_id}))
            .await?;
        if chat.get("type").and_then(|v| v.as_str()) != Some("private")
            || chat
                .get("id")
                .and_then(|v| v.as_i64())
                .map(|id| id.to_string())
                .as_deref()
                != Some(chat_id)
        {
            return Err(DeliveryError::permanent("telegram_recipient_invalid"));
        }
        self.call(database,"sendMessage", serde_json::json!({"chat_id":chat_id,"text":format!("{BRAND}\n\n{body}"),"protect_content":true,"link_preview_options":{"is_disabled":true}})).await?;
        Ok(())
    }

    async fn document(
        &self,
        database: &SqlitePool,
        chat_id: i64,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), DeliveryError> {
        if chat_id <= 0
            || bytes.len() > 1024 * 1024
            || !matches!(name, "portal-history.csv" | "portal-result.json")
        {
            return Err(DeliveryError::permanent("telegram_document_invalid"));
        }
        #[cfg(test)]
        if let Some(io) = self.test_io.lock().await.as_mut() {
            io.calls.push(("sendDocument",serde_json::json!({"chat_id":chat_id,"name":name,"protect_content":true,"content":String::from_utf8_lossy(bytes)})));
            return Ok(());
        }
        let (Some(token), Some(client)) = (&self.token, &self.client) else {
            return Err(DeliveryError::permanent("telegram_token_not_configured"));
        };
        let blocked: i64 = sqlx::query_scalar(
            "SELECT delivery_not_before FROM telegram_notification_settings WHERE id=1",
        )
        .fetch_one(database)
        .await
        .map_err(|_| DeliveryError::retry())?;
        if blocked > now() {
            return Err(DeliveryError::retry());
        }
        let boundary = uuid::Uuid::new_v4().simple().to_string();
        let mut body = Zeroizing::new(Vec::new());
        for (key, value) in [
            ("chat_id", chat_id.to_string()),
            ("protect_content", "true".to_owned()),
        ] {
            body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{key}\"\r\n\r\n{value}\r\n").as_bytes());
        }
        body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
        body.extend_from_slice(bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let url = Zeroizing::new(format!(
            "https://api.telegram.org/bot{}/sendDocument",
            token.as_str()
        ));
        let mut response = client
            .post(url.as_str())
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(body.to_vec())
            .send()
            .await
            .map_err(|_| DeliveryError::retry())?;
        let status = response.status();
        let mut reply = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.map_err(|_| DeliveryError::retry())? {
            if reply.len().saturating_add(chunk.len()) > MAX_REPLY_BYTES {
                return Err(DeliveryError::retry());
            };
            reply.extend_from_slice(&chunk);
        }
        let result = parse_reply(status, &reply);
        if let Err(error) = &result
            && error.code == "telegram_rate_limited"
        {
            sqlx::query("UPDATE telegram_notification_settings SET delivery_not_before=max(delivery_not_before,?) WHERE id=1").bind(now().saturating_add(error.retry_after)).execute(database).await.map_err(|_|DeliveryError::retry())?;
        }
        result.map(|_| ())
    }
}

#[derive(Debug)]
struct DeliveryError {
    code: &'static str,
    retry_after: i64,
    permanent: bool,
}

impl DeliveryError {
    fn retry() -> Self {
        Self {
            code: "telegram_unavailable",
            retry_after: 60,
            permanent: false,
        }
    }
    fn permanent(code: &'static str) -> Self {
        Self {
            code,
            retry_after: 0,
            permanent: true,
        }
    }
    fn api(self) -> (StatusCode, Json<ApiError>) {
        api_error(
            if self.code == "telegram_rate_limited" {
                StatusCode::TOO_MANY_REQUESTS
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            },
            self.code,
        )
    }
}

fn parse_reply(status: StatusCode, bytes: &[u8]) -> Result<serde_json::Value, DeliveryError> {
    if bytes.len() > MAX_REPLY_BYTES {
        return Err(DeliveryError::retry());
    }
    let reply: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| DeliveryError::retry())?;
    if status.is_success() && reply.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        return reply
            .get("result")
            .cloned()
            .ok_or_else(DeliveryError::retry);
    }
    let code = reply
        .get("error_code")
        .and_then(|v| v.as_i64())
        .unwrap_or(i64::from(status.as_u16()));
    if status == StatusCode::TOO_MANY_REQUESTS || code == 429 {
        return Err(DeliveryError {
            code: "telegram_rate_limited",
            retry_after: reply
                .pointer("/parameters/retry_after")
                .and_then(|v| v.as_i64())
                .unwrap_or(60)
                .clamp(1, 86400),
            permanent: false,
        });
    }
    if matches!(code, 400 | 401 | 403 | 404 | 409)
        || matches!(status.as_u16(), 400 | 401 | 403 | 404 | 409)
    {
        return Err(DeliveryError::permanent("telegram_delivery_rejected"));
    }
    Err(DeliveryError::retry())
}

fn read_token(path: &std::path::Path) -> Result<Zeroizing<String>, ()> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(|_| ())?;
    let metadata = file.metadata().map_err(|_| ())?;
    if !metadata.is_file() || metadata.len() > 1024 {
        return Err(());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(1025).read_to_end(&mut bytes).map_err(|_| ())?;
    if bytes.len() > 1024 {
        return Err(());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| ())?.trim();
    valid_token(text)
        .then(|| Zeroizing::new(text.to_owned()))
        .ok_or(())
}

fn valid_token(token: &str) -> bool {
    let Some((id, secret)) = token.split_once(':') else {
        return false;
    };
    (1..=20).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_digit())
        && (20..=180).contains(&secret.len())
        && secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
fn valid_chat_id(id: &str) -> bool {
    id.parse::<i64>()
        .is_ok_and(|n| n > 0 && n.to_string() == id)
}
fn valid_bot_username(name: &str) -> bool {
    (5..=32).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && name.to_ascii_lowercase().ends_with("bot")
}
fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
fn unavailable() -> (StatusCode, Json<ApiError>) {
    api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "telegram_settings_unavailable",
    )
}

#[derive(Clone, FromRow)]
struct Settings {
    enabled: bool,
    chat_id: Option<String>,
    recipient_username: Option<String>,
    router_alerts: bool,
    storage_alerts: bool,
    certificate_alerts: bool,
    account_expiry_alerts: bool,
    storage_min_mib: i64,
    certificate_days: i64,
    account_expiry_days: i64,
    cooldown_minutes: i64,
    generation: i64,
    test_not_before: i64,
    delivery_not_before: i64,
    last_delivery_at: Option<i64>,
    last_delivery_status: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsRequest {
    revision: i64,
    enabled: bool,
    router_alerts: bool,
    storage_alerts: bool,
    certificate_alerts: bool,
    account_expiry_alerts: bool,
    storage_min_mib: i64,
    certificate_days: i64,
    account_expiry_days: i64,
    cooldown_minutes: i64,
    recipient_pairing_id: Option<String>,
}

#[derive(Serialize)]
struct SettingsResponse {
    revision: i64,
    enabled: bool,
    token_configured: bool,
    bot_username: Option<String>,
    chat_id: Option<String>,
    recipient_username: Option<String>,
    router_alerts: bool,
    storage_alerts: bool,
    certificate_alerts: bool,
    account_expiry_alerts: bool,
    storage_min_mib: i64,
    certificate_days: i64,
    account_expiry_days: i64,
    cooldown_minutes: i64,
    last_delivery_at: Option<i64>,
    last_delivery_status: Option<String>,
    pending_count: i64,
}

async fn load(database: &SqlitePool) -> Result<Settings, sqlx::Error> {
    sqlx::query_as("SELECT enabled,chat_id,recipient_username,router_alerts,storage_alerts,certificate_alerts,account_expiry_alerts,storage_min_mib,certificate_days,account_expiry_days,cooldown_minutes,generation,test_not_before,delivery_not_before,last_delivery_at,last_delivery_status FROM telegram_notification_settings WHERE id=1")
        .fetch_one(database).await
}

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/notifications/telegram", get(settings).put(update))
        .route("/api/notifications/telegram/pair", post(pair))
        .route("/api/notifications/telegram/pair/check", post(pair_check))
        .route("/api/notifications/telegram/test", post(test_message))
}

async fn response(state: &AppState) -> ApiResult<Json<SettingsResponse>> {
    let settings = load(&state.database).await.map_err(|_| unavailable())?;
    let pending_count = sqlx::query_scalar("SELECT count(*) FROM telegram_notification_outbox")
        .fetch_one(&state.database)
        .await
        .map_err(|_| unavailable())?;
    Ok(Json(SettingsResponse {
        revision: settings.generation,
        enabled: settings.enabled,
        token_configured: state.telegram.configured(),
        bot_username: state.telegram.bot_username.lock().await.clone(),
        chat_id: settings.chat_id,
        recipient_username: settings.recipient_username,
        router_alerts: settings.router_alerts,
        storage_alerts: settings.storage_alerts,
        certificate_alerts: settings.certificate_alerts,
        account_expiry_alerts: settings.account_expiry_alerts,
        storage_min_mib: settings.storage_min_mib,
        certificate_days: settings.certificate_days,
        account_expiry_days: settings.account_expiry_days,
        cooldown_minutes: settings.cooldown_minutes,
        last_delivery_at: settings.last_delivery_at,
        last_delivery_status: settings.last_delivery_status,
        pending_count,
    }))
}
async fn settings(
    State(state): State<AppState>,
    session: Session,
) -> ApiResult<Json<SettingsResponse>> {
    require_owner(&session).await?;
    response(&state).await
}

async fn mutation(session: &Session, headers: &HeaderMap) -> ApiResult<()> {
    owner_security::recent(session).await?;
    validate_csrf(session, headers).await
}
async fn binding(session: &Session) -> ApiResult<String> {
    session
        .get::<String>(SESSION_CSRF)
        .await
        .map_err(|_| unavailable())?
        .map(|csrf| credential_stamp(&csrf))
        .ok_or_else(|| api_error(StatusCode::FORBIDDEN, "csrf_token_invalid"))
}

fn validate_settings(request: &SettingsRequest) -> ApiResult<()> {
    if !(64..=4096).contains(&request.storage_min_mib)
        || !(1..=90).contains(&request.certificate_days)
        || !(1..=30).contains(&request.account_expiry_days)
        || !(15..=1440).contains(&request.cooldown_minutes)
    {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "telegram_settings_invalid",
        ));
    }
    Ok(())
}

async fn update(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Json(request): Json<SettingsRequest>,
) -> ApiResult<Json<SettingsResponse>> {
    mutation(&session, &headers).await?;
    validate_settings(&request)?;
    let _operation = state.telegram.operation.lock().await;
    owner_security::recent(&session).await?;
    let previous = load(&state.database).await.map_err(|_| unavailable())?;
    if request.revision != previous.generation {
        return Err(api_error(StatusCode::CONFLICT, "telegram_settings_changed"));
    }
    let recipient = if let Some(id) = &request.recipient_pairing_id {
        let binding = binding(&session).await?;
        let pairing = state.telegram.pairing.lock().await;
        let challenge = pairing
            .as_ref()
            .filter(|p| {
                p.id == *id
                    && p.binding == binding
                    && p.expires_at >= now()
                    && p.generation == previous.generation
            })
            .ok_or_else(|| api_error(StatusCode::CONFLICT, "telegram_pairing_expired"))?;
        Some(
            challenge
                .recipient
                .clone()
                .ok_or_else(|| api_error(StatusCode::CONFLICT, "telegram_pairing_waiting"))?,
        )
    } else {
        None
    };
    let chat_id = recipient
        .as_ref()
        .map(|r| r.chat_id.clone())
        .or(previous.chat_id);
    let username = recipient
        .as_ref()
        .map(|r| r.username.clone())
        .unwrap_or(previous.recipient_username);
    if request.enabled && (!state.telegram.configured() || chat_id.is_none()) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "telegram_setup_required",
        ));
    }
    let mut tx = state.database.begin().await.map_err(|_| unavailable())?;
    sqlx::query("UPDATE telegram_notification_settings SET enabled=?,chat_id=?,recipient_username=?,router_alerts=?,storage_alerts=?,certificate_alerts=?,account_expiry_alerts=?,storage_min_mib=?,certificate_days=?,account_expiry_days=?,cooldown_minutes=?,generation=generation+1 WHERE id=1")
        .bind(request.enabled).bind(chat_id).bind(username).bind(request.router_alerts).bind(request.storage_alerts).bind(request.certificate_alerts).bind(request.account_expiry_alerts).bind(request.storage_min_mib).bind(request.certificate_days).bind(request.account_expiry_days).bind(request.cooldown_minutes).execute(&mut *tx).await.map_err(|_| unavailable())?;
    sqlx::query("DELETE FROM telegram_notification_outbox")
        .execute(&mut *tx)
        .await
        .map_err(|_| unavailable())?;
    sqlx::query("DELETE FROM telegram_alert_state")
        .execute(&mut *tx)
        .await
        .map_err(|_| unavailable())?;
    tx.commit().await.map_err(|_| unavailable())?;
    *state.telegram.pairing.lock().await = None;
    record_session_audit(
        &state.database,
        &session,
        "configure_telegram",
        None,
        "success",
        None,
    )
    .await?;
    response(&state).await
}

#[derive(Serialize)]
struct PairResponse {
    pairing_id: String,
    start_url: String,
    expires_at: i64,
    bot_username: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairRequest {
    pairing_id: String,
}
#[derive(Serialize)]
struct PairCheckResponse {
    status: &'static str,
    chat_id: Option<String>,
    recipient_username: Option<String>,
}

async fn pair(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
) -> ApiResult<Json<PairResponse>> {
    mutation(&session, &headers).await?;
    let _operation = state.telegram.operation.lock().await;
    owner_security::recent(&session).await?;
    let at = now();
    let pair_not_before: i64 =
        sqlx::query_scalar("SELECT pair_not_before FROM telegram_notification_settings WHERE id=1")
            .fetch_one(&state.database)
            .await
            .map_err(|_| unavailable())?;
    if pair_not_before > at {
        return Err(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "telegram_pairing_rate_limited",
        ));
    }
    sqlx::query("UPDATE telegram_notification_settings SET pair_not_before=? WHERE id=1")
        .bind(at + 30)
        .execute(&state.database)
        .await
        .map_err(|_| unavailable())?;
    if state
        .telegram
        .pairing
        .lock()
        .await
        .as_ref()
        .is_some_and(|p| p.created_at > at - 30)
    {
        return Err(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "telegram_pairing_rate_limited",
        ));
    }
    let username = state
        .telegram
        .identity(&state.database)
        .await
        .map_err(DeliveryError::api)?;
    let webhook = state
        .telegram
        .call(&state.database, "getWebhookInfo", serde_json::json!({}))
        .await
        .map_err(DeliveryError::api)?;
    if webhook
        .get("url")
        .and_then(|v| v.as_str())
        .is_none_or(|url| !url.is_empty())
    {
        return Err(api_error(StatusCode::CONFLICT, "telegram_webhook_in_use"));
    }
    // The central consumer initializes once; pairing must never drain or race
    // the management stream. A current challenge is matched by the worker.
    initialize_cursor(&state)
        .await
        .map_err(DeliveryError::api)?;
    let offset: i64 =
        sqlx::query_scalar("SELECT next_offset FROM telegram_update_cursor WHERE id=1")
            .fetch_one(&state.database)
            .await
            .map_err(|_| unavailable())?;
    let id = uuid::Uuid::new_v4().simple().to_string();
    let code = uuid::Uuid::new_v4().simple().to_string();
    let expires_at = now() + PAIR_SECONDS;
    let generation = load(&state.database)
        .await
        .map_err(|_| unavailable())?
        .generation;
    *state.telegram.pairing.lock().await = Some(PairChallenge {
        id: id.clone(),
        digest: credential_stamp(&code),
        binding: binding(&session).await?,
        created_at: now(),
        expires_at,
        generation,
        offset,
        recipient: None,
        next_check_at: 0,
    });
    Ok(Json(PairResponse {
        pairing_id: id,
        start_url: format!("https://t.me/{username}?start={code}"),
        expires_at,
        bot_username: username,
    }))
}

fn match_recipient(
    update: &serde_json::Value,
    challenge: &PairChallenge,
    at: i64,
) -> Option<Recipient> {
    let message = update.get("message")?;
    let chat = message.get("chat")?;
    let from = message.get("from")?;
    let id = chat.get("id")?.as_i64()?;
    let date = message.get("date")?.as_i64()?;
    if id <= 0
        || !management::plain_message(message, id)
        || chat.get("type")?.as_str()? != "private"
        || from.get("id")?.as_i64()? != id
        || from.get("is_bot").and_then(|v| v.as_bool()) != Some(false)
        || date < challenge.created_at - 5
        || date > at + 30
    {
        return None;
    }
    let code = message.get("text")?.as_str()?.strip_prefix("/start ")?;
    let digest = credential_stamp(code);
    if digest
        .as_bytes()
        .ct_eq(challenge.digest.as_bytes())
        .unwrap_u8()
        != 1
    {
        return None;
    }
    let username = from
        .get("username")
        .and_then(|v| v.as_str())
        .filter(|name| {
            (1..=32).contains(&name.len())
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
        .map(str::to_owned);
    Some(Recipient {
        chat_id: id.to_string(),
        username,
    })
}

async fn pair_check(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Json(request): Json<PairRequest>,
) -> ApiResult<Json<PairCheckResponse>> {
    mutation(&session, &headers).await?;
    let _operation = state.telegram.operation.lock().await;
    owner_security::recent(&session).await?;
    let binding = binding(&session).await?;
    let generation = load(&state.database)
        .await
        .map_err(|_| unavailable())?
        .generation;
    let mut pairing = state.telegram.pairing.lock().await;
    let challenge = pairing
        .as_mut()
        .filter(|p| {
            p.id == request.pairing_id
                && p.binding == binding
                && p.expires_at >= now()
                && p.generation == generation
        })
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "telegram_pairing_expired"))?;
    // No getUpdates here: the sole background poller updates this RAM state.
    challenge.next_check_at = now() + 2;
    Ok(Json(PairCheckResponse {
        status: if challenge.recipient.is_some() {
            "matched"
        } else {
            "waiting"
        },
        chat_id: challenge.recipient.as_ref().map(|r| r.chat_id.clone()),
        recipient_username: challenge
            .recipient
            .as_ref()
            .and_then(|r| r.username.clone()),
    }))
}

async fn test_message(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
) -> ApiResult<StatusCode> {
    mutation(&session, &headers).await?;
    let _operation = state.telegram.operation.lock().await;
    owner_security::recent(&session).await?;
    let settings = load(&state.database).await.map_err(|_| unavailable())?;
    let chat_id = settings
        .chat_id
        .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "telegram_setup_required"))?;
    if settings.test_not_before > now() || settings.delivery_not_before > now() {
        return Err(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "telegram_test_rate_limited",
        ));
    }
    sqlx::query("UPDATE telegram_notification_settings SET test_not_before=? WHERE id=1")
        .bind(now() + 60)
        .execute(&state.database)
        .await
        .map_err(|_| unavailable())?;
    match state
        .telegram
        .send(
            &state.database,
            &chat_id,
            "Telegram notifications are connected. This is a test message from your portal.",
        )
        .await
    {
        Ok(()) => {
            sqlx::query("UPDATE telegram_notification_settings SET last_delivery_at=?,last_delivery_status='sent' WHERE id=1").bind(now()).execute(&state.database).await.map_err(|_|unavailable())?;
            record_session_audit(
                &state.database,
                &session,
                "test_telegram",
                None,
                "success",
                None,
            )
            .await?;
            Ok(StatusCode::NO_CONTENT)
        }
        Err(error) => {
            sqlx::query("UPDATE telegram_notification_settings SET last_delivery_status='failed',delivery_not_before=max(delivery_not_before,?) WHERE id=1").bind(now()+error.retry_after.max(60)).execute(&state.database).await.map_err(|_|unavailable())?;
            let _ = record_session_audit(
                &state.database,
                &session,
                "test_telegram",
                None,
                "failure",
                Some(error.code),
            )
            .await;
            Err(error.api())
        }
    }
}

struct Condition {
    key: &'static str,
    active: bool,
    body: String,
    recovery: Option<&'static str>,
}

async fn observe(state: &AppState, settings: &Settings) -> Result<Vec<Condition>, sqlx::Error> {
    let (router, free, expires) =
        health_diagnostics::notification_observations(state, &state.telegram.diagnostics).await;
    let mut conditions = Vec::new();
    if settings.router_alerts
        && let Some(connected) = router
    {
        conditions.push(Condition{key:"routeros",active:!connected,body:"RouterOS management is unreachable. The portal could not verify router status; existing VPN tunnels may still be working.".into(),recovery:Some("RouterOS management is responding again.")});
    }
    if settings.storage_alerts
        && let Some(free) = free
    {
        conditions.push(Condition{key:"storage",active:free<(settings.storage_min_mib as u64)*1024*1024,body:format!("Portal data storage is low: {} MiB available (warning below {} MiB). No files were removed.",free/(1024*1024),settings.storage_min_mib),recovery:None});
    }
    if settings.certificate_alerts
        && let Some(expires) = expires
    {
        let days = expires.saturating_sub(now()).div_euclid(86400);
        conditions.push(Condition{key:"certificate",active:expires<=now()+settings.certificate_days*86400,body:if expires<=now(){"The configured portal TLS certificate has expired. Check renewal; this is a local certificate-file check.".into()}else{format!("The configured portal TLS certificate expires in {days} days. Check renewal; this is a local certificate-file check.")},recovery:None});
    }
    if settings.account_expiry_alerts {
        let count:i64=sqlx::query_scalar("SELECT count(*) FROM vpn_account WHERE status='active' AND expires_at>? AND expires_at<=?").bind(now()).bind(now()+settings.account_expiry_days*86400).fetch_one(&state.database).await?;
        conditions.push(Condition {
            key: "account_expiry",
            active: count > 0,
            body: format!(
                "{count} VPN account(s) expire within {} days. Review expiry dates in VPN users.",
                settings.account_expiry_days
            ),
            recovery: None,
        });
    }
    Ok(conditions)
}

async fn queue_conditions(
    database: &SqlitePool,
    settings: &Settings,
    conditions: &[Condition],
    at: i64,
) -> Result<(), sqlx::Error> {
    let mut tx = database.begin().await?;
    sqlx::query("DELETE FROM telegram_notification_outbox WHERE created_at<? OR generation<>?")
        .bind(at - 86400)
        .bind(settings.generation)
        .execute(&mut *tx)
        .await?;
    for condition in conditions {
        let previous=sqlx::query_as::<_,(bool,bool,i64)>("SELECT active,last_queued_active,last_queued_at FROM telegram_alert_state WHERE alert_key=?").bind(condition.key).fetch_optional(&mut *tx).await?;
        let changed = previous
            .as_ref()
            .is_some_and(|(active, _, _)| *active != condition.active);
        let due = previous
            .as_ref()
            .is_none_or(|(_, _, last)| at.saturating_sub(*last) >= settings.cooldown_minutes * 60);
        let body = if condition.active && due {
            Some(condition.body.as_str())
        } else if !condition.active && previous.as_ref().is_some_and(|(_, queued, _)| *queued) {
            condition.recovery
        } else {
            None
        };
        // Only a new observation of the opposite state supersedes a queued job.
        // An unchanged healthy sample must preserve a deferred recovery's retry
        // metadata, just as an unchanged failing sample preserves its warning.
        if changed {
            sqlx::query("DELETE FROM telegram_notification_outbox WHERE alert_key=?")
                .bind(condition.key)
                .execute(&mut *tx)
                .await?;
        }
        let (queued_active, last) = if let Some(body) = body {
            let pending: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM telegram_notification_outbox WHERE alert_key=?)",
            )
            .bind(condition.key)
            .fetch_one(&mut *tx)
            .await?;
            if !pending {
                sqlx::query("INSERT INTO telegram_notification_outbox(generation,alert_key,body,created_at,next_attempt_at) VALUES(?,?,?,?,?)").bind(settings.generation).bind(condition.key).bind(body).bind(at).bind(at).execute(&mut *tx).await?;
            }
            (condition.active, at)
        } else {
            previous
                .map(|(_, queued, last)| (queued, last))
                .unwrap_or((false, 0))
        };
        sqlx::query("INSERT INTO telegram_alert_state(alert_key,active,last_queued_active,last_queued_at,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(alert_key) DO UPDATE SET active=excluded.active,last_queued_active=excluded.last_queued_active,last_queued_at=excluded.last_queued_at,updated_at=excluded.updated_at").bind(condition.key).bind(condition.active).bind(queued_active).bind(last).bind(at).execute(&mut *tx).await?;
    }
    sqlx::query("DELETE FROM telegram_notification_outbox WHERE id NOT IN (SELECT id FROM telegram_notification_outbox ORDER BY id DESC LIMIT 100)").execute(&mut *tx).await?;
    tx.commit().await
}

async fn deliver_one(state: &AppState, settings: &Settings, at: i64) -> Result<(), sqlx::Error> {
    if settings.delivery_not_before > at {
        return Ok(());
    }
    let Some(chat) = &settings.chat_id else {
        return Ok(());
    };
    let pending=sqlx::query_as::<_,(i64,String,i64)>("SELECT id,body,attempts FROM telegram_notification_outbox WHERE generation=? AND next_attempt_at<=? ORDER BY id LIMIT 1").bind(settings.generation).bind(at).fetch_optional(&state.database).await?;
    let Some((id, body, attempts)) = pending else {
        return Ok(());
    };
    let result = state.telegram.send(&state.database, chat, &body).await;
    // Telegram may spend seconds receiving/processing the request. Retry delays
    // and delivery timestamps start at completion, not the pre-network sample.
    record_delivery(&state.database, settings, id, attempts, now(), result).await
}

async fn record_delivery(
    database: &SqlitePool,
    settings: &Settings,
    id: i64,
    attempts: i64,
    at: i64,
    result: Result<(), DeliveryError>,
) -> Result<(), sqlx::Error> {
    let mut tx = database.begin().await?;
    match result {
        Ok(()) => {
            sqlx::query("DELETE FROM telegram_notification_outbox WHERE id=?")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("UPDATE telegram_notification_settings SET last_delivery_at=?,last_delivery_status='sent' WHERE id=1 AND generation=?").bind(at).bind(settings.generation).execute(&mut *tx).await?;
        }
        Err(error) => {
            let failed = error.permanent || attempts + 1 >= MAX_ATTEMPTS;
            let backoff = (60_i64.saturating_mul(1_i64 << attempts.min(8)))
                .max(error.retry_after)
                .min(86400);
            let existing_pause: i64 = sqlx::query_scalar(
                "SELECT delivery_not_before FROM telegram_notification_settings WHERE id=1",
            )
            .fetch_one(&mut *tx)
            .await?;
            let next_attempt_at = existing_pause.max(at.saturating_add(backoff));
            if failed {
                sqlx::query("DELETE FROM telegram_notification_outbox WHERE id=?")
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            } else {
                sqlx::query("UPDATE telegram_notification_outbox SET attempts=attempts+1,next_attempt_at=? WHERE id=?").bind(next_attempt_at).bind(id).execute(&mut *tx).await?;
            }
            sqlx::query("UPDATE telegram_notification_settings SET last_delivery_status=?,delivery_not_before=max(delivery_not_before,?) WHERE id=1 AND generation=?").bind(if failed{"failed"}else{"retrying"}).bind(next_attempt_at).bind(settings.generation).execute(&mut *tx).await?;
        }
    }
    tx.commit().await
}

pub(super) fn spawn(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut next_notifications = Instant::now();
        loop {
            interval.tick().await;
            if !state.telegram.configured() {
                continue;
            }
            let updates = {
                let _operation = state.telegram.operation.lock().await;
                let wants_updates = state.telegram.manager.is_some()
                    || state
                        .telegram
                        .pairing
                        .lock()
                        .await
                        .as_ref()
                        .is_some_and(|p| p.expires_at >= now() && p.recipient.is_none());
                if wants_updates {
                    poll_updates(&state).await.unwrap_or_default()
                } else {
                    Vec::new()
                }
            };
            // Management may call the Telegram settings API, which takes the
            // operation lock. Never retain the poll lock across API dispatch.
            if let Some(manager) = &state.telegram.manager {
                manager.expire().await;
                let bot_id = *state.telegram.bot_id.lock().await;
                if let Some(bot_id) = bot_id {
                    for update in &updates {
                        manager.handle(&state, update, bot_id).await;
                    }
                }
            }
            if Instant::now() >= next_notifications {
                next_notifications = Instant::now() + Duration::from_secs(60);
                let _operation = state.telegram.operation.lock().await;
                if let Ok(settings) = load(&state.database).await
                    && settings.enabled
                    && settings.chat_id.is_some()
                    && let Ok(conditions) = observe(&state, &settings).await
                    && queue_conditions(&state.database, &settings, &conditions, now())
                        .await
                        .is_ok()
                {
                    let _ = deliver_one(&state, &settings, now()).await;
                }
            }
        }
    })
}

#[derive(FromRow)]
struct UpdateCursor {
    next_offset: i64,
    initialized: bool,
    bot_id: i64,
    last_update_at: i64,
}
async fn initialize_cursor(state: &AppState) -> Result<(), DeliveryError> {
    if state.telegram.bot_id.lock().await.is_none() {
        state.telegram.identity(&state.database).await?;
    }
    let bot_id = state
        .telegram
        .bot_id
        .lock()
        .await
        .ok_or_else(DeliveryError::retry)?;
    let cursor:UpdateCursor=sqlx::query_as("SELECT next_offset,initialized,bot_id,last_update_at FROM telegram_update_cursor WHERE id=1").fetch_one(&state.database).await.map_err(|_|DeliveryError::retry())?;
    if cursor.initialized && cursor.bot_id == bot_id && cursor.last_update_at > now() - 7 * 86400 {
        return Ok(());
    }
    // On first enable, bot replacement, or a week without updates, discard the
    // old backlog and establish a fresh high-water mark. No command is run.
    let updates=state.telegram.call(&state.database,"getUpdates",serde_json::json!({"offset":-1,"limit":1,"timeout":0,"allowed_updates":["message","callback_query"]})).await?;
    let rows = updates
        .as_array()
        .filter(|r| r.len() <= 1)
        .ok_or_else(DeliveryError::retry)?;
    let offset = if let Some(row) = rows.last() {
        row.get("update_id")
            .and_then(|v| v.as_i64())
            .filter(|id| *id >= 0 && *id < i64::MAX)
            .ok_or_else(DeliveryError::retry)?
            + 1
    } else {
        0
    };
    sqlx::query("UPDATE telegram_update_cursor SET next_offset=?,initialized=1,bot_id=?,last_update_at=? WHERE id=1").bind(offset).bind(bot_id).bind(now()).execute(&state.database).await.map_err(|_|DeliveryError::retry())?;
    Ok(())
}
async fn checkpoint_update(
    database: &SqlitePool,
    bot_id: i64,
    id: i64,
    at: i64,
) -> Result<bool, sqlx::Error> {
    if !(0..i64::MAX).contains(&id) {
        return Ok(false);
    }
    Ok(sqlx::query("UPDATE telegram_update_cursor SET next_offset=?,last_update_at=? WHERE id=1 AND initialized=1 AND bot_id=? AND next_offset<=?").bind(id+1).bind(at).bind(bot_id).bind(id).execute(database).await?.rows_affected()==1)
}
async fn poll_updates(state: &AppState) -> Result<Vec<serde_json::Value>, DeliveryError> {
    initialize_cursor(state).await?;
    let bot_id = state
        .telegram
        .bot_id
        .lock()
        .await
        .ok_or_else(DeliveryError::retry)?;
    let cursor:UpdateCursor=sqlx::query_as("SELECT next_offset,initialized,bot_id,last_update_at FROM telegram_update_cursor WHERE id=1").fetch_one(&state.database).await.map_err(|_|DeliveryError::retry())?;
    let updates=state.telegram.call(&state.database,"getUpdates",serde_json::json!({"offset":cursor.next_offset,"limit":20,"timeout":0,"allowed_updates":["message","callback_query"]})).await?;
    let rows = updates
        .as_array()
        .filter(|r| r.len() <= 20)
        .ok_or_else(DeliveryError::retry)?;
    let mut accepted = Vec::new();
    for update in rows {
        let id = update
            .get("update_id")
            .and_then(|v| v.as_i64())
            .ok_or_else(DeliveryError::retry)?;
        if !checkpoint_update(&state.database, bot_id, id, now())
            .await
            .map_err(|_| DeliveryError::retry())?
        {
            continue;
        }
        // Checkpoint precedes pairing, API operations, replies and callback ACKs.
        let mut pairing = state.telegram.pairing.lock().await;
        if let Some(challenge) = pairing.as_mut()
            && challenge.recipient.is_none()
            && challenge.expires_at >= now()
            && id >= challenge.offset
            && let Some(recipient) = match_recipient(update, challenge, now())
        {
            challenge.recipient = Some(recipient);
        }
        accepted.push(update.clone());
    }
    Ok(accepted)
}

#[cfg(test)]
#[path = "telegram_notifications_tests.rs"]
mod tests;
