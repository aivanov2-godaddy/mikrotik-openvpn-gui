//! Private, numeric-ID allowlisted management through the real scoped v1 API.
//! No browser session, RouterOS shortcut or persistent command queue exists.
use super::*;
use axum::http::Request;
use tower::ServiceExt;

const FLOW_SECONDS: i64 = 300;
const MAX_CONTROLS: usize = 96;
const MAX_API_REPLY: usize = 1024 * 1024;
const MAX_CACHED_EXPORT: usize = 12 * 1024;

#[path = "telegram_management_format.rs"]
mod display;
type Value = serde_json::Value;

pub(super) struct Manager {
    owner: i64,
    token: Zeroizing<String>,
    controls: Mutex<HashMap<String, Control>>,
    prompt: Mutex<Option<Prompt>>,
    admission: Mutex<(i64, u32)>,
    create_flow: Mutex<Option<CreateFlow>>,
    outgoing: Mutex<Option<Instant>>,
    last_limit_notice: Mutex<i64>,
}
struct Control {
    message_id: i64,
    expires: i64,
    action: Action,
}
enum Action {
    Home,
    Category(usize),
    UserTools(bool),
    Operation(usize),
    ReadReport(ReadReport),
    PickAccount {
        operation: usize,
        after: Option<String>,
    },
    ReadAccount {
        operation: usize,
        username: String,
    },
    Confirm(Prepared),
    FullData {
        operation: usize,
        material: Zeroizing<Vec<u8>>,
    },
    Cancel,
}
enum CreateStep {
    Username,
    Email,
    Password,
}
struct CreateFlow {
    step: CreateStep,
    expires: i64,
    username: Option<String>,
    email: Option<String>,
}
struct Prompt {
    message_id: i64,
    expires: i64,
    operation: usize,
}
struct Prepared {
    operation: usize,
    path: String,
    body: Option<Zeroizing<String>>,
    account_id: Option<String>,
    idempotency: Option<String>,
}
struct ApiReply {
    status: StatusCode,
    bytes: Zeroizing<Vec<u8>>,
}
struct Operation {
    category: usize,
    label: &'static str,
    method: &'static str,
    path: &'static str,
    scope: &'static str,
    example: &'static str,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReadReport {
    operation: usize,
    days: Option<u16>,
    before: Option<i64>,
}
impl ReadReport {
    fn new(operation: usize) -> Result<Self, ()> {
        let report = Self {
            operation,
            days: match operation {
                24 => Some(30),
                25 => Some(7),
                _ => None,
            },
            before: None,
        };
        report.validate()?;
        Ok(report)
    }
    fn validate(&self) -> Result<(), ()> {
        if !matches!(
            self.operation,
            0 | 1 | 13 | 17 | 21 | 24 | 25 | 26 | 27 | 28 | 29 | 32
        ) || OPERATIONS
            .get(self.operation)
            .is_none_or(|op| op.method != "GET" || op.path.contains('{'))
        {
            return Err(());
        }
        if matches!(self.operation, 24 | 25) {
            if !(matches!(self.days, Some(7 | 30))
                || (self.operation == 25 && self.days == Some(1)))
            {
                return Err(());
            }
        } else if self.days.is_some() {
            return Err(());
        }
        if self
            .before
            .is_some_and(|id| id <= 0 || !matches!(self.operation, 25 | 26))
        {
            return Err(());
        }
        Ok(())
    }
    fn period(self, days: u16) -> Result<Self, ()> {
        let report = Self {
            days: Some(days),
            before: None,
            ..self
        };
        report.validate()?;
        Ok(report)
    }
    fn older(self, before: i64) -> Result<Self, ()> {
        let report = Self {
            before: Some(before),
            ..self
        };
        report.validate()?;
        Ok(report)
    }
    fn form(self) -> Result<Value, ()> {
        self.validate()?;
        let op = &OPERATIONS[self.operation];
        // These are catalog-owned read examples, never user-supplied JSON.
        let mut form: Value = if op.example.is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str(op.example).map_err(|_| ())?
        };
        if !form
            .as_object()
            .is_some_and(|m| m.keys().all(|key| key == "query"))
        {
            return Err(());
        }
        if let Some(days) = self.days {
            form["query"]["days"] = serde_json::json!(days)
        }
        if let Some(before) = self.before {
            form["query"]["before"] = serde_json::json!(before)
        }
        Ok(form)
    }
}
fn validate_account_read(operation: usize, username: Option<&str>) -> Result<(), ()> {
    if !matches!(operation, 10 | 22)
        || OPERATIONS
            .get(operation)
            .is_none_or(|op| op.method != "GET")
        || username.is_some_and(|s| !valid_vpn_username(s) || !valid_segment(s))
    {
        return Err(());
    }
    Ok(())
}
fn account_page(
    operation: usize,
    after: Option<&str>,
    value: &Value,
) -> Result<(Vec<String>, Option<String>), ()> {
    validate_account_read(operation, None)?;
    if after.is_some_and(|s| !valid_vpn_username(s)) {
        return Err(());
    }
    // Both real API endpoints return a { users: [...] } object.
    let rows = value.get("users").and_then(Value::as_array).ok_or(())?;
    if operation == 22 && rows.len() > 8 {
        return Err(());
    }
    let mut names: Vec<String> = rows
        .iter()
        .filter(|row| {
            if operation == 10 {
                row.get("managed_by_portal").and_then(Value::as_bool) == Some(true)
            } else {
                row.get("account_id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| !id.is_empty())
            }
        })
        .filter_map(|row| row.get("username").and_then(Value::as_str))
        .filter(|username| valid_vpn_username(username) && valid_segment(username))
        .filter(|username| operation != 10 || after.is_none_or(|cursor| *username > cursor))
        .map(str::to_owned)
        .collect();
    names.sort();
    names.dedup();
    let next = if operation == 10 {
        (names.len() > 8).then(|| names[7].clone())
    } else {
        value
            .get("next_after")
            .and_then(Value::as_str)
            .filter(|username| {
                valid_vpn_username(username)
                    && after.is_none_or(|cursor| {
                        username.to_ascii_lowercase() > cursor.to_ascii_lowercase()
                    })
            })
            .map(str::to_owned)
    };
    names.truncate(8);
    Ok((names, next))
}
fn report_buttons(report: ReadReport, value: &Value) -> Result<Vec<(&'static str, Action)>, ()> {
    report.validate()?;
    let mut buttons = Vec::new();
    if report.days.is_some() {
        for (days, label, selected) in [
            (1, "1 day", "✓ 1 day"),
            (7, "7 days", "✓ 7 days"),
            (30, "30 days", "✓ 30 days"),
        ] {
            if report.operation == 24 && days == 1 {
                continue;
            }
            buttons.push((
                if report.days == Some(days) {
                    selected
                } else {
                    label
                },
                Action::ReadReport(report.period(days)?),
            ))
        }
    }
    if matches!(report.operation, 25 | 26)
        && let Some(before) = value
            .get("next_before")
            .and_then(Value::as_i64)
            .filter(|id| *id > 0)
    {
        buttons.push((
            if report.operation == 26 {
                "Older events →"
            } else {
                "Older observations →"
            },
            Action::ReadReport(report.older(before)?),
        ))
    }
    Ok(buttons)
}
const CATEGORIES: &[&str] = &[
    "👥 VPN users",
    "💻 Devices",
    "🛡 Access policies",
    "🗂 Groups & notes",
    "📊 Usage & sessions",
    "🕒 History & export",
    "🩺 Diagnostics",
    "⚙️ Server setup",
    "🔔 Telegram alerts",
];
// Form envelopes accept only args, query and body. Routes and methods are
// selected by this catalog, never by Telegram callback data or a submitted URL.
const OPERATIONS: &[Operation] = &[
    Operation {
        category: 0,
        label: "🖥 Router overview",
        method: "GET",
        path: "/routeros/inventory",
        scope: "users:read",
        example: "",
    },
    Operation {
        category: 0,
        label: "👥 View users",
        method: "GET",
        path: "/vpn-users",
        scope: "users:read",
        example: "",
    },
    Operation {
        category: 0,
        label: "➕ Add user",
        method: "POST",
        path: "/vpn-users",
        scope: "users:write",
        example: r#"{"body":{"username":"new-user","email":"user@example.test","password":"PRIVATE_NEW_PASSWORD","password_confirmation":"PRIVATE_NEW_PASSWORD"}}"#,
    },
    Operation {
        category: 0,
        label: "Bulk preview (no apply)",
        method: "POST",
        path: "/vpn-users/bulk/preview",
        scope: "users:write",
        example: r#"{"body":{"action":"suspend","rows":[{"username":"user"}]}}"#,
    },
    Operation {
        category: 0,
        label: "Change profile",
        method: "PATCH",
        path: "/vpn-users/{username}",
        scope: "users:write",
        example: r#"{"args":{"username":"user"},"body":{"profile":"reviewed-profile"}}"#,
    },
    Operation {
        category: 0,
        label: "Delete user",
        method: "DELETE",
        path: "/vpn-users/{username}",
        scope: "users:write",
        example: r#"{"args":{"username":"user"}}"#,
    },
    Operation {
        category: 0,
        label: "Disconnect user",
        method: "POST",
        path: "/vpn-users/{username}/disconnect",
        scope: "users:write",
        example: r#"{"args":{"username":"user"}}"#,
    },
    Operation {
        category: 0,
        label: "Suspend / activate",
        method: "PATCH",
        path: "/vpn-users/{username}/state",
        scope: "users:write",
        example: r#"{"args":{"username":"user"},"body":{"enabled":false,"disconnect_sessions":true}}"#,
    },
    Operation {
        category: 0,
        label: "Set / clear expiry",
        method: "PATCH",
        path: "/vpn-users/{username}/expiry",
        scope: "users:write",
        example: r#"{"args":{"username":"user"},"body":{"expires_at":null}}"#,
    },
    Operation {
        category: 0,
        label: "Change password",
        method: "PUT",
        path: "/vpn-users/{username}/password",
        scope: "users:password",
        example: r#"{"args":{"username":"user"},"body":{"password":"PRIVATE_NEW_PASSWORD","password_confirmation":"PRIVATE_NEW_PASSWORD","disconnect_sessions":true}}"#,
    },
    Operation {
        category: 1,
        label: "List devices",
        method: "GET",
        path: "/vpn-users/{username}/devices",
        scope: "devices:read",
        example: r#"{"args":{"username":"user"}}"#,
    },
    Operation {
        category: 1,
        label: "Issue device",
        method: "POST",
        path: "/vpn-users/{username}/devices",
        scope: "devices:write",
        example: r#"{"args":{"username":"user"},"body":{"device_name":"Work laptop"}}"#,
    },
    Operation {
        category: 1,
        label: "Revoke device",
        method: "DELETE",
        path: "/vpn-users/{username}/devices/{device_id}",
        scope: "devices:write",
        example: r#"{"args":{"username":"user","device_id":"device-id"}}"#,
    },
    Operation {
        category: 2,
        label: "List policies",
        method: "GET",
        path: "/access-policies",
        scope: "policies:read",
        example: "",
    },
    Operation {
        category: 2,
        label: "Create policy",
        method: "POST",
        path: "/access-policies",
        scope: "policies:write",
        example: r#"{"body":{"name":"Staff","base_profile":"base-profile","upload_mbps":100,"download_mbps":100,"session_minutes":null}}"#,
    },
    Operation {
        category: 2,
        label: "Update policy",
        method: "PUT",
        path: "/access-policies/{id}",
        scope: "policies:write",
        example: r#"{"args":{"id":"policy-id"},"body":{"name":"Staff","base_profile":"base-profile","upload_mbps":100,"download_mbps":100,"session_minutes":null}}"#,
    },
    Operation {
        category: 2,
        label: "Delete policy",
        method: "DELETE",
        path: "/access-policies/{id}",
        scope: "policies:write",
        example: r#"{"args":{"id":"policy-id"}}"#,
    },
    Operation {
        category: 3,
        label: "List groups",
        method: "GET",
        path: "/user-groups",
        scope: "groups:read",
        example: "",
    },
    Operation {
        category: 3,
        label: "Create group",
        method: "POST",
        path: "/user-groups",
        scope: "groups:write",
        example: r#"{"body":{"name":"Staff"}}"#,
    },
    Operation {
        category: 3,
        label: "Rename group",
        method: "PUT",
        path: "/user-groups/{id}",
        scope: "groups:write",
        example: r#"{"args":{"id":"group-id"},"body":{"name":"Staff"}}"#,
    },
    Operation {
        category: 3,
        label: "Delete group",
        method: "DELETE",
        path: "/user-groups/{id}",
        scope: "groups:write",
        example: r#"{"args":{"id":"group-id"}}"#,
    },
    Operation {
        category: 3,
        label: "Search notes / accounts",
        method: "GET",
        path: "/vpn-user-metadata",
        scope: "groups:read",
        example: r#"{"query":{"q":"","limit":25}}"#,
    },
    Operation {
        category: 3,
        label: "Read user notes",
        method: "GET",
        path: "/vpn-user-metadata/{username}",
        scope: "groups:read",
        example: r#"{"args":{"username":"user"}}"#,
    },
    Operation {
        category: 3,
        label: "Edit notes / membership",
        method: "PUT",
        path: "/vpn-user-metadata/{username}",
        scope: "groups:write",
        example: r#"{"args":{"username":"user"},"body":{"notes":"Private operational note","group_id":null}}"#,
    },
    Operation {
        category: 4,
        label: "Usage",
        method: "GET",
        path: "/usage",
        scope: "stats:read",
        example: r#"{"query":{"days":30}}"#,
    },
    Operation {
        category: 4,
        label: "Connection history",
        method: "GET",
        path: "/connection-history",
        scope: "stats:read",
        example: r#"{"query":{"days":7,"limit":25}}"#,
    },
    Operation {
        category: 5,
        label: "Audit history",
        method: "GET",
        path: "/audit-history",
        scope: "history:read",
        example: r#"{"query":{"limit":25}}"#,
    },
    Operation {
        category: 5,
        label: "Export history CSV",
        method: "GET",
        path: "/audit-history/export.csv",
        scope: "history:export",
        example: r#"{"query":{}}"#,
    },
    Operation {
        category: 6,
        label: "Health diagnostics",
        method: "GET",
        path: "/health-diagnostics",
        scope: "health:read",
        example: "",
    },
    Operation {
        category: 7,
        label: "Review server setup",
        method: "GET",
        path: "/routeros/openvpn/setup",
        scope: "router:setup:read",
        example: "",
    },
    Operation {
        category: 7,
        label: "Preview server setup",
        method: "POST",
        path: "/routeros/openvpn/setup",
        scope: "router:setup:read",
        example: "",
    },
    Operation {
        category: 7,
        label: "Apply reviewed setup",
        method: "POST",
        path: "/routeros/openvpn/setup/apply",
        scope: "router:setup:write",
        example: r#"{"body":{"plan_id":"COPY_REVIEWED_PLAN_ID"}}"#,
    },
    Operation {
        category: 8,
        label: "Read notification rules",
        method: "GET",
        path: "/notifications/telegram",
        scope: "telegram:read",
        example: "",
    },
    Operation {
        category: 8,
        label: "Edit notification rules",
        method: "PUT",
        path: "/notifications/telegram",
        scope: "telegram:write",
        example: r#"{"body":{"enabled":true,"router_alerts":true,"storage_alerts":true,"certificate_alerts":true,"account_expiry_alerts":true,"storage_min_mib":128,"certificate_days":14,"account_expiry_days":7,"cooldown_minutes":60}}"#,
    },
    Operation {
        category: 8,
        label: "Send explicit notification test",
        method: "POST",
        path: "/notifications/telegram/test",
        scope: "telegram:test",
        example: "",
    },
];

impl Manager {
    pub(super) fn from_env() -> Option<Self> {
        let owner = optional_env("TELEGRAM_MANAGEMENT_USER_ID").and_then(|id| positive_id(&id))?;
        let path = optional_env("TELEGRAM_MANAGEMENT_TOKEN_FILE")?;
        let token = read_api_token(std::path::Path::new(&path)).ok()?;
        Some(Self::new(owner, token))
    }
    fn new(owner: i64, token: Zeroizing<String>) -> Self {
        Self {
            owner,
            token,
            controls: Mutex::new(HashMap::new()),
            prompt: Mutex::new(None),
            admission: Mutex::new((0, 0)),
            create_flow: Mutex::new(None),
            outgoing: Mutex::new(None),
            last_limit_notice: Mutex::new(0),
        }
    }
    pub(super) async fn expire(&self) {
        self.controls
            .lock()
            .await
            .retain(|_, control| control.expires >= now());
        let mut prompt = self.prompt.lock().await;
        if prompt.as_ref().is_some_and(|p| p.expires < now()) {
            *prompt = None;
            *self.create_flow.lock().await = None;
        }
    }
    async fn clear_flow(&self) {
        self.controls.lock().await.clear();
        *self.prompt.lock().await = None;
        *self.create_flow.lock().await = None;
    }
    async fn pace(&self) {
        let mut last = self.outgoing.lock().await;
        #[cfg(not(test))]
        if let Some(at) = *last {
            tokio::time::sleep_until((at + Duration::from_secs(1)).into()).await;
        }
        *last = Some(Instant::now());
    }
    async fn plain(&self, state: &AppState, text: &str, markup: Value) -> Result<i64, ()> {
        self.pace().await;
        let reply=state.telegram.call(&state.database,"sendMessage",serde_json::json!({"chat_id":self.owner,"text":format!("{BRAND}\n\n{text}"),"protect_content":true,"link_preview_options":{"is_disabled":true},"reply_markup":markup})).await.map_err(|_|())?;
        reply
            .get("message_id")
            .and_then(Value::as_i64)
            .filter(|id| *id > 0)
            .ok_or(())
    }
    async fn document(&self, state: &AppState, material: &[u8], csv: bool) -> Result<(), ()> {
        self.pace().await;
        state
            .telegram
            .document(
                &state.database,
                self.owner,
                if csv {
                    "portal-history.csv"
                } else {
                    "portal-result.json"
                },
                material,
            )
            .await
            .map_err(|_| ())
    }
    async fn api(
        &self,
        state: &AppState,
        method: &str,
        path: &str,
        body: Option<&str>,
        account: Option<&str>,
        idempotency: Option<&str>,
    ) -> Result<ApiReply, ()> {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/api/v1{path}"))
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", self.token.as_str()),
            );
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        if let Some(id) = account {
            request = request.header("x-vpn-account-id", id);
        }
        if let Some(key) = idempotency {
            request = request.header("idempotency-key", key);
        }
        let request = request
            .body(body.map_or_else(Body::empty, |s| Body::from(s.to_owned())))
            .map_err(|_| ())?;
        let response = management_api::versioned_routes(state.clone())
            .oneshot(request)
            .await
            .map_err(|_| ())?;
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), MAX_API_REPLY)
            .await
            .map_err(|_| ())?;
        Ok(ApiReply {
            status,
            bytes: Zeroizing::new(bytes.to_vec()),
        })
    }
    async fn scopes(&self, state: &AppState) -> Result<Vec<String>, ()> {
        let reply = self.api(state, "GET", "/info", None, None, None).await?;
        if !reply.status.is_success() {
            return Err(());
        }
        serde_json::from_slice::<Value>(&reply.bytes)
            .map_err(|_| ())?
            .pointer("/token/scopes")
            .and_then(Value::as_array)
            .ok_or(())?
            .iter()
            .map(|s| s.as_str().map(str::to_owned).ok_or(()))
            .collect()
    }
    async fn say(
        &self,
        state: &AppState,
        text: &str,
        buttons: Vec<(&str, Action)>,
    ) -> Result<i64, ()> {
        let mut controls = self.controls.lock().await;
        controls.retain(|_, c| c.expires >= now());
        if controls.len() + buttons.len() > MAX_CONTROLS {
            controls.clear();
        }
        let items: Vec<_> = buttons
            .into_iter()
            .map(|(label, action)| (label, uuid::Uuid::new_v4().simple().to_string(), action))
            .collect();
        let keyboard:Vec<_>=items.chunks(2).map(|row|row.iter().map(|(label,nonce,_)|serde_json::json!({"text":label,"callback_data":format!("m:{nonce}")})).collect::<Vec<_>>()).collect();
        let id = self
            .plain(state, text, serde_json::json!({"inline_keyboard":keyboard}))
            .await?;
        for (_, nonce, action) in items {
            controls.insert(
                nonce,
                Control {
                    message_id: id,
                    expires: now() + FLOW_SECONDS,
                    action,
                },
            );
        }
        Ok(id)
    }
    async fn menu(
        &self,
        state: &AppState,
        category: Option<usize>,
        scopes: &[String],
    ) -> Result<(), ()> {
        let mut buttons = Vec::new();
        if let Some(category) = category {
            if category == 0 {
                for index in [1, 2] {
                    if permitted(&OPERATIONS[index], scopes) {
                        buttons.push((OPERATIONS[index].label, Action::Operation(index)))
                    }
                }
                if [4, 5, 6, 7, 8, 9]
                    .iter()
                    .any(|i| permitted(&OPERATIONS[*i], scopes))
                {
                    buttons.push(("✏️ Manage users", Action::UserTools(false)))
                }
                if [0, 3].iter().any(|i| permitted(&OPERATIONS[*i], scopes)) {
                    buttons.push(("🧰 Advanced", Action::UserTools(true)))
                }
            } else {
                for (index, operation) in OPERATIONS.iter().enumerate() {
                    if operation.category == category && permitted(operation, scopes) {
                        buttons.push((operation.label, Action::Operation(index)));
                    }
                }
            }
            buttons.push(("🏠 Menu", Action::Home));
        } else {
            let labels = category_labels(scopes);
            let mut rows: Vec<Vec<Value>> = labels
                .chunks(2)
                .map(|row| {
                    row.iter()
                        .map(|label| serde_json::json!({"text":label}))
                        .collect()
                })
                .collect();
            rows.push(vec![
                serde_json::json!({"text":"🏠 Menu"}),
                serde_json::json!({"text":"❓ Help"}),
            ]);
            self.plain(state,"🛰 Your VPN control center\n\nChoose a category below, or ask:\n• Show users\n• Can you add me a new VPN user?\n• How do I download a profile?\n\nOnly your current API permissions are available. Changes always need Confirm.",serde_json::json!({"keyboard":rows,"resize_keyboard":true,"is_persistent":true,"input_field_placeholder":"Choose a category or ask about the portal"})).await?;
            return Ok(());
        }
        self.say(
            state,
            &format!(
                "{}\n\n{}",
                CATEGORIES[category.ok_or(())?],
                category_description(category.ok_or(())?)
            ),
            buttons,
        )
        .await?;
        Ok(())
    }
    async fn user_tools(
        &self,
        state: &AppState,
        advanced: bool,
        scopes: &[String],
    ) -> Result<(), ()> {
        let indices: &[usize] = if advanced {
            &[0, 3]
        } else {
            &[7, 9, 4, 8, 6, 5]
        };
        let mut buttons: Vec<_> = indices
            .iter()
            .filter(|i| permitted(&OPERATIONS[**i], scopes))
            .map(|i| (OPERATIONS[*i].label, Action::Operation(*i)))
            .collect();
        buttons.extend([("‹ Back", Action::Category(0)), ("🏠 Menu", Action::Home)]);
        self.say(state,if advanced {"🧰 Advanced user tools\n\nRouter overview is read only. Bulk preview validates rows and does not apply them."} else {"✏️ Manage a VPN user\n\nChoose a change, then supply the username. You will review it before anything is sent."},buttons).await?;
        Ok(())
    }
    async fn begin_operation(
        &self,
        state: &AppState,
        index: usize,
        scopes: &[String],
    ) -> Result<(), ()> {
        let op = OPERATIONS.get(index).ok_or(())?;
        if !permitted(op, scopes) {
            return Err(());
        }
        if op.method == "GET" {
            if matches!(index, 10 | 22) {
                return self.pick_account(state, index, None, scopes).await;
            }
            return self
                .read_report(state, ReadReport::new(index)?, scopes)
                .await;
        }
        if index == 2 {
            let flow = CreateFlow {
                step: CreateStep::Username,
                expires: now() + FLOW_SECONDS,
                username: None,
                email: None,
            };
            return self.create_prompt(state, flow).await;
        }
        if op.example.is_empty() {
            let p = self
                .prepare(state, index, serde_json::json!({}), scopes)
                .await?;
            return self.review_or_run(state, p).await;
        }
        let instructions = guide(index).unwrap_or(op.example);
        let id=self.say(state,&format!("✍️ {}\n\nReply to this message within five minutes.\n{}\n\n{}\n\n/cancel discards this form.",op.label,if index==9 {"Passwords travel through Telegram. Input deletion is best effort; the password is never echoed. Use a generated password."} else {"Follow these fields, or use the API JSON envelope shown for advanced forms."},instructions),vec![("✖ Cancel",Action::Cancel),("🏠 Menu",Action::Home)]).await?;
        *self.prompt.lock().await = Some(Prompt {
            message_id: id,
            expires: now() + FLOW_SECONDS,
            operation: index,
        });
        Ok(())
    }
    async fn read_report(
        &self,
        state: &AppState,
        report: ReadReport,
        scopes: &[String],
    ) -> Result<(), ()> {
        report.validate()?;
        if !permitted(&OPERATIONS[report.operation], scopes) {
            return Err(());
        }
        let prepared = self
            .prepare(state, report.operation, report.form()?, scopes)
            .await?;
        let reply = self
            .api(state, "GET", &prepared.path, None, None, None)
            .await?;
        self.present_read(state, prepared, reply, Some(report))
            .await
    }
    async fn pick_account(
        &self,
        state: &AppState,
        operation: usize,
        after: Option<String>,
        scopes: &[String],
    ) -> Result<(), ()> {
        validate_account_read(operation, None)?;
        if after.as_deref().is_some_and(|s| !valid_vpn_username(s))
            || !permitted(&OPERATIONS[operation], scopes)
        {
            return Err(());
        }
        if operation == 10 && !scopes.iter().any(|scope| scope == "users:read") {
            self.say(state,"🔒 Account selection needs another permission\n\nTo choose an account for device information, this API token also needs users:read. Ask the owner to grant that permission. No account was selected.",vec![("‹ Back",Action::Category(1)),("🏠 Menu",Action::Home)]).await?;
            return Ok(());
        }
        let path = if operation == 10 {
            "/vpn-users".to_owned()
        } else {
            let mut query = serde_json::json!({"limit":8});
            if let Some(after) = after.as_deref() {
                query["after"] = serde_json::json!(after)
            }
            self.prepare(state, 21, serde_json::json!({"query":query}), scopes)
                .await?
                .path
        };
        let reply = self.api(state, "GET", &path, None, None, None).await?;
        if !reply.status.is_success() {
            self.say(
                state,
                &display::error(&OPERATIONS[operation], reply.status),
                vec![
                    ("‹ Back", Action::Category(OPERATIONS[operation].category)),
                    ("🏠 Menu", Action::Home),
                ],
            )
            .await?;
            return Ok(());
        }
        let value: Value = serde_json::from_slice(&reply.bytes).map_err(|_| ())?;
        let (names, next) = account_page(operation, after.as_deref(), &value)?;
        let shown = names.len();
        let mut buttons: Vec<(String, Action)> = names
            .into_iter()
            .take(8)
            .map(|username| {
                (
                    format!("👤 {username}"),
                    Action::ReadAccount {
                        operation,
                        username,
                    },
                )
            })
            .collect();
        if let Some(after) = next {
            buttons.push((
                "Next accounts →".into(),
                Action::PickAccount {
                    operation,
                    after: Some(after),
                },
            ))
        }
        buttons.extend([
            (
                "‹ Back".into(),
                Action::Category(OPERATIONS[operation].category),
            ),
            ("🏠 Menu".into(), Action::Home),
        ]);
        let (labels, actions): (Vec<_>, Vec<_>) = buttons.into_iter().unzip();
        self.say(state,&format!("👤 Choose an account\n\n{}\n{}\nNames are refreshed when a page opens. Nothing is selected automatically.",OPERATIONS[operation].label,if shown==0{"No eligible accounts on this page.".to_owned()}else{format!("{shown} account buttons shown. Tap an account to read its information.")}),labels.iter().map(String::as_str).zip(actions).collect()).await?;
        Ok(())
    }
    async fn read_account(
        &self,
        state: &AppState,
        operation: usize,
        username: &str,
        scopes: &[String],
    ) -> Result<(), ()> {
        validate_account_read(operation, Some(username))?;
        if !permitted(&OPERATIONS[operation], scopes)
            || (operation == 10 && !scopes.iter().any(|scope| scope == "users:read"))
        {
            return Err(());
        }
        let prepared = self
            .prepare(
                state,
                operation,
                serde_json::json!({"args":{"username":username}}),
                scopes,
            )
            .await?;
        self.execute(state, prepared).await
    }
    async fn create_prompt(&self, state: &AppState, flow: CreateFlow) -> Result<(), ()> {
        if flow.expires < now() {
            return Err(());
        }
        let instruction = match flow.step {
            CreateStep::Username => {
                "1 of 3 • Username\nChoose 1–27 letters, numbers, dots, underscores or hyphens."
            }
            CreateStep::Email => {
                "2 of 3 • Email\nEnter the new user's email address. It must be unique and cannot be the owner email."
            }
            CreateStep::Password => {
                "3 of 3 • Password\nSend a generated password: 12–127 printable ASCII characters is recommended for profile compatibility. It travels through Telegram; deletion is best effort. I will not echo it."
            }
        };
        let id=self.plain(state,&format!("➕ Add VPN user\n\n{instruction}\n\nReply to this message. The three input steps expire five minutes after starting; the review has its own five-minute window. /cancel exits.\nThe router's default profile and no initial expiry apply; change those separately after creation."),serde_json::json!({"force_reply":true,"selective":true,"input_field_placeholder":match flow.step {CreateStep::Username=>"VPN username",CreateStep::Email=>"Email address",CreateStep::Password=>"New password (hidden in preview)"}})).await?;
        *self.prompt.lock().await = Some(Prompt {
            message_id: id,
            expires: flow.expires,
            operation: 2,
        });
        *self.create_flow.lock().await = Some(flow);
        Ok(())
    }
    async fn create_input(
        &self,
        state: &AppState,
        mut flow: CreateFlow,
        text: &str,
        scopes: &[String],
    ) -> Result<(), ()> {
        if flow.expires < now() || !permitted(&OPERATIONS[2], scopes) {
            return Err(());
        }
        match flow.step {
            CreateStep::Username => {
                if !valid_vpn_username(text.trim()) {
                    return Err(());
                }
                flow.username = Some(text.trim().to_owned());
                flow.step = CreateStep::Email;
                self.create_prompt(state, flow).await
            }
            CreateStep::Email => {
                if !valid_email(text.trim()) || text.trim().eq_ignore_ascii_case(&state.owner_email)
                {
                    return Err(());
                }
                flow.email = Some(text.trim().to_owned());
                flow.step = CreateStep::Password;
                self.create_prompt(state, flow).await
            }
            CreateStep::Password => {
                if !(12..=128).contains(&text.len()) || text.chars().any(char::is_control) {
                    return Err(());
                }
                let value = serde_json::json!({"body":{"username":flow.username.ok_or(())?,"email":flow.email.ok_or(())?,"password":text,"password_confirmation":text}});
                let p = self.prepare(state, 2, value, scopes).await?;
                self.review_or_run(state, p).await
            }
        }
    }
    async fn help(&self, state: &AppState, topic: Help) -> Result<(), ()> {
        let text = match topic {
            Help::Overview => {
                "❓ Portal help\n\nAsk about users, connections, profiles and router status. Use the bottom menu or try:\n• Show users\n• Can you add me a new VPN user?\n• Show connected users\n• Router status\n• How do I download a profile?\n\nChanges open a form and always need Confirm. Reply to the exact field prompt; /cancel discards it. /menu starts over."
            }
            Help::Profile => {
                "📥 Download a VPN profile\n\nSign in to your portal with the VPN account, then choose Download profile. Import that file into OpenVPN Connect and connect. A ready-to-import profile includes the current credentials when supported by the configured server. A later password change needs a fresh download/import. Keep the file private. This bot does not send passwords or profiles."
            }
            Help::Connection => {
                "🔌 Trouble connecting?\n\nDownload a fresh profile from the portal, import it into your VPN app, and check that the account is enabled and not expired. A profile downloaded before a password change may be outdated. Use Diagnostics for portal/router availability and Usage & sessions for recent observations. These checks do not prove an external device can connect."
            }
            Help::Password => {
                "🔑 Change a VPN password\n\nOpen VPN users → Manage users → Change password. You will review the username before Confirm. The portal's next ready-to-import download uses the new password. Previously imported profiles need replacement. Never send existing passwords as a general chat question."
            }
            Help::Unknown => {
                "🤔 I could not match that to a portal action.\n\nTry “Show users”, “Add user”, “Router status” or choose a category below. I do not guess changes from ambiguous or negated requests. /help lists examples; /cancel discards a pending form."
            }
        };
        self.say(state, text, vec![("🏠 Menu", Action::Home)])
            .await?;
        Ok(())
    }
    async fn navigate_text(&self, state: &AppState, text: &str) -> Result<(), ()> {
        let intent = intent(text);
        if self.prompt.lock().await.is_some()
            && !matches!(
                intent,
                Intent::Home | Intent::Category(_) | Intent::Cancel | Intent::Help(_)
            )
        {
            self.say(state,"✍️ A form is already open\n\nReply to its latest field prompt, or use /cancel before starting another action.",vec![("✖ Cancel",Action::Cancel),("🏠 Menu",Action::Home)]).await?;
            return Ok(());
        }
        self.clear_flow().await;
        let scopes = self.scopes(state).await?;
        match intent {
            Intent::Home => self.menu(state, None, &scopes).await,
            Intent::Category(c) => {
                if !OPERATIONS
                    .iter()
                    .any(|op| op.category == c && permitted(op, &scopes))
                {
                    return Err(());
                }
                self.menu(state, Some(c), &scopes).await
            }
            Intent::Operation(index) => self.begin_operation(state, index, &scopes).await,
            Intent::Cancel => {
                self.say(
                    state,
                    "✖ Cancelled\n\nPending forms and confirmations were discarded.",
                    vec![("🏠 Menu", Action::Home)],
                )
                .await?;
                Ok(())
            }
            Intent::Help(topic) => self.help(state, topic).await,
        }
    }
    pub(super) async fn handle(&self, state: &AppState, update: &Value, bot_id: i64) {
        let Some(input) = authorized_input(update, self.owner, bot_id, now()) else {
            if let Some(id) = update
                .pointer("/callback_query/id")
                .and_then(Value::as_str)
                .filter(|s| s.len() <= 256)
            {
                let _ = state
                    .telegram
                    .call(
                        &state.database,
                        "answerCallbackQuery",
                        serde_json::json!({"callback_query_id":id,"text":"Unavailable"}),
                    )
                    .await;
            }
            return;
        };
        let blocked = {
            let mut admission = self.admission.lock().await;
            if admission.0 <= now() - 60 {
                *admission = (now(), 0)
            };
            if admission.1 >= 30 {
                true
            } else {
                admission.1 += 1;
                false
            }
        };
        if blocked {
            // Backpressure must not trap a pending secret/confirmation or leave
            // a submitted password untouched merely because the quota is full.
            match &input {
                Input::Message {
                    message_id,
                    reply_to,
                    ..
                } if self
                    .prompt
                    .lock()
                    .await
                    .as_ref()
                    .is_some_and(|p| p.expires >= now() && Some(p.message_id) == *reply_to) =>
                {
                    let _ = state
                        .telegram
                        .call(
                            &state.database,
                            "deleteMessage",
                            serde_json::json!({"chat_id":self.owner,"message_id":message_id}),
                        )
                        .await;
                }
                Input::Callback { id, .. } => {
                    let _=state.telegram.call(&state.database,"answerCallbackQuery",serde_json::json!({"callback_query_id":id,"text":"Rate limited; pending actions cancelled"})).await;
                }
                _ => {}
            }
            self.clear_flow().await;
            let notify = {
                let mut last = self.last_limit_notice.lock().await;
                if *last <= now() - 60 {
                    *last = now();
                    true
                } else {
                    false
                }
            };
            if notify {
                let _=self.plain(state,"⏳ Please wait a moment\n\nToo many management requests arrived. Pending forms and confirmations were cancelled. Try /menu shortly; no automatic retry was made.",serde_json::json!({})).await;
            }
            return;
        }
        let result = self.handle_input(state, input).await;
        if result.is_err() {
            self.clear_flow().await;
            let _=self.say(state,"⚠️ Request unavailable or details not accepted.\n\nCheck the field instructions and current API permissions. No automatic retry was made. If a change was uncertain, inspect current state before trying again.",vec![("🏠 Menu",Action::Home)]).await;
        }
    }
    async fn handle_input(&self, state: &AppState, input: Input<'_>) -> Result<(), ()> {
        match input {
            Input::Callback {
                id,
                message_id,
                data,
            } => {
                let control = {
                    let mut controls = self.controls.lock().await;
                    let Some(nonce) = data.strip_prefix("m:") else {
                        drop(controls);
                        let _ = state
                            .telegram
                            .call(
                                &state.database,
                                "answerCallbackQuery",
                                serde_json::json!({"callback_query_id":id,"text":"Unavailable"}),
                            )
                            .await;
                        return Ok(());
                    };
                    if !controls
                        .get(nonce)
                        .is_some_and(|c| c.expires >= now() && c.message_id == message_id)
                    {
                        drop(controls);
                        let _ = state
                            .telegram
                            .call(
                                &state.database,
                                "answerCallbackQuery",
                                serde_json::json!({"callback_query_id":id,"text":"Unavailable"}),
                            )
                            .await;
                        return Ok(());
                    };
                    controls.remove(nonce).ok_or(())?
                };
                let _ = state
                    .telegram
                    .call(
                        &state.database,
                        "answerCallbackQuery",
                        serde_json::json!({"callback_query_id":id}),
                    )
                    .await;
                if matches!(control.action, Action::Cancel) {
                    self.clear_flow().await;
                    self.say(
                        state,
                        "✖ Cancelled\n\nThe pending form or confirmation was discarded.",
                        vec![("🏠 Menu", Action::Home)],
                    )
                    .await?;
                    return Ok(());
                }
                // Fresh token DB authentication also occurs again in every actual operation.
                let scopes = self.scopes(state).await?;
                match control.action {
                    Action::Home => {
                        self.clear_flow().await;
                        self.menu(state, None, &scopes).await?
                    }
                    Action::Category(c) => {
                        self.clear_flow().await;
                        self.menu(state, Some(c), &scopes).await?
                    }
                    Action::UserTools(advanced) => {
                        self.clear_flow().await;
                        self.user_tools(state, advanced, &scopes).await?
                    }
                    Action::Operation(index) => {
                        self.clear_flow().await;
                        self.begin_operation(state, index, &scopes).await?;
                    }
                    Action::ReadReport(report) => {
                        self.clear_flow().await;
                        self.read_report(state, report, &scopes).await?;
                    }
                    Action::PickAccount { operation, after } => {
                        self.clear_flow().await;
                        self.pick_account(state, operation, after, &scopes).await?;
                    }
                    Action::ReadAccount {
                        operation,
                        username,
                    } => {
                        self.clear_flow().await;
                        self.read_account(state, operation, &username, &scopes)
                            .await?;
                    }
                    Action::Confirm(prepared) => {
                        self.clear_flow().await;
                        self.execute(state, prepared).await?;
                    }
                    Action::FullData {
                        operation,
                        material,
                    } => {
                        if !permitted(&OPERATIONS[operation], &scopes) {
                            return Err(());
                        }
                        self.document(state, &material, false).await?;
                        self.say(state,"📎 Full redacted data delivered\n\nThis protected document contains the cached result from the earlier request; it is not a new live read. It can contain private operational metadata.",vec![("‹ Back",Action::Category(OPERATIONS[operation].category)),("🏠 Menu",Action::Home)]).await?;
                    }
                    Action::Cancel => {}
                }
            }
            Input::Message {
                text,
                message_id,
                reply_to,
            } => {
                // Pairing deep links belong only to the shared pairing consumer.
                if reply_to.is_none() && text.starts_with("/start ") {
                    return Ok(());
                }
                if reply_to.is_none()
                    && (matches!(text, "🏠 Menu" | "❓ Help") || CATEGORIES.contains(&text))
                {
                    return self.navigate_text(state, text).await;
                }
                if matches!(text, "/start" | "/menu" | "/help" | "/cancel") {
                    self.clear_flow().await;
                    let scopes = self.scopes(state).await?;
                    if text == "/help" {
                        self.help(state, Help::Overview).await?
                    } else if text == "/cancel" {
                        self.say(
                            state,
                            "✖ Cancelled\n\nPending forms and confirmations were discarded.",
                            vec![("🏠 Menu", Action::Home)],
                        )
                        .await?;
                    } else {
                        self.menu(state, None, &scopes).await?;
                    }
                } else {
                    let prompt = {
                        let mut slot = self.prompt.lock().await;
                        if !slot
                            .as_ref()
                            .is_some_and(|p| p.expires >= now() && Some(p.message_id) == reply_to)
                        {
                            let expired = slot.as_ref().is_some_and(|p| p.expires < now());
                            drop(slot);
                            if expired {
                                self.clear_flow().await;
                            }
                            // An old/wrong reply never becomes a new intent or password.
                            if reply_to.is_some() {
                                let _=state.telegram.call(&state.database,"deleteMessage",serde_json::json!({"chat_id":self.owner,"message_id":message_id})).await;
                                self.say(state,"⌛ That reply does not match the current prompt\n\nIt may have expired or been replaced. Nothing from this reply was applied. Reply to the latest field prompt, or use /menu to start again.",vec![("✖ Cancel",Action::Cancel),("🏠 Menu",Action::Home)]).await?;
                                return Ok(());
                            }
                            return self.navigate_text(state, text).await;
                        };
                        slot.take().ok_or(())?
                    };
                    // Never echo raw form text. Delete every accepted form message, not just
                    // password forms, so unknown/sensitive fields cannot evade cleanup.
                    let _ = state
                        .telegram
                        .call(
                            &state.database,
                            "deleteMessage",
                            serde_json::json!({"chat_id":self.owner,"message_id":message_id}),
                        )
                        .await;
                    if text.len() > 12 * 1024 {
                        return Err(());
                    };
                    let scopes = self.scopes(state).await?;
                    let flow = self.create_flow.lock().await.take();
                    if let Some(flow) = flow {
                        return self.create_input(state, flow, text, &scopes).await;
                    }
                    let value = if text.trim_start().starts_with('{') {
                        serde_json::from_str(text).map_err(|_| ())?
                    } else {
                        guided_form(prompt.operation, text)?
                    };
                    let prepared = self
                        .prepare(state, prompt.operation, value, &scopes)
                        .await?;
                    self.review_or_run(state, prepared).await?;
                }
            }
        };
        Ok(())
    }
    async fn prepare(
        &self,
        state: &AppState,
        index: usize,
        value: Value,
        scopes: &[String],
    ) -> Result<Prepared, ()> {
        let op = &OPERATIONS[index];
        if !permitted(op, scopes) {
            return Err(());
        }
        let map = value.as_object().ok_or(())?;
        if map
            .keys()
            .any(|k| !matches!(k.as_str(), "args" | "query" | "body"))
        {
            return Err(());
        }
        let args = map.get("args").map(Value::as_object).transpose_option()?;
        let mut path = op.path.to_owned();
        for key in ["username", "id", "device_id"] {
            let marker = format!("{{{key}}}");
            if path.contains(&marker) {
                let arg = args
                    .and_then(|m| m.get(key))
                    .and_then(Value::as_str)
                    .filter(|s| valid_segment(s))
                    .ok_or(())?;
                path = path.replace(&marker, arg);
            }
        }
        if let Some(args) = args
            && args
                .keys()
                .any(|key| !op.path.contains(&format!("{{{key}}}")))
        {
            return Err(());
        }
        if let Some(query) = map.get("query") {
            if op.method != "GET" {
                return Err(());
            };
            let query = query.as_object().ok_or(())?;
            if query.len() > 10 {
                return Err(());
            }
            let mut encoded = Vec::new();
            for (key, value) in query {
                if !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') || key.len() > 40 {
                    return Err(());
                };
                let value = match value {
                    Value::String(s) => s.clone(),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    _ => return Err(()),
                };
                if value.len() > 254 {
                    return Err(());
                };
                encoded.push(format!("{key}={}", encode_query(&value)));
            }
            let q = encoded.join("&");
            if !q.is_empty() {
                path.push('?');
                path.push_str(&q);
            }
        }
        let mut body = map.get("body").cloned();
        if body.as_ref().is_some_and(|v| !v.is_object()) {
            return Err(());
        }
        let mut account_id = None;
        if op.method != "GET" && op.path.contains("{username}") {
            if !scopes.iter().any(|s| s == "groups:read") {
                return Err(());
            };
            let username = args
                .and_then(|m| m.get("username"))
                .and_then(Value::as_str)
                .ok_or(())?;
            let reply = self
                .api(
                    state,
                    "GET",
                    &format!("/vpn-user-metadata/{username}"),
                    None,
                    None,
                    None,
                )
                .await?;
            if !reply.status.is_success() {
                return Err(());
            };
            let metadata: Value = serde_json::from_slice(&reply.bytes).map_err(|_| ())?;
            account_id = Some(
                metadata
                    .get("account_id")
                    .and_then(Value::as_str)
                    .ok_or(())?
                    .to_owned(),
            );
            if op.path.starts_with("/vpn-user-metadata/") {
                let b = body.as_mut().and_then(Value::as_object_mut).ok_or(())?;
                b.insert("expected_account_id".into(), metadata["account_id"].clone());
                b.insert("expected_revision".into(), metadata["revision"].clone());
            }
        }
        if op.path == "/user-groups/{id}" {
            if !scopes.iter().any(|s| s == "groups:read") {
                return Err(());
            };
            let reply = self
                .api(state, "GET", "/user-groups", None, None, None)
                .await?;
            if !reply.status.is_success() {
                return Err(());
            };
            let groups: Value = serde_json::from_slice(&reply.bytes).map_err(|_| ())?;
            let id = args
                .and_then(|a| a.get("id"))
                .and_then(Value::as_str)
                .ok_or(())?;
            let group = groups
                .get("groups")
                .and_then(Value::as_array)
                .and_then(|rows| rows.iter().find(|r| r["id"].as_str() == Some(id)))
                .ok_or(())?;
            body.get_or_insert_with(|| serde_json::json!({}))
                .as_object_mut()
                .ok_or(())?
                .insert("expected_revision".into(), group["revision"].clone());
        }
        if op.path == "/notifications/telegram" && op.method == "PUT" {
            if !scopes.iter().any(|s| s == "telegram:read") {
                return Err(());
            };
            let reply = self
                .api(state, "GET", "/notifications/telegram", None, None, None)
                .await?;
            if !reply.status.is_success() {
                return Err(());
            };
            let settings: Value = serde_json::from_slice(&reply.bytes).map_err(|_| ())?;
            let b = body.as_mut().and_then(Value::as_object_mut).ok_or(())?;
            if b.contains_key("recipient_pairing_id") {
                return Err(());
            };
            b.insert("revision".into(), settings["revision"].clone());
        }
        let idempotency = (op.path == "/vpn-users/{username}/devices" && op.method == "POST")
            .then(|| uuid::Uuid::new_v4().simple().to_string());
        let body = body
            .map(|b| serde_json::to_string(&b).map(Zeroizing::new))
            .transpose()
            .map_err(|_| ())?;
        Ok(Prepared {
            operation: index,
            path,
            body,
            account_id,
            idempotency,
        })
    }
    async fn review_or_run(&self, state: &AppState, prepared: Prepared) -> Result<(), ()> {
        let op = &OPERATIONS[prepared.operation];
        if op.method == "GET" {
            return self.execute(state, prepared).await;
        }
        let mut preview = prepared
            .body
            .as_ref()
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .unwrap_or(Value::Null);
        redact(&mut preview);
        let summary = display::preview(op, &prepared, &preview);
        self.say(
            state,
            &summary,
            vec![
                ("✅ Confirm", Action::Confirm(prepared)),
                ("✖ Cancel", Action::Cancel),
            ],
        )
        .await?;
        Ok(())
    }
    async fn execute(&self, state: &AppState, prepared: Prepared) -> Result<(), ()> {
        let op = &OPERATIONS[prepared.operation];
        let reply = self
            .api(
                state,
                op.method,
                &prepared.path,
                prepared.body.as_deref().map(String::as_str),
                prepared.account_id.as_deref(),
                prepared.idempotency.as_deref(),
            )
            .await?;
        self.present(state, prepared, reply).await
    }
    async fn present(
        &self,
        state: &AppState,
        prepared: Prepared,
        reply: ApiReply,
    ) -> Result<(), ()> {
        self.present_read(state, prepared, reply, None).await
    }
    async fn present_read(
        &self,
        state: &AppState,
        prepared: Prepared,
        reply: ApiReply,
        report: Option<ReadReport>,
    ) -> Result<(), ()> {
        let op = &OPERATIONS[prepared.operation];
        if let Some(report) = report {
            report.validate()?;
            if report.operation != prepared.operation {
                return Err(());
            }
        }
        if !reply.status.is_success() {
            self.say(
                state,
                &display::error(op, reply.status),
                vec![
                    ("‹ Back", Action::Category(op.category)),
                    ("🏠 Menu", Action::Home),
                ],
            )
            .await?;
            return Ok(());
        }
        if reply.bytes.is_empty() {
            self.say(
                state,
                &if op.path=="/notifications/telegram/test" {"✅ Test notification accepted by Telegram\n\nThis does not confirm that a phone displayed or read it.".into()} else {display::result(op,&Value::Null)},
                vec![("‹ Back",Action::Category(op.category)),("🏠 Menu", Action::Home)],
            )
            .await?;
        } else {
            if op.path.ends_with(".csv") {
                self.document(state, &reply.bytes, true).await?;
                self.say(state,"📎 History export delivered\n\nProtected CSV of the filtered retained history, capped at 10,000 rows. It may contain private operational metadata. This is not unlimited lifetime history.",vec![("‹ Back",Action::Category(op.category)),("🏠 Menu",Action::Home)]).await?;
                return Ok(());
            }
            if let Ok(mut value) = serde_json::from_slice::<Value>(&reply.bytes) {
                redact(&mut value);
                let mut summary = display::result(op, &value);
                if let Some(report) = report {
                    if let Some(days) = report.days {
                        summary.push_str(&format!(
                            "\n\nRequested period: {days} {}.",
                            if days == 1 { "day" } else { "days" },
                        ));
                        if report.operation == 25 {
                            summary.push_str(if report.before.is_some() {
                                " Older returned page."
                            } else {
                                " Latest returned page."
                            })
                        }
                    }
                    if matches!(report.operation, 21 | 25 | 26) {
                        summary.push_str("\nUp to 25 records per returned page.")
                    }
                }
                // Compact encoding avoids indentation amplification for nested results.
                let material = Zeroizing::new(serde_json::to_vec(&value).map_err(|_| ())?);
                let mut buttons = vec![
                    ("‹ Back", Action::Category(op.category)),
                    ("🏠 Menu", Action::Home),
                ];
                if let Some(report) = report {
                    buttons.splice(0..0, report_buttons(report, &value)?);
                }
                if material.len() <= MAX_CACHED_EXPORT {
                    buttons.insert(
                        0,
                        (
                            "📎 Full data",
                            Action::FullData {
                                operation: prepared.operation,
                                material,
                            },
                        ),
                    );
                    self.say(state, &summary, buttons).await?;
                } else if op.method == "GET" {
                    self.say(state,&format!("{summary}\n\nThe full result is too large for this chat. Open the portal or narrow the report to see more detail. No JSON attachment was sent."),buttons).await?;
                } else {
                    self.say(state,&format!("{summary}\n\n📎 The full redacted result is too large for a chat button. A protected document follows when it fits the export limit; narrow your filters if it does not. It may contain private operational metadata."),buttons).await?;
                    if material.len() <= MAX_API_REPLY {
                        self.document(state, &material, false).await?
                    } else {
                        self.say(state,"📎 This result exceeds the document size limit. Narrow the request filters; no partial JSON was exported.",vec![("🏠 Menu",Action::Home)]).await?;
                    }
                }
            } else {
                self.say(state,"⚠️ The API returned an unexpected response format.\n\nRaw content was not displayed or exported. Check the portal before retrying a change.",vec![("‹ Back",Action::Category(op.category)),("🏠 Menu",Action::Home)]).await?;
            }
        };
        Ok(())
    }
}

trait ObjectOption<'a> {
    fn transpose_option(self) -> Result<Option<&'a serde_json::Map<String, Value>>, ()>;
}
#[derive(Debug, PartialEq, Eq)]
enum Help {
    Overview,
    Profile,
    Connection,
    Password,
    Unknown,
}
#[derive(Debug, PartialEq, Eq)]
enum Intent {
    Home,
    Category(usize),
    Operation(usize),
    Cancel,
    Help(Help),
}
fn intent(text: &str) -> Intent {
    if let Some(index) = CATEGORIES.iter().position(|label| *label == text.trim()) {
        return Intent::Category(index);
    }
    if text.len() > 400 {
        return Intent::Help(Help::Unknown);
    }
    let normalized = text
        .trim()
        .trim_end_matches(['?', '.', '!'])
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    match normalized.as_str() {
        "🏠 menu" | "menu" | "home" => Intent::Home,
        "cancel" | "✖ cancel" => Intent::Cancel,
        "❓ help" | "help" | "what can you do" => Intent::Help(Help::Overview),
        "show users" | "show vpn users" | "list users" | "list vpn users" | "show me the users" => {
            Intent::Operation(1)
        }
        "add user"
        | "add vpn user"
        | "create user"
        | "create vpn user"
        | "can you add me new vpn user"
        | "can you add me a new vpn user"
        | "please add a new vpn user" => Intent::Operation(2),
        "show connected users"
        | "show active sessions"
        | "active sessions"
        | "usage"
        | "show usage" => Intent::Category(4),
        "router status" | "show router status" | "router overview" => Intent::Operation(0),
        "diagnostics" | "health" | "check health" => Intent::Operation(28),
        "how do i download a profile"
        | "how do i download my profile"
        | "download profile help"
        | "how to download a vpn profile" => Intent::Help(Help::Profile),
        "how do i connect"
        | "vpn not connecting"
        | "my vpn is not connecting"
        | "connection help" => Intent::Help(Help::Connection),
        "password help" | "how do i change a password" | "how to change a vpn password" => {
            Intent::Help(Help::Password)
        }
        _ => {
            // Exact command-like phrases navigate to a form; they never execute a change.
            for (prefix, operation) in [
                ("suspend user ", 7),
                ("activate user ", 7),
                ("delete user ", 5),
                ("disconnect user ", 6),
            ] {
                if normalized
                    .strip_prefix(prefix)
                    .is_some_and(valid_vpn_username)
                {
                    return Intent::Operation(operation);
                }
            }
            Intent::Help(Help::Unknown)
        }
    }
}
fn category_labels(scopes: &[String]) -> Vec<&'static str> {
    // Familiar primary navigation order, independent of catalog/API routing order.
    [0, 1, 4, 5, 3, 2, 6, 7, 8]
        .into_iter()
        .filter(|index| {
            OPERATIONS
                .iter()
                .any(|op| op.category == *index && permitted(op, scopes))
        })
        .map(|index| CATEGORIES[index])
        .collect()
}
fn category_description(category: usize) -> &'static str {
    match category {
        0 => {
            "View accounts, add a user, or manage an existing account. Connection and access are separate states."
        }
        1 => {
            "View device registrations or explicitly issue/revoke one. Availability depends on the configured backend."
        }
        2 => "Read or change access policies and limits. Unset limits inherit the base profile.",
        3 => {
            "Organize accounts with groups and private notes. These do not change router configuration."
        }
        4 => {
            "View sampled traffic and connection observations. These are incomplete observations, not destination tracking or billing totals."
        }
        5 => "Review who did what, or export the filtered retained audit history.",
        6 => {
            "Read current component checks and guidance. Diagnostics do not prove every feature or external VPN connection works."
        }
        7 => {
            "Read or preview the setup plan first. Applying changes requires a current reviewed plan and Confirm."
        }
        _ => {
            "Review alert settings for the already-paired recipient. Test delivery is a separate, explicitly confirmed action."
        }
    }
}
impl<'a> ObjectOption<'a> for Option<Option<&'a serde_json::Map<String, Value>>> {
    fn transpose_option(self) -> Result<Option<&'a serde_json::Map<String, Value>>, ()> {
        match self {
            None => Ok(None),
            Some(Some(value)) => Ok(Some(value)),
            _ => Err(()),
        }
    }
}
fn valid_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !matches!(s, "." | "..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}
fn permitted(op: &Operation, scopes: &[String]) -> bool {
    let has = |scope: &str| scopes.iter().any(|s| s == scope);
    has(op.scope)
        && (!(op.method != "GET"
            && (op.path.contains("{username}") || op.path == "/user-groups/{id}"))
            || has("groups:read"))
        && (!(op.method == "PUT" && op.path == "/notifications/telegram") || has("telegram:read"))
}
fn guide(index: usize) -> Option<&'static str> {
    match index {
        2 => Some("Send three lines:\nusername\nemail address\nnew password"),
        4 => Some("Send two lines:\nusername\nnew VPN profile name"),
        5 | 6 | 10 | 22 => Some("Send the VPN username."),
        7 => Some(
            "Send two lines:\nusername\nsuspend OR activate\nSuspending also disconnects current sessions.",
        ),
        8 => Some("Send two lines:\nusername\nnumber of days (1–3650) OR never"),
        9 => Some(
            "Send two lines:\nusername\nnew password\nCurrent sessions will be disconnected. The next profile download uses the new password.",
        ),
        18 => Some("Send the new group name."),
        _ => None,
    }
}
fn guided_form(index: usize, text: &str) -> Result<Value, ()> {
    let lines: Vec<&str> = text
        .split('\n')
        .map(|s| s.strip_suffix('\r').unwrap_or(s))
        .collect();
    let username = || {
        lines
            .first()
            .map(|s| s.trim())
            .filter(|s| valid_segment(s))
            .ok_or(())
    };
    Ok(match index {
        2 if lines.len() == 3 => {
            serde_json::json!({"body":{"username":username()?,"email":lines[1].trim(),"password":lines[2],"password_confirmation":lines[2]}})
        }
        4 if lines.len() == 2 => {
            serde_json::json!({"args":{"username":username()?},"body":{"profile":lines[1].trim()}})
        }
        5 | 6 | 10 | 22 if lines.len() == 1 => serde_json::json!({"args":{"username":username()?}}),
        7 if lines.len() == 2 && matches!(lines[1].trim(), "suspend" | "activate") => {
            serde_json::json!({"args":{"username":username()?},"body":{"enabled":lines[1].trim()=="activate","disconnect_sessions":lines[1].trim()=="suspend"}})
        }
        8 if lines.len() == 2 => {
            let expiry = if lines[1].trim() == "never" {
                None
            } else {
                let days = lines[1].trim().parse::<i64>().map_err(|_| ())?;
                if !(1..=3650).contains(&days) {
                    return Err(());
                };
                Some(now() + days * 86400)
            };
            serde_json::json!({"args":{"username":username()?},"body":{"expires_at":expiry}})
        }
        9 if lines.len() == 2 => {
            serde_json::json!({"args":{"username":username()?},"body":{"password":lines[1],"password_confirmation":lines[1],"disconnect_sessions":true}})
        }
        18 if lines.len() == 1 => serde_json::json!({"body":{"name":text.trim()}}),
        _ => return Err(()),
    })
}
fn encode_query(value: &str) -> String {
    value
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}
fn positive_id(value: &str) -> Option<i64> {
    let id = value.parse::<i64>().ok()?;
    (id > 0 && id.to_string() == value).then_some(id)
}
fn read_api_token(path: &std::path::Path) -> Result<Zeroizing<String>, ()> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    let file = options.open(path).map_err(|_| ())?;
    let metadata = file.metadata().map_err(|_| ())?;
    if !metadata.is_file()
        || metadata.len() > 256
        || std::fs::symlink_metadata(path)
            .map_err(|_| ())?
            .file_type()
            .is_symlink()
    {
        return Err(());
    }
    let mut raw = Zeroizing::new(String::new());
    file.take(257).read_to_string(&mut raw).map_err(|_| ())?;
    if raw.ends_with('\n') {
        raw.pop();
        if raw.ends_with('\r') {
            raw.pop();
        }
    }
    if raw.len() != 103
        || !raw.is_ascii()
        || !raw.starts_with("mtapi_")
        || raw.as_bytes()[38] != b'_'
        || !raw.as_bytes()[6..38]
            .iter()
            .chain(raw.as_bytes()[39..].iter())
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Err(());
    };
    Ok(raw)
}
fn redact(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                let normalized: String = key
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .flat_map(char::to_lowercase)
                    .collect();
                if normalized == "key"
                    || [
                        "pass",
                        "token",
                        "secret",
                        "credential",
                        "privatekey",
                        "authorization",
                        "bearer",
                        "cookie",
                        "sessionid",
                        "sessionkey",
                        "csrf",
                        "recoverycode",
                        "clientkey",
                    ]
                    .iter()
                    .any(|part| normalized.contains(part))
                {
                    *value = Value::String("[hidden]".into())
                } else {
                    redact(value)
                }
            }
        }
        Value::Array(items) => {
            for value in items {
                redact(value)
            }
        }
        _ => {}
    }
}
enum Input<'a> {
    Message {
        text: &'a str,
        message_id: i64,
        reply_to: Option<i64>,
    },
    Callback {
        id: &'a str,
        message_id: i64,
        data: &'a str,
    },
}
pub(super) fn plain_message(message: &Value, owner: i64) -> bool {
    let denied = [
        "sender_chat",
        "sender_business_bot",
        "business_connection_id",
        "guest_query_id",
        "guest_bot_caller_user",
        "guest_bot_caller_chat",
        "via_bot",
        "forward_origin",
        "forward_from",
        "forward_from_chat",
        "forward_sender_name",
        "is_automatic_forward",
        "edit_date",
        "message_thread_id",
        "is_topic_message",
        "paid_star_count",
        "effect_id",
        "external_reply",
        "reply_to_story",
        "direct_messages_topic",
        "is_from_offline",
        "is_paid_post",
    ];
    message.pointer("/chat/id").and_then(Value::as_i64) == Some(owner)
        && message.pointer("/chat/type").and_then(Value::as_str) == Some("private")
        && !denied.iter().any(|k| message.get(k).is_some())
        && !message.as_object().is_some_and(|map| {
            map.keys()
                .any(|key| key.starts_with("guest_") || key.starts_with("business_"))
        })
}

#[cfg(test)]
#[path = "telegram_management_tests.rs"]
mod tests;
fn authorized_input(update: &Value, owner: i64, bot_id: i64, at: i64) -> Option<Input<'_>> {
    let object = update.as_object()?;
    if object.len() != 2 || !object.contains_key("update_id") {
        return None;
    }
    if let Some(message) = update.get("message") {
        if !plain_message(message, owner)
            || message.pointer("/from/id")?.as_i64()? != owner
            || message.pointer("/from/is_bot")?.as_bool()?
        {
            return None;
        }
        let date = message.get("date")?.as_i64()?;
        if date < at - FLOW_SECONDS || date > at + 30 {
            return None;
        }
        let text = message.get("text")?.as_str()?;
        if text.len() > 16 * 1024 {
            return None;
        }
        let reply = message.get("reply_to_message");
        if reply.is_some_and(|m| {
            !plain_message(m, owner)
                || m.pointer("/from/id").and_then(Value::as_i64) != Some(bot_id)
                || m.pointer("/from/is_bot").and_then(Value::as_bool) != Some(true)
        }) {
            return None;
        }
        Some(Input::Message {
            text,
            message_id: message.get("message_id")?.as_i64().filter(|id| *id > 0)?,
            reply_to: reply
                .and_then(|m| m.get("message_id"))
                .and_then(Value::as_i64),
        })
    } else {
        let callback = update.get("callback_query")?;
        if callback.get("inline_message_id").is_some()
            || callback.get("game_short_name").is_some()
            || callback.pointer("/from/id")?.as_i64()? != owner
            || callback.pointer("/from/is_bot")?.as_bool()?
        {
            return None;
        }
        let message = callback.get("message")?;
        if !plain_message(message, owner)
            || message.pointer("/from/id")?.as_i64()? != bot_id
            || !message.pointer("/from/is_bot")?.as_bool()?
        {
            return None;
        }
        let date = message.get("date")?.as_i64()?;
        if date <= 0 || date < at - FLOW_SECONDS || date > at + 30 {
            return None;
        }
        Some(Input::Callback {
            id: callback
                .get("id")?
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 256)?,
            message_id: message.get("message_id")?.as_i64().filter(|id| *id > 0)?,
            data: callback.get("data")?.as_str().filter(|s| s.len() <= 64)?,
        })
    }
}
