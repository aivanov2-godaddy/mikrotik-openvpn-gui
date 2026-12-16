//! Private, numeric-ID allowlisted management through the real scoped v1 API.
//! No browser session, RouterOS shortcut or persistent command queue exists.
use super::*;
use axum::http::Request;
use tower::ServiceExt;

const FLOW_SECONDS: i64 = 300;
const MAX_CONTROLS: usize = 96;
const MAX_API_REPLY: usize = 1024 * 1024;
type Value = serde_json::Value;

pub(super) struct Manager {
    owner: i64,
    token: Zeroizing<String>,
    controls: Mutex<HashMap<String, Control>>,
    prompt: Mutex<Option<Prompt>>,
    admission: Mutex<(i64, u32)>,
}
struct Control {
    message_id: i64,
    expires: i64,
    action: Action,
}
enum Action {
    Home,
    Category(usize),
    Operation(usize),
    Confirm(Prepared),
    Cancel,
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
const CATEGORIES: &[&str] = &[
    "Users",
    "Devices",
    "Policies",
    "Groups & notes",
    "Usage & sessions",
    "History & export",
    "Diagnostics",
    "Server setup",
    "Telegram rules",
];
// Form envelopes accept only args, query and body. Routes and methods are
// selected by this catalog, never by Telegram callback data or a submitted URL.
const OPERATIONS: &[Operation] = &[
    Operation {
        category: 0,
        label: "Inventory",
        method: "GET",
        path: "/routeros/inventory",
        scope: "users:read",
        example: "",
    },
    Operation {
        category: 0,
        label: "VPN users",
        method: "GET",
        path: "/vpn-users",
        scope: "users:read",
        example: "",
    },
    Operation {
        category: 0,
        label: "Add user",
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
        label: "Connections / active sessions",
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
        }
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
        let keyboard:Vec<_>=items.iter().map(|(label,nonce,_)|serde_json::json!([{"text":label,"callback_data":format!("m:{nonce}")}])).collect();
        let reply=state.telegram.call(&state.database,"sendMessage",serde_json::json!({"chat_id":self.owner,"text":format!("{BRAND}\n\n{text}"),"protect_content":true,"link_preview_options":{"is_disabled":true},"reply_markup":{"inline_keyboard":keyboard}})).await.map_err(|_|())?;
        let id = reply
            .get("message_id")
            .and_then(Value::as_i64)
            .filter(|id| *id > 0)
            .ok_or(())?;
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
            for (index, operation) in OPERATIONS.iter().enumerate() {
                if operation.category == category && permitted(operation, scopes) {
                    buttons.push((operation.label, Action::Operation(index)));
                }
            }
            buttons.push(("Back", Action::Home));
        } else {
            for (index, label) in CATEGORIES.iter().enumerate() {
                if OPERATIONS
                    .iter()
                    .any(|o| o.category == index && permitted(o, scopes))
                {
                    buttons.push((*label, Action::Category(index)));
                }
            }
        }
        self.say(
            state,
            category.map_or(
                "Choose a category. Only this token's permitted operations are available.",
                |c| CATEGORIES[c],
            ),
            buttons,
        )
        .await?;
        Ok(())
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
            self.controls.lock().await.clear();
            *self.prompt.lock().await = None;
            return;
        }
        let result = self.handle_input(state, input).await;
        if result.is_err() {
            *self.prompt.lock().await = None;
            self.controls.lock().await.clear();
            let _=self.say(state,"Request unavailable or rejected. No automatic retry was made. For an uncertain write, check current state in the portal before trying again.",vec![("Menu",Action::Home)]).await;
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
                    self.controls.lock().await.clear();
                    *self.prompt.lock().await = None;
                    self.say(state, "Cancelled.", vec![("Menu", Action::Home)])
                        .await?;
                    return Ok(());
                }
                // Fresh token DB authentication also occurs again in every actual operation.
                let scopes = self.scopes(state).await?;
                match control.action {
                    Action::Home => self.menu(state, None, &scopes).await?,
                    Action::Category(c) => self.menu(state, Some(c), &scopes).await?,
                    Action::Operation(index) => {
                        let op = &OPERATIONS[index];
                        if !permitted(op, &scopes) {
                            return Err(());
                        };
                        if op.example.is_empty() {
                            let p = self
                                .prepare(state, index, serde_json::json!({}), &scopes)
                                .await?;
                            self.review_or_run(state, p).await?;
                        } else {
                            let instructions = guide(index).unwrap_or(op.example);
                            let id=self.say(state,&format!("{}\nReply to THIS message. This prompt expires in five minutes. {}\n\n{}",op.label,if index==2||index==9{"Passwords travel through Telegram. The input is deleted best effort and never echoed; use a generated password."}else{"Advanced: a JSON envelope is also accepted."},instructions),vec![("Cancel",Action::Cancel)]).await?;
                            *self.prompt.lock().await = Some(Prompt {
                                message_id: id,
                                expires: now() + FLOW_SECONDS,
                                operation: index,
                            });
                        }
                    }
                    Action::Confirm(prepared) => {
                        self.controls.lock().await.clear();
                        *self.prompt.lock().await = None;
                        self.execute(state, prepared).await?;
                    }
                    Action::Cancel => {}
                }
            }
            Input::Message {
                text,
                message_id,
                reply_to,
            } => {
                if matches!(text, "/start" | "/menu" | "/help") {
                    self.controls.lock().await.clear();
                    *self.prompt.lock().await = None;
                    let scopes = self.scopes(state).await?;
                    self.menu(state, None, &scopes).await?;
                } else {
                    let prompt = {
                        let mut slot = self.prompt.lock().await;
                        if !slot
                            .as_ref()
                            .is_some_and(|p| p.expires >= now() && Some(p.message_id) == reply_to)
                        {
                            return Ok(());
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
                    let value = if text.trim_start().starts_with('{') {
                        serde_json::from_str(text).map_err(|_| ())?
                    } else {
                        guided_form(prompt.operation, text)?
                    };
                    let scopes = self.scopes(state).await?;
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
        let preview = serde_json::to_string_pretty(&preview).map_err(|_| ())?;
        let summary = format!(
            "Confirm {}\n{} {}\nImmutable account: {}\n{}\n\nSingle attempt only. A timeout may leave a change uncertain; inspect current state before retrying. Password values are hidden.",
            op.label,
            op.method,
            prepared.path,
            prepared.account_id.as_deref().unwrap_or("not applicable"),
            if preview.len() <= 2200 {
                preview.as_str()
            } else {
                "Large request: review the original JSON privately; values omitted."
            }
        );
        self.say(
            state,
            &summary,
            vec![
                ("Confirm", Action::Confirm(prepared)),
                ("Cancel", Action::Cancel),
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
        if !reply.status.is_success() {
            self.say(state,&format!("{}: HTTP {}. Request rejected or incomplete. No automatic retry was made. Check current state before another write.",op.label,reply.status.as_u16()),vec![("Menu",Action::Home)]).await?;
            return Ok(());
        }
        if reply.bytes.is_empty() {
            self.say(
                state,
                &format!("{} completed.", op.label),
                vec![("Menu", Action::Home)],
            )
            .await?;
        } else {
            let text = if let Ok(mut value) = serde_json::from_slice::<Value>(&reply.bytes) {
                redact(&mut value);
                serde_json::to_string_pretty(&value).map_err(|_| ())?
            } else {
                String::from_utf8(reply.bytes.to_vec()).map_err(|_| ())?
            };
            if text.len() <= 3200 {
                self.say(
                    state,
                    &format!("{}\n\n{text}", op.label),
                    vec![("Menu", Action::Home)],
                )
                .await?;
            } else {
                state
                    .telegram
                    .document(
                        &state.database,
                        self.owner,
                        if op.path.ends_with(".csv") {
                            "portal-history.csv"
                        } else {
                            "portal-result.json"
                        },
                        text.as_bytes(),
                    )
                    .await
                    .map_err(|_| ())?;
                self.say(state,"Result delivered as a protected document. It can contain private operational metadata.",vec![("Menu",Action::Home)]).await?;
            }
        };
        Ok(())
    }
}

trait ObjectOption<'a> {
    fn transpose_option(self) -> Result<Option<&'a serde_json::Map<String, Value>>, ()>;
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
                if ["pass", "token", "secret", "credential", "private_key"]
                    .iter()
                    .any(|part| key.to_ascii_lowercase().contains(part))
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
