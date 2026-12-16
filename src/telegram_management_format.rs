//! Bounded plain-text views of already-authorized API data. No parse mode or API calls.
use super::{Operation, Prepared, Value};

const MAX_TEXT: usize = 3000;
const MAX_ROWS: usize = 4;

pub(super) fn clean(value: &str, limit: usize) -> String {
    let normalized: String = value
        .chars()
        .map(|c| {
            if c.is_control()
                || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
            {
                ' '
            } else {
                c
            }
        })
        .collect();
    let text = normalized.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut result: String = text.chars().take(limit).collect();
    if text.chars().count() > limit {
        result.push('…');
    }
    result
}
fn bounded(text: String) -> String {
    if text.encode_utf16().count() <= MAX_TEXT {
        return text;
    }
    let mut units = 0;
    let mut result = String::new();
    for c in text.chars() {
        units += c.len_utf16();
        if units > MAX_TEXT - 90 {
            break;
        }
        result.push(c);
    }
    result.push_str("\n… Summary shortened. Full data contains all returned details.");
    result
}
fn integer(value: &Value) -> Option<u128> {
    value.as_u64().map(u128::from).or_else(|| {
        value
            .as_str()
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))?
            .parse()
            .ok()
    })
}
fn bytes(value: &Value) -> String {
    let Some(value) = integer(value) else {
        return "Unknown".into();
    };
    let (unit, label) = if value >= 1_000_000_000_000 {
        (1_000_000_000_000, "TB")
    } else {
        (1_000_000_000, "GB")
    };
    if value == 0 {
        return "0 GB".into();
    }
    if value < 1_000_000 {
        return "<0.001 GB".into();
    }
    format!(
        "{}.{:03} {label}",
        value / unit,
        (value % unit) * 1000 / unit
    )
}
fn duration(value: &Value, multiplier: u128) -> String {
    let Some(seconds) = integer(value).and_then(|v| v.checked_mul(multiplier)) else {
        return "Unknown".into();
    };
    if seconds == 0 {
        return "0s".into();
    }
    let mut remaining = seconds;
    let mut parts = Vec::new();
    for (unit, label) in [(86400, "d"), (3600, "h"), (60, "m"), (1, "s")] {
        let count = remaining / unit;
        if count > 0 {
            parts.push(format!("{count}{label}"));
            remaining %= unit;
        }
    }
    parts.join(" ")
}
fn timestamp(value: &Value, null_label: &str) -> String {
    if value.is_null() {
        return null_label.into();
    }
    if let Some(value) = value.as_str() {
        return clean(value, 70);
    }
    let Some(seconds) = value.as_i64().filter(|v| *v > 0) else {
        return "Unknown".into();
    };
    let Ok(t) = time::OffsetDateTime::from_unix_timestamp(seconds) else {
        return "Unknown".into();
    };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}
fn flag(value: &Value, yes: &str, no: &str) -> String {
    match value.as_bool() {
        Some(true) => yes.into(),
        Some(false) => no.into(),
        None => "Unknown".into(),
    }
}
fn scalar(value: &Value) -> String {
    match value {
        Value::Null => "Unknown".into(),
        Value::Bool(v) => if *v { "Yes" } else { "No" }.into(),
        Value::Number(v) => v.to_string(),
        Value::String(v) => {
            let text = clean(v, 120);
            if text.is_empty() { "None".into() } else { text }
        }
        _ => "See Full data".into(),
    }
}
fn label(key: &str) -> Option<&'static str> {
    Some(match key {
        "username" => "User",
        "email" => "Email",
        "device_name" => "Device",
        "name" => "Name",
        "id" => "ID",
        "account_id" => "Account ID",
        "profile" | "profile_name" => "Profile",
        "base_profile" => "Base profile",
        "enabled" => "Enabled",
        "active" | "connected" => "Connection",
        "managed_by_portal" => "Portal managed",
        "expires_at" => "Expiry",
        "status" => "Status",
        "service" => "Service",
        "model" => "Model",
        "architecture" => "Architecture",
        "version" => "RouterOS",
        "uptime" => "Uptime",
        "cpu_usage_percent" => "CPU",
        "memory_used_bytes" => "RAM used",
        "memory_total_bytes" => "RAM total",
        "wan_tx_bytes" => "WAN sent",
        "wan_rx_bytes" => "WAN received",
        "upload_bytes" => "Upload",
        "download_bytes" => "Download",
        "source_ip" | "caller_id" => "Source IP",
        "assigned_ip" | "address" => "Assigned IP",
        "encoding" => "Encryption",
        "protocol" => "Protocol",
        "port" => "Port",
        "mode" => "Mode",
        "tls_version" => "TLS",
        "cipher" => "Cipher",
        "auth" => "Authentication",
        "certificate" => "Certificate",
        "default_profile" => "Default profile",
        "portal_ready" => "Portal ready",
        "requires_client_certificate" => "Client certificate required",
        "crl_use" => "CRL validation",
        "crl_download" => "CRL download",
        "crl_http_enabled" => "CRL HTTP",
        "upload_mbps" => "Upload limit",
        "download_mbps" => "Download limit",
        "session_minutes" => "Session limit",
        "group_name" => "Group",
        "group_id" => "Group ID",
        "member_count" => "Members",
        "notes" => "Notes",
        "revision" | "expected_revision" => "Revision",
        "created_at" => "Created",
        "revoked_at" => "Revoked",
        "profile_available" => "Profile available",
        "issuance_available" => "Issuance available",
        "revocation_available" => "Revocation available",
        "days" => "Period (days)",
        "last_sample_at" => "Last sample",
        "sampling_interval_seconds" => "Sample interval",
        "day" => "Day (UTC)",
        "collection_available" => "Collection available",
        "first_seen_at" => "First observed",
        "last_seen_at" => "Last observed",
        "estimated_started_at" => "Estimated start",
        "router_reported_uptime_seconds" => "Router-estimated uptime",
        "ended_observed_at" => "End observed",
        "end_reason" => "End reason",
        "measured_intervals" => "Measured intervals",
        "excluded_intervals" => "Excluded intervals",
        "actor" => "By",
        "actor_role" => "Role",
        "action" => "Action",
        "target" => "Target",
        "outcome" => "Outcome",
        "component" => "Component",
        "summary" => "Summary",
        "guidance" => "Advice",
        "checked_at" => "Checked",
        "cache_seconds" => "Cache duration",
        "latency_ms" => "Latency",
        "free_bytes" => "Free storage",
        "total_bytes" => "Total storage",
        "certificate_expires_at" => "Certificate expiry",
        "read_only" => "Read only",
        "configured" => "Configured",
        "backend_ready" => "Backend ready",
        "applicable" => "Can apply",
        "plan_id" => "Plan ID",
        "applied" => "Applied",
        "routeros_available" => "RouterOS available",
        "valid" => "Valid",
        "maximum_rows" => "Row limit",
        "disconnect_sessions" => "Disconnect sessions",
        "router_alerts" => "Router alerts",
        "storage_alerts" => "Storage alerts",
        "certificate_alerts" => "Certificate alerts",
        "account_expiry_alerts" => "Account-expiry alerts",
        "storage_min_mib" => "Storage threshold (MiB)",
        "certificate_days" => "Certificate warning (days)",
        "account_expiry_days" => "Expiry warning (days)",
        "cooldown_minutes" => "Alert cooldown",
        "recipient_username" => "Recipient",
        "bot_username" => "Bot",
        "last_delivery_at" => "Last delivery",
        "last_delivery_status" => "Last delivery status",
        "pending_count" => "Pending alerts",
        "password" | "password_confirmation" => "Password",
        "error" => "Reason",
        _ => return None,
    })
}
fn field(key: &str, value: &Value) -> String {
    if value.as_str() == Some("[hidden]") {
        return "[hidden]".into();
    }
    match key {
        "enabled" => flag(value, "Yes", "No"),
        "active" | "connected" => flag(value, "Online", "Offline"),
        "expires_at" => timestamp(value, "No expiry"),
        "created_at"
        | "revoked_at"
        | "last_sample_at"
        | "first_seen_at"
        | "last_seen_at"
        | "estimated_started_at"
        | "ended_observed_at"
        | "checked_at"
        | "certificate_expires_at"
        | "last_delivery_at" => timestamp(value, "Not available"),
        key if key.ends_with("_bytes") => bytes(value),
        "upload_mbps" | "download_mbps" => {
            if value.is_null() {
                "Inherited from base profile".into()
            } else {
                integer(value).map_or_else(|| "Unknown".into(), |n| format!("{n} Mbps"))
            }
        }
        "session_minutes" => {
            if value.is_null() {
                "Inherited from base profile".into()
            } else {
                duration(value, 60)
            }
        }
        "router_reported_uptime_seconds" | "sampling_interval_seconds" | "cache_seconds" => {
            duration(value, 1)
        }
        "cooldown_minutes" => duration(value, 60),
        "cpu_usage_percent" => integer(value)
            .filter(|n| *n <= 100)
            .map_or_else(|| "Unknown".into(), |n| format!("{n}%")),
        "latency_ms" => {
            integer(value).map_or_else(|| "Not available".into(), |n| format!("{n} ms"))
        }
        "group_name" | "group_id" if value.is_null() => "Ungrouped".into(),
        "notes" => {
            if value.as_str() == Some("") {
                "No notes".into()
            } else {
                clean(&scalar(value), 120)
            }
        }
        "status" | "action" | "outcome" | "end_reason" | "error" => {
            clean(&scalar(value).replace('_', " "), 100)
        }
        _ => scalar(value),
    }
}
// Display only known fields. Unknown API additions are available solely in the
// recursively redacted export, never automatically promoted to chat labels.
fn card(value: &Value, user: bool, collection: Option<bool>) -> String {
    let Some(map) = value.as_object() else {
        return "Details unavailable".into();
    };
    if user {
        let username = map
            .get("username")
            .map(scalar)
            .unwrap_or_else(|| "Unknown user".into());
        let active = map.get("active").unwrap_or(&Value::Null);
        let enabled = map.get("enabled").unwrap_or(&Value::Null);
        let icon = match active.as_bool() {
            Some(true) => "🟢",
            Some(false) => "⚪",
            None => "❔",
        };
        let mut text = format!(
            "{icon} {username}\nConnection: {} · Access: {}\nProfile: {}\nExpiry: {}",
            flag(active, "Online", "Offline"),
            flag(enabled, "Enabled", "Suspended"),
            map.get("profile")
                .map(scalar)
                .unwrap_or_else(|| "Unknown".into()),
            match map.get("managed_by_portal").and_then(Value::as_bool) {
                Some(false) => "Not reported".into(),
                Some(true) => map
                    .get("expires_at")
                    .map(|v| field("expires_at", v))
                    .unwrap_or_else(|| "Unknown".into()),
                None => "Unknown".into(),
            }
        );
        if let Some(managed) = map.get("managed_by_portal") {
            text.push_str(match managed.as_bool() {
                Some(true) => "\nManaged by portal",
                Some(false) => "\nNot portal managed",
                None => "\nPortal management: Unknown",
            })
        }
        return text;
    }
    let order = [
        "username",
        "email",
        "device_name",
        "name",
        "component",
        "day",
        "model",
        "version",
        "architecture",
        "uptime",
        "cpu_usage_percent",
        "memory_used_bytes",
        "memory_total_bytes",
        "wan_tx_bytes",
        "wan_rx_bytes",
        "profile",
        "profile_name",
        "base_profile",
        "enabled",
        "active",
        "managed_by_portal",
        "expires_at",
        "status",
        "group_name",
        "group_id",
        "notes",
        "member_count",
        "id",
        "account_id",
        "revision",
        "source_ip",
        "assigned_ip",
        "address",
        "caller_id",
        "service",
        "encoding",
        "protocol",
        "port",
        "mode",
        "tls_version",
        "cipher",
        "auth",
        "certificate",
        "default_profile",
        "requires_client_certificate",
        "portal_ready",
        "upload_mbps",
        "download_mbps",
        "session_minutes",
        "upload_bytes",
        "download_bytes",
        "first_seen_at",
        "last_seen_at",
        "estimated_started_at",
        "router_reported_uptime_seconds",
        "ended_observed_at",
        "end_reason",
        "measured_intervals",
        "excluded_intervals",
        "actor",
        "actor_role",
        "action",
        "target",
        "outcome",
        "created_at",
        "revoked_at",
        "profile_available",
        "summary",
        "guidance",
        "latency_ms",
        "free_bytes",
        "total_bytes",
        "certificate_expires_at",
        "valid",
        "error",
    ];
    let mut lines = Vec::new();
    let no_measured = map.get("measured_intervals").and_then(Value::as_i64) == Some(0);
    for key in order {
        if no_measured && matches!(key, "upload_bytes" | "download_bytes") {
            continue;
        }
        if let Some(v) = map.get(key) {
            if key == "ended_observed_at" && v.is_null() {
                lines.push(format!(
                    "Observation: {}",
                    if collection == Some(true) {
                        "Open at last sample"
                    } else {
                        "Current state unknown"
                    }
                ));
            } else if let Some(label) = label(key) {
                lines.push(format!("{label}: {}", field(key, v)));
            }
        }
    }
    if no_measured {
        lines.push("Traffic: No measured intervals".into())
    }
    if lines.is_empty() {
        "No displayable fields. Use Full data for the returned details.".into()
    } else {
        lines.join("\n")
    }
}
fn list(out: &mut String, label: &str, items: &[Value], user: bool, collection: Option<bool>) {
    if items.is_empty() {
        out.push_str(&format!("\n\n{label}\nNo records in this result."));
        return;
    }
    let mut cards = Vec::new();
    let mut used = out.encode_utf16().count() + 120;
    let limit = if label == "Health checks" {
        5
    } else {
        MAX_ROWS
    };
    for item in items.iter().take(limit) {
        let text = card(item, user, collection);
        if used + text.encode_utf16().count() > MAX_TEXT - 100 {
            break;
        }
        used += text.encode_utf16().count() + 4;
        cards.push(text);
    }
    out.push_str(&format!("\n\n{label} • {} returned", items.len()));
    if cards.len() < items.len() {
        out.push_str(&format!(
            "\nShowing {} of {} returned",
            cards.len(),
            items.len()
        ))
    }
    for text in cards {
        out.push_str("\n\n");
        out.push_str(&text)
    }
}
pub(super) fn result(op: &Operation, value: &Value) -> String {
    let icon = if op.method == "GET" { "📋" } else { "✅" };
    let mut out = format!("{icon} {}", op.label);
    if matches!(op.path, "/usage" | "/connection-history") {
        out.push_str("\n\nℹ️ Sampled observations, not a complete connection log or billing total. Gaps and ambiguous counters are excluded. No destination tracking.")
    }
    if value.is_null() {
        out.push_str(if op.method == "GET" {
            "\n\nNo details returned."
        } else {
            "\n\nCompleted."
        });
        return out;
    }
    let users = if op.method == "GET" && op.path == "/vpn-users" {
        value
            .as_array()
            .or_else(|| value.get("users").and_then(Value::as_array))
    } else {
        None
    };
    if let Some(items) = users {
        out = format!("👥 VPN users · {} returned", items.len());
        let mut shown = 0;
        for item in items.iter().take(MAX_ROWS) {
            let text = card(item, true, None);
            if out.encode_utf16().count() + text.encode_utf16().count() > MAX_TEXT - 100 {
                break;
            }
            out.push_str("\n\n");
            out.push_str(&text);
            shown += 1;
        }
        if items.is_empty() {
            out.push_str("\n\nNo records in this result.")
        }
        if shown < items.len() {
            out.push_str(&format!(
                "\n\nShowing {shown} of {} returned. Full data contains this whole returned page.",
                items.len()
            ))
        }
        return bounded(out);
    }
    let Some(map) = value.as_object() else {
        out.push_str("\n\nDetails unavailable. Open Full data to inspect the returned result.");
        return out;
    };
    if op.method == "GET"
        && op.path == "/vpn-users/{username}/devices"
        && let Some(username) = map.get("username").and_then(Value::as_str)
    {
        out.push_str(&format!("\n\nAccount: {}", clean(username, 100)))
    }
    for key in [
        "days",
        "last_sample_at",
        "sampling_interval_seconds",
        "collection_available",
        "routeros_available",
        "issuance_available",
        "revocation_available",
        "checked_at",
        "cache_seconds",
        "read_only",
        "configured",
        "backend_ready",
        "applicable",
        "applied",
        "valid",
        "maximum_rows",
        "enabled",
        "recipient_username",
        "bot_username",
        "router_alerts",
        "storage_alerts",
        "certificate_alerts",
        "account_expiry_alerts",
        "storage_min_mib",
        "certificate_days",
        "account_expiry_days",
        "cooldown_minutes",
        "last_delivery_at",
        "last_delivery_status",
        "pending_count",
        "plan_id",
    ] {
        if let Some(v) = map.get(key) {
            out.push_str(&format!(
                "\n{}: {}",
                label(key).unwrap_or("Details"),
                field(key, v)
            ))
        }
    }
    if let Some(router) = map.get("router") {
        out.push_str("\n\n🖥 Router\n");
        out.push_str(&card(router, false, None))
    }
    let collection = map.get("collection_available").and_then(Value::as_bool);
    let mut has_list = false;
    for (key, title, user) in [
        ("vpn_users", "VPN users", true),
        ("users", "Users", op.path == "/vpn-users"),
        ("devices", "Devices", false),
        ("policies", "Policies", false),
        ("groups", "Groups", false),
        ("active_sessions", "Active sessions", false),
        ("observations", "Connection observations", false),
        ("events", "Audit events", false),
        ("checks", "Health checks", false),
        ("ovpn_servers", "VPN servers", false),
        ("rows", "Preview rows", false),
        ("daily", "UTC daily usage", false),
    ] {
        if let Some(items) = map.get(key).and_then(Value::as_array) {
            has_list = true;
            list(&mut out, title, items, user, collection)
        }
    }
    for (key, title) in [
        ("available_profiles", "Available profiles"),
        ("base_profiles", "Base profiles"),
        ("actions", "Proposed changes"),
        ("conflicts", "Conflicts"),
        ("notes", "Setup notes"),
    ] {
        if let Some(items) = map.get(key).and_then(Value::as_array) {
            out.push_str(&format!("\n\n{title} • {} returned", items.len()));
            if items.is_empty() {
                out.push_str("\nNone in this result.")
            }
            for item in items.iter().take(6) {
                out.push_str(&format!("\n• {}", scalar(item)))
            }
            if items.len() > 6 {
                out.push_str("\n… More in Full data.")
            }
        }
    }
    if !has_list
        && !map.contains_key("router")
        && map.keys().any(|k| {
            matches!(
                k.as_str(),
                "username" | "name" | "device_name" | "status" | "group_name" | "account_id"
            )
        })
    {
        out.push_str("\n\n");
        out.push_str(&card(
            value,
            op.method == "GET" && op.path == "/vpn-users",
            None,
        ))
    }
    if map.get("next_before").is_some_and(|v| !v.is_null())
        || map.get("next_after").is_some_and(|v| !v.is_null())
    {
        out.push_str("\n\nMore records exist beyond this returned page.")
    }
    if let Some(note) = map.get("coverage_note").and_then(Value::as_str) {
        out.push_str(&format!("\nCoverage: {}", clean(note, 180)))
    }
    if out == format!("{icon} {}", op.label) {
        out.push_str("\n\nNo displayable fields. Full data contains the returned details.")
    }
    bounded(out)
}
pub(super) fn preview(op: &Operation, prepared: &Prepared, body: &Value) -> String {
    let mut out = format!("📝 Review: {}\n\n", op.label);
    let path = prepared.path.split('?').next().unwrap_or("");
    let target = path.split('/').nth(2).filter(|v| !v.is_empty());
    if let Some(target) = target {
        out.push_str(&format!("Target: {}\n", clean(target, 128)))
    }
    if op.path.contains("{device_id}") {
        out.push_str(&format!(
            "Device ID: {}\n",
            clean(path.rsplit('/').next().unwrap_or("Unknown"), 128)
        ))
    }
    if prepared.account_id.is_some() {
        out.push_str("Account binding: Verified\n")
    }
    if let Some(map) = body.as_object() {
        for (key, value) in map {
            if key == "password_confirmation"
                || matches!(
                    key.as_str(),
                    "expected_account_id" | "expected_revision" | "revision"
                )
            {
                continue;
            }
            if key == "rows" {
                if let Some(rows) = value.as_array() {
                    out.push_str(&format!("Rows to preview: {}\n", rows.len()))
                }
                continue;
            }
            if key == "enabled" && op.path.ends_with("/state") {
                out.push_str(&format!(
                    "Access: {}\n",
                    flag(value, "Enabled", "Suspended")
                ));
                continue;
            }
            if let Some(label) = label(key) {
                out.push_str(&format!("{label}: {}\n", field(key, value)))
            }
        }
    }
    if op.method == "POST" && op.path == "/vpn-users" {
        out.push_str("Profile: Router's default profile\nInitial expiry: No expiry\nChange profile or expiry separately after creation.\n")
    }
    out.push_str("\nConfirm to send this request once. Cancel discards it.\nNo automatic retry. If a change times out, check current state before trying again. Password values stay hidden.");
    bounded(out)
}
pub(super) fn error(op: &Operation, status: axum::http::StatusCode) -> String {
    let reason = match status.as_u16() {
        401 => "API access is unavailable. The configured token may be revoked or expired.",
        403 => "This action is not permitted by the current API token.",
        404 => "The requested item was not found. Refresh the list before trying again.",
        409 => {
            "The item changed or this action conflicts with its current state. Refresh it first."
        }
        400 | 422 => "The details were not accepted. Review the field instructions and try again.",
        429 => "Too many requests. Wait a moment before trying again.",
        504 => {
            "The request timed out. A change may have completed; inspect current state before retrying."
        }
        _ => {
            "This operation is currently unavailable. Check Diagnostics or the portal for its current state."
        }
    };
    format!(
        "⚠️ {}\n\n{reason}\n\nNo automatic retry was made. HTTP {}.",
        op.label,
        status.as_u16()
    )
}

#[cfg(test)]
#[path = "telegram_management_format_tests.rs"]
mod tests;
