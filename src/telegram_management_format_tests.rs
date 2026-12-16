use super::super::{OPERATIONS, redact};
use super::*;
use serde_json::json;

#[test]
fn pixel_card_separates_connection_access_and_expiry() {
    let value = json!([{"username":"pixel","profile":"default","active":false,"enabled":true,"expires_at":null,"managed_by_portal":true,"service":"ovpn"}]);
    let text = result(&OPERATIONS[1], &value);
    assert_eq!(
        text,
        "👥 VPN users · 1 returned\n\n⚪ pixel\nConnection: Offline · Access: Enabled\nProfile: default\nExpiry: No expiry\nManaged by portal"
    );
    assert_eq!(
        result(&OPERATIONS[1], &json!({"users":value})),
        text,
        "The real API wraps the user list in an object"
    );
    let suspended = result(
        &OPERATIONS[1],
        &json!([{"username":"same","enabled":false,"active":true,"expires_at":0}]),
    );
    assert!(suspended.contains("Connection: Online · Access: Suspended"));
    assert!(suspended.contains("Expiry: Unknown"));
    let missing = result(
        &OPERATIONS[1],
        &json!([{"username":"missing","enabled":1,"active":0}]),
    );
    assert!(missing.contains("Connection: Unknown · Access: Unknown"));
    assert!(missing.contains("Expiry: Unknown"));
    let unmanaged = result(
        &OPERATIONS[1],
        &json!([{"username":"external","enabled":true,"active":false,"expires_at":null,"managed_by_portal":false}]),
    );
    assert!(unmanaged.contains("Expiry: Not reported"));
    assert!(!unmanaged.contains("No expiry"));
}
#[test]
fn decimal_traffic_is_exact_at_threshold_and_handles_u64_large_values() {
    assert_eq!(bytes(&json!("0")), "0 GB");
    assert_eq!(bytes(&json!("1")), "<0.001 GB");
    assert_eq!(bytes(&json!("999999999999")), "999.999 GB");
    assert_eq!(bytes(&json!("1000000000000")), "1.000 TB");
    assert_eq!(bytes(&json!("18446744073709551615")), "18446744.073 TB");
    for bad in [
        Value::Null,
        json!(-1),
        json!("-1"),
        json!("NaN"),
        json!(1.5),
    ] {
        assert_eq!(bytes(&bad), "Unknown")
    }
    assert_eq!(duration(&json!(3661), 1), "1h 1m 1s");
    assert_eq!(duration(&json!(0), 1), "0s");
}
#[test]
fn dates_unknown_values_policy_inheritance_and_unavailable_diagnostics_stay_truthful() {
    assert_eq!(timestamp(&Value::Null, "No expiry"), "No expiry");
    assert_eq!(timestamp(&json!(1), "No expiry"), "1970-01-01 00:00:01 UTC");
    assert_eq!(timestamp(&json!(i64::MAX), "No expiry"), "Unknown");
    let text = result(
        &OPERATIONS[13],
        &json!({"policies":[{"name":"Staff","status":"drifted","upload_mbps":null,"download_mbps":100,"session_minutes":60}],"base_profiles":[],"routeros_available":false}),
    );
    assert!(text.contains("Status: drifted"));
    assert!(text.contains("Inherited from base profile"));
    assert!(text.contains("100 Mbps"));
    assert!(text.contains("1h"));
    assert!(!text.contains("unlimited"));
    let health = result(
        &OPERATIONS[28],
        &json!({"checks":[{"component":"certificate","status":"unavailable","summary":"Not configured","latency_ms":null}],"checked_at":1,"read_only":true,"cache_seconds":15}),
    );
    assert!(health.contains("Status: unavailable"));
    assert!(health.contains("Latency: Not available"));
    assert!(!health.contains("0 ms"));
}
#[test]
fn sampled_observation_qualifiers_survive_large_results_and_daily_dates_are_present() {
    let rows:Vec<_>=(0..100).map(|i|json!({"username":format!("user{i}"),"source_ip":"192.0.2.1","assigned_ip":"198.51.100.1","first_seen_at":1,"last_seen_at":2,"ended_observed_at":null,"upload_bytes":"0","download_bytes":"0","measured_intervals":0,"excluded_intervals":10})).collect();
    let text = result(
        &OPERATIONS[25],
        &json!({"observations":rows,"collection_available":false,"next_before":50}),
    );
    assert!(text.encode_utf16().count() <= MAX_TEXT);
    assert!(text.contains("Sampled observations"));
    assert!(text.contains("No destination tracking"));
    assert!(text.contains("Current state unknown"));
    assert!(text.contains("Traffic: No measured intervals"));
    assert!(!text.contains("Upload: 0 GB"));
    assert!(!text.contains("Online"));
    assert!(text.contains("100 returned"));
    let daily = result(
        &OPERATIONS[24],
        &json!({"users":[],"daily":[{"username":"u","day":"2026-12-16","upload_bytes":"1000000000","download_bytes":"0"}],"last_sample_at":null,"sampling_interval_seconds":30}),
    );
    assert!(daily.contains("Day (UTC): 2026-12-16"));
    assert!(daily.contains("Last sample: Not available"));
    assert!(daily.contains("Sample interval: 30s"));
}
#[test]
fn known_fields_only_and_control_characters_cannot_spoof_labels_or_inject_parse_mode() {
    let text = result(
        &OPERATIONS[22],
        &json!({"username":"alice\nAdmin: yes\u{202e}","notes":"<b>literal</b>\r\nAccess: Enabled\t\u{2066}test","unknown_new_field":"never automatically displayed","group_name":null}),
    );
    assert!(text.contains("<b>literal</b> Access: Enabled test"));
    assert!(!text.contains("\nAccess: Enabled"));
    assert!(!text.contains('\u{202e}'));
    assert!(!text.contains("never automatically displayed"));
    assert!(text.contains("Group: Ungrouped"));
    let long = result(
        &OPERATIONS[17],
        &json!({"groups":[{"id":"id","name":"🌍".repeat(5000),"member_count":0,"revision":1}]}),
    );
    assert!(long.encode_utf16().count() <= MAX_TEXT);
    assert!(long.contains('…'));
    assert!(long.contains("Members: 0"));
}
#[test]
fn previews_bind_device_target_and_hide_one_password_field_recursively() {
    let p = Prepared {
        operation: 12,
        path: "/vpn-users/alice/devices/device-123".into(),
        body: None,
        account_id: Some("immutable".into()),
        idempotency: None,
    };
    let text = preview(&OPERATIONS[12], &p, &Value::Null);
    assert!(text.contains("Target: alice"));
    assert!(text.contains("Device ID: device-123"));
    assert!(text.contains("Account binding: Verified"));
    let mut body = json!({"username":"alice","email":"a@example.test","password":"private-password","password_confirmation":"private-password","nested":{"private-Key":"other-private","Authorization":"Bearer private"}});
    redact(&mut body);
    let p = Prepared {
        operation: 2,
        path: "/vpn-users".into(),
        body: None,
        account_id: None,
        idempotency: None,
    };
    let text = preview(&OPERATIONS[2], &p, &body);
    assert_eq!(text.matches("Password:").count(), 1);
    assert!(text.contains("Password: [hidden]"));
    assert!(!text.contains("private-password"));
    assert!(text.contains("Initial expiry: No expiry"));
    let export = body.to_string();
    assert!(!export.contains("other-private"));
    assert!(!export.contains("Bearer private"));
}
#[test]
fn every_operation_has_bounded_empty_success_and_error_views_without_raw_json() {
    assert_eq!(OPERATIONS.len(), 35);
    for op in OPERATIONS {
        for value in [
            Value::Null,
            json!({}),
            json!({"username":"example","status":"active"}),
        ] {
            let text = result(op, &value);
            assert!(!text.is_empty());
            assert!(text.encode_utf16().count() <= MAX_TEXT);
            assert!(!text.contains("{\""));
        }
        for code in [400, 401, 403, 404, 409, 429, 503, 504] {
            let text = error(op, axum::http::StatusCode::from_u16(code).unwrap());
            assert!(text.contains("No automatic retry"));
            assert!(text.contains(&format!("HTTP {code}")));
        }
    }
    for index in [1, 10, 13, 17, 21, 24, 25, 26, 28] {
        let value = match index {
            1 => json!([]),
            10 => json!({"devices":[]}),
            13 => json!({"policies":[]}),
            17 => json!({"groups":[]}),
            21 | 24 => json!({"users":[]}),
            25 => json!({"observations":[]}),
            26 => json!({"events":[]}),
            _ => json!({"checks":[]}),
        };
        assert!(result(&OPERATIONS[index], &value).contains("No records in this result."));
    }
}
#[test]
fn setup_and_notification_cards_do_not_invent_effects_or_delivery() {
    let devices = result(&OPERATIONS[10], &json!({"username":"pixel","devices":[]}));
    assert!(devices.contains("Account: pixel"));
    assert!(devices.contains("No records in this result"));
    let setup = result(
        &OPERATIONS[31],
        &json!({"backend_ready":true,"applied":false}),
    );
    assert!(setup.contains("Applied: No"));
    assert!(!setup.contains("changes applied"));
    let rules = result(
        &OPERATIONS[32],
        &json!({"enabled":true,"storage_min_mib":128,"cooldown_minutes":60,"last_delivery_at":null,"pending_count":0,"router_alerts":false}),
    );
    assert!(rules.contains("Storage threshold (MiB): 128"));
    assert!(rules.contains("Alert cooldown: 1h"));
    assert!(rules.contains("Last delivery: Not available"));
    assert!(rules.contains("Pending alerts: 0"));
    assert!(rules.contains("Enabled: Yes"));
    assert!(!rules.contains("Access:"));
    let health = result(
        &OPERATIONS[28],
        &json!({"checks":[{"component":"routeros","status":"ok"},{"component":"redis","status":"ok"},{"component":"database","status":"ok"},{"component":"storage","status":"ok"},{"component":"certificate","status":"unknown"}]}),
    );
    assert!(health.contains("Component: certificate"));
    assert!(!health.contains("Showing 4 of 5"));
}
