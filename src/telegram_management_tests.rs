use super::*;

const OWNER: i64 = 101;
const BOT: i64 = 9001;
fn token() -> String {
    format!("mtapi_{}_{}", "a".repeat(32), "b".repeat(64))
}
fn fresh_nonce() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}
fn manager() -> Manager {
    Manager::new(OWNER, Zeroizing::new(token()))
}
async fn fixture(scopes: &[&str]) -> AppState {
    let db = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::migrate!().run(&db).await.unwrap();
    let hash: String = Sha256::digest(token().as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    sqlx::query("INSERT INTO management_api_token(id,name,prefix,token_hash,scopes_json,created_at,expires_at) VALUES(?,'Telegram fixture','public',?,?,1,0)").bind("a".repeat(32)).bind(hash).bind(serde_json::to_string(scopes).unwrap()).execute(&db).await.unwrap();
    let notifications = Notifications::disabled();
    *notifications.bot_id.lock().await = Some(BOT);
    *notifications.test_io.lock().await = Some(TestIo::default());
    AppState {
        database: db,
        redis: None,
        routeros: None,
        owner_email: "owner@example.test".into(),
        owner_security: None,
        openvpn_public_host: "vpn.example.test".into(),
        profile_vault: None,
        device_backend: None,
        openvpn_setup: None,
        setup_token: Arc::new(Mutex::new(None)),
        account_lifecycle_lock: Arc::new(Mutex::new(())),
        routeros_setup_lock: Arc::new(Mutex::new(())),
        readiness: Arc::new(Mutex::new(None)),
        telegram: Arc::new(notifications),
        api_access: Arc::new(management_api::ApiAccess::default()),
        dummy_password_hash: String::new(),
    }
}
fn message(text: &str) -> Value {
    serde_json::json!({"update_id":10,"message":{"message_id":50,"date":now(),"from":{"id":OWNER,"is_bot":false,"username":"arbitrary_username"},"chat":{"id":OWNER,"type":"private"},"text":text}})
}
fn callback(nonce: &str, id: i64) -> Value {
    serde_json::json!({"update_id":11,"callback_query":{"id":"fixture-callback","from":{"id":OWNER,"is_bot":false},"message":{"message_id":id,"date":now(),"from":{"id":BOT,"is_bot":true},"chat":{"id":OWNER,"type":"private"}},"data":format!("m:{nonce}")}})
}
async fn calls(state: &AppState) -> Vec<(&'static str, Value)> {
    state
        .telegram
        .test_io
        .lock()
        .await
        .as_ref()
        .unwrap()
        .calls
        .clone()
}
async fn request_count(state: &AppState) -> i64 {
    sqlx::query_scalar("SELECT request_count FROM management_api_token")
        .fetch_one(&state.database)
        .await
        .unwrap()
}
fn prepared(index: usize, path: &str, body: Option<Value>) -> Prepared {
    Prepared {
        operation: index,
        path: path.into(),
        body: body.map(|v| Zeroizing::new(v.to_string())),
        account_id: None,
        idempotency: None,
    }
}
async fn control(manager: &Manager, nonce: &str, action: Action) {
    manager.controls.lock().await.insert(
        nonce.into(),
        Control {
            message_id: 75,
            expires: now() + 300,
            action,
        },
    );
}

#[test]
fn numeric_identity_private_sender_and_message_context_are_strict() {
    let good = message("/menu");
    assert!(authorized_input(&good, OWNER, BOT, now()).is_some());
    for (pointer, value) in [
        ("/message/from/id", serde_json::json!(102)),
        ("/message/chat/id", serde_json::json!(102)),
        ("/message/chat/type", serde_json::json!("group")),
        ("/message/from/is_bot", serde_json::json!(true)),
        ("/message/date", serde_json::json!(now() - 301)),
        ("/message/date", serde_json::json!(now() + 31)),
    ] {
        let mut bad = good.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert!(
            authorized_input(&bad, OWNER, BOT, now()).is_none(),
            "{pointer}"
        );
    }
    for key in [
        "sender_chat",
        "sender_business_bot",
        "business_connection_id",
        "guest_query_id",
        "guest_bot_caller_future_field",
        "via_bot",
        "forward_origin",
        "forward_from",
        "forward_from_chat",
        "is_automatic_forward",
        "edit_date",
        "message_thread_id",
        "direct_messages_topic",
        "external_reply",
    ] {
        let mut bad = good.clone();
        bad["message"][key] = serde_json::json!(false);
        assert!(authorized_input(&bad, OWNER, BOT, now()).is_none(), "{key}");
    }
    let mut renamed = good.clone();
    renamed["message"]["from"]["username"] = serde_json::json!("someone_else");
    assert!(authorized_input(&renamed, OWNER, BOT, now()).is_some());
    let mut forged = good;
    forged["message"]["from"]["id"] = serde_json::json!(999);
    forged["message"]["from"]["username"] = serde_json::json!("arbitrary_username");
    assert!(authorized_input(&forged, OWNER, BOT, now()).is_none());
}

#[test]
fn callback_requires_accessible_original_bot_message_private_owner_and_fresh_date() {
    let callback_nonce = fresh_nonce();
    let good = callback(&callback_nonce, 75);
    assert!(authorized_input(&good, OWNER, BOT, now()).is_some());
    for (pointer, value) in [
        ("/callback_query/from/id", serde_json::json!(102)),
        ("/callback_query/message/from/id", serde_json::json!(102)),
        ("/callback_query/message/date", serde_json::json!(0)),
        (
            "/callback_query/message/chat/type",
            serde_json::json!("channel"),
        ),
    ] {
        let mut bad = good.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert!(authorized_input(&bad, OWNER, BOT, now()).is_none());
    }
    for key in ["inline_message_id", "game_short_name"] {
        let mut bad = good.clone();
        bad["callback_query"][key] = serde_json::json!("x");
        assert!(authorized_input(&bad, OWNER, BOT, now()).is_none());
    }
    let mut forwarded = good.clone();
    forwarded["callback_query"]["message"]["forward_origin"] = serde_json::json!({});
    assert!(authorized_input(&forwarded, OWNER, BOT, now()).is_none());
    let mut edited = good;
    edited["edited_message"] = serde_json::json!({});
    assert!(authorized_input(&edited, OWNER, BOT, now()).is_none());
}

#[tokio::test]
async fn unauthorized_updates_only_ack_callbacks_and_never_authenticate_api_or_send_menus() {
    let callback_nonce = fresh_nonce();
    let state = fixture(&["groups:read"]).await;
    let manager = manager();
    let mut bad = callback(&callback_nonce, 75);
    bad["callback_query"]["from"]["id"] = serde_json::json!(999);
    manager.handle(&state, &bad, BOT).await;
    let mut bad = message("/menu");
    bad["message"]["from"]["id"] = serde_json::json!(999);
    manager.handle(&state, &bad, BOT).await;
    assert_eq!(request_count(&state).await, 0);
    let observed = calls(&state).await;
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0].0, "answerCallbackQuery");
    assert_eq!(observed[0].1["text"], "Unavailable");
}

#[tokio::test]
async fn menu_filters_current_api_scopes_and_real_api_rejects_revocation_expiry_and_rate() {
    let state = fixture(&["groups:read"]).await;
    let manager = manager();
    manager.handle(&state, &message("/menu"), BOT).await;
    let observed = calls(&state).await;
    let text = observed
        .iter()
        .filter(|(method, _)| *method == "sendMessage")
        .map(|(_, body)| body.to_string())
        .collect::<String>();
    assert!(text.contains("Groups & notes"));
    assert!(!text.contains("Server setup"));
    assert!(!text.contains("Policies"));
    let denied = manager
        .api(
            &state,
            "POST",
            "/user-groups",
            Some(r#"{"name":"Denied"}"#),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    sqlx::query("UPDATE management_api_token SET rate_window_started_at=unixepoch(),rate_window_count=10000").execute(&state.database).await.unwrap();
    assert_eq!(
        manager
            .api(&state, "GET", "/info", None, None, None)
            .await
            .unwrap()
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );
    sqlx::query("UPDATE management_api_token SET expires_at=1")
        .execute(&state.database)
        .await
        .unwrap();
    assert!(manager.scopes(&state).await.is_err());
    sqlx::query("UPDATE management_api_token SET expires_at=0,revoked_at=unixepoch()")
        .execute(&state.database)
        .await
        .unwrap();
    assert!(manager.scopes(&state).await.is_err());
}

#[tokio::test]
async fn nonce_is_bound_single_use_and_consumed_before_write_or_send_failure() {
    let callback_nonce = fresh_nonce();
    let state = fixture(&["groups:write"]).await;
    let manager = manager();
    control(
        &manager,
        &callback_nonce,
        Action::Confirm(prepared(
            18,
            "/user-groups",
            Some(serde_json::json!({"name":"Created once"})),
        )),
    )
    .await;
    manager
        .handle(&state, &callback(&callback_nonce, 76), BOT)
        .await;
    assert!(manager.controls.lock().await.contains_key(&callback_nonce));
    assert_eq!(request_count(&state).await, 0);
    state
        .telegram
        .test_io
        .lock()
        .await
        .as_mut()
        .unwrap()
        .fail_send = true;
    manager
        .handle(&state, &callback(&callback_nonce, 75), BOT)
        .await;
    assert!(!manager.controls.lock().await.contains_key(&callback_nonce));
    manager
        .handle(&state, &callback(&callback_nonce, 75), BOT)
        .await;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM vpn_user_group")
        .fetch_one(&state.database)
        .await
        .unwrap();
    assert_eq!(count, 1);
    let writes:i64=sqlx::query_scalar("SELECT count(*) FROM portal_audit_event WHERE action='api_request' AND metadata='POST /user-groups'").fetch_one(&state.database).await.unwrap();
    assert_eq!(writes, 1);
}

#[tokio::test]
async fn expired_restart_and_cancelled_controls_cannot_dispatch() {
    let callback_nonce_1 = fresh_nonce();
    let callback_nonce_2 = fresh_nonce();
    let callback_nonce_3 = fresh_nonce();
    let state = fixture(&["groups:write"]).await;
    let manager = manager();
    control(&manager, &callback_nonce_1, Action::Operation(18)).await;
    manager
        .controls
        .lock()
        .await
        .get_mut(&callback_nonce_1)
        .unwrap()
        .expires = now() - 1;
    manager.prompt.lock().await.replace(Prompt {
        message_id: 2,
        expires: now() - 1,
        operation: 2,
    });
    manager.expire().await;
    assert!(manager.prompt.lock().await.is_none());
    assert!(manager.controls.lock().await.is_empty());
    manager
        .handle(&state, &callback(&callback_nonce_1, 75), BOT)
        .await;
    Manager::new(OWNER, Zeroizing::new(token()))
        .handle(&state, &callback(&callback_nonce_1, 75), BOT)
        .await;
    assert_eq!(request_count(&state).await, 0);
    control(
        &manager,
        &callback_nonce_3,
        Action::Confirm(prepared(
            18,
            "/user-groups",
            Some(serde_json::json!({"name":"Never"})),
        )),
    )
    .await;
    control(&manager, &callback_nonce_2, Action::Cancel).await;
    manager
        .handle(&state, &callback(&callback_nonce_2, 75), BOT)
        .await;
    assert!(
        !manager
            .controls
            .lock()
            .await
            .contains_key(&callback_nonce_3)
    );
}

#[tokio::test]
async fn failed_or_revoked_mutations_are_not_retried_or_resurrected() {
    let callback_nonce_1 = fresh_nonce();
    let callback_nonce_2 = fresh_nonce();
    let state = fixture(&["users:write"]).await;
    let manager = manager();
    control(
        &manager,
        &callback_nonce_1,
        Action::Confirm(prepared(5, "/vpn-users/missing", None)),
    )
    .await;
    manager
        .handle(&state, &callback(&callback_nonce_1, 75), BOT)
        .await;
    manager
        .handle(&state, &callback(&callback_nonce_1, 75), BOT)
        .await;
    let writes:i64=sqlx::query_scalar("SELECT count(*) FROM portal_audit_event WHERE action='api_request' AND metadata='DELETE /vpn-users/{username}'").fetch_one(&state.database).await.unwrap();
    assert_eq!(writes, 1);
    control(
        &manager,
        &callback_nonce_2,
        Action::Confirm(prepared(5, "/vpn-users/missing", None)),
    )
    .await;
    sqlx::query("UPDATE management_api_token SET revoked_at=unixepoch()")
        .execute(&state.database)
        .await
        .unwrap();
    manager
        .handle(&state, &callback(&callback_nonce_2, 75), BOT)
        .await;
    assert!(
        !manager
            .controls
            .lock()
            .await
            .contains_key(&callback_nonce_2)
    );
    assert!(
        calls(&state)
            .await
            .iter()
            .filter(|(m, _)| *m == "sendMessage")
            .any(|(_, b)| b["text"].as_str().unwrap().contains("No automatic retry"))
    );
}

#[tokio::test]
async fn forms_bind_immutable_account_and_revision_and_password_preview_never_echoes() {
    let state = fixture(&[
        "users:password",
        "users:write",
        "groups:read",
        "groups:write",
    ])
    .await;
    let manager = manager();
    sqlx::query("INSERT INTO vpn_account(username,email,password_hash,routeros_id,account_id) VALUES('fixture','user@example.test','hash','*1','immutable-account')").execute(&state.database).await.unwrap();
    let scopes = manager.scopes(&state).await.unwrap();
    let value = guided_form(9, "fixture\nprivate-fixture-password-947").unwrap();
    let prepared = manager.prepare(&state, 9, value, &scopes).await.unwrap();
    assert_eq!(prepared.account_id.as_deref(), Some("immutable-account"));
    manager.review_or_run(&state, prepared).await.unwrap();
    let observed = calls(&state).await;
    let serialized = serde_json::to_string(&observed).unwrap();
    assert!(!serialized.contains("private-fixture-password-947"));
    assert!(serialized.contains("[hidden]"));
    let p=manager.prepare(&state,23,serde_json::json!({"args":{"username":"fixture"},"body":{"notes":"<script>plain note</script>","group_id":null}}),&scopes).await.unwrap();
    let body: Value = serde_json::from_str(p.body.as_ref().unwrap()).unwrap();
    assert_eq!(body["expected_account_id"], "immutable-account");
    assert!(body["expected_revision"].is_i64());
    let reply = manager
        .api(
            &state,
            "PATCH",
            "/vpn-users/fixture/state",
            Some(r#"{"enabled":false}"#),
            Some("replaced-account"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(reply.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn password_input_is_deleted_before_preview_and_wrong_reply_target_cannot_supply_it() {
    let callback_nonce = fresh_nonce();
    let state = fixture(&["users:password", "groups:read"]).await;
    let manager = manager();
    sqlx::query("INSERT INTO vpn_account(username,email,password_hash,routeros_id,account_id) VALUES('fixture','user@example.test','hash','*1','immutable-account')").execute(&state.database).await.unwrap();
    manager.prompt.lock().await.replace(Prompt {
        message_id: 75,
        expires: now() + 300,
        operation: 9,
    });
    let mut form = message("fixture\nprivate-password-not-echoed");
    form["message"]["reply_to_message"] =
        callback(&callback_nonce, 76)["callback_query"]["message"].clone();
    manager.handle(&state, &form, BOT).await;
    assert_eq!(request_count(&state).await, 0);
    form["message"]["reply_to_message"]["message_id"] = serde_json::json!(75);
    manager.handle(&state, &form, BOT).await;
    let observed = calls(&state).await;
    assert_eq!(observed[0].0, "deleteMessage");
    assert!(
        !serde_json::to_string(&observed)
            .unwrap()
            .contains("private-password-not-echoed")
    );
    assert!(manager.prompt.lock().await.is_none());
}

#[tokio::test]
async fn durable_checkpoint_rejects_replay_and_survives_restart_without_commands_in_database() {
    let callback_nonce = fresh_nonce();
    let state = fixture(&["groups:read"]).await;
    let initial: (i64, i64, i64, i64, i64) = sqlx::query_as("SELECT * FROM telegram_update_cursor")
        .fetch_one(&state.database)
        .await
        .unwrap();
    assert_eq!(initial, (1, 0, 0, 0, 0));
    sqlx::query("UPDATE telegram_update_cursor SET initialized=1,bot_id=?,last_update_at=?")
        .bind(BOT)
        .bind(now())
        .execute(&state.database)
        .await
        .unwrap();
    assert!(
        checkpoint_update(&state.database, BOT, 10, now())
            .await
            .unwrap()
    );
    assert!(
        !checkpoint_update(&state.database, BOT, 10, now())
            .await
            .unwrap()
    );
    assert!(
        !checkpoint_update(&state.database, BOT + 1, 11, now())
            .await
            .unwrap()
    );
    let persisted: i64 = sqlx::query_scalar("SELECT next_offset FROM telegram_update_cursor")
        .fetch_one(&state.database)
        .await
        .unwrap();
    assert_eq!(persisted, 11);
    let fresh_manager = manager();
    fresh_manager
        .handle(&state, &callback(&callback_nonce, 75), BOT)
        .await;
    assert_eq!(request_count(&state).await, 0);
}

#[tokio::test]
async fn checkpoint_failure_discards_batch_before_pairing_or_management_and_shared_poll_matches_pairing()
 {
    let state = fixture(&["groups:read"]).await;
    sqlx::query("UPDATE telegram_update_cursor SET initialized=1,bot_id=?,last_update_at=?")
        .bind(BOT)
        .bind(now())
        .execute(&state.database)
        .await
        .unwrap();
    *state.telegram.pairing.lock().await = Some(PairChallenge {
        id: "pair".into(),
        digest: credential_stamp("pair-code"),
        binding: "browser".into(),
        created_at: now(),
        expires_at: now() + 300,
        generation: 1,
        offset: 0,
        recipient: None,
        next_check_at: 0,
    });
    state.telegram.test_io.lock().await.as_mut().unwrap().updates.push_back(serde_json::json!([message("/start pair-code"),{"update_id":11,"message":message("/menu")["message"].clone()}]));
    sqlx::query("CREATE TRIGGER reject_update_cursor BEFORE UPDATE ON telegram_update_cursor BEGIN SELECT RAISE(FAIL,'fixture'); END").execute(&state.database).await.unwrap();
    assert!(poll_updates(&state).await.is_err());
    assert!(
        state
            .telegram
            .pairing
            .lock()
            .await
            .as_ref()
            .unwrap()
            .recipient
            .is_none()
    );
    assert_eq!(request_count(&state).await, 0);
    assert!(calls(&state).await.iter().all(|(m, _)| *m == "getUpdates"));
    sqlx::query("DROP TRIGGER reject_update_cursor")
        .execute(&state.database)
        .await
        .unwrap();
    state.telegram.test_io.lock().await.as_mut().unwrap().updates.push_back(serde_json::json!([message("/start pair-code"),{"update_id":11,"message":message("/menu")["message"].clone()}]));
    let updates = poll_updates(&state).await.unwrap();
    assert_eq!(updates.len(), 2);
    assert_eq!(
        state
            .telegram
            .pairing
            .lock()
            .await
            .as_ref()
            .unwrap()
            .recipient
            .as_ref()
            .unwrap()
            .chat_id,
        OWNER.to_string()
    );
    let manager = manager();
    for update in updates {
        manager.handle(&state, &update, BOT).await;
    }
    assert_eq!(request_count(&state).await, 1);
    let offset: i64 = sqlx::query_scalar("SELECT next_offset FROM telegram_update_cursor")
        .fetch_one(&state.database)
        .await
        .unwrap();
    assert_eq!(offset, 12);
}

#[tokio::test]
async fn fresh_bot_or_week_idle_initialization_discards_backlog_without_executing() {
    for (bot, last) in [(0, 0), (BOT + 1, now()), (BOT, now() - 7 * 86400)] {
        let state = fixture(&["groups:read"]).await;
        sqlx::query("UPDATE telegram_update_cursor SET initialized=1,next_offset=500,bot_id=?,last_update_at=?").bind(bot).bind(last).execute(&state.database).await.unwrap();
        state
            .telegram
            .test_io
            .lock()
            .await
            .as_mut()
            .unwrap()
            .updates
            .push_back(
                serde_json::json!([{"update_id":5,"message":message("/menu")["message"].clone()}]),
            );
        initialize_cursor(&state).await.unwrap();
        assert_eq!(request_count(&state).await, 0);
        let observed = calls(&state).await;
        assert_eq!(observed.len(), 1);
        assert_eq!(observed[0].1["offset"], -1);
        let cursor: (i64, i64) =
            sqlx::query_as("SELECT next_offset,bot_id FROM telegram_update_cursor")
                .fetch_one(&state.database)
                .await
                .unwrap();
        assert_eq!(cursor, (6, BOT));
    }
}

#[test]
fn guided_common_forms_redaction_and_catalog_are_bounded_and_do_not_select_arbitrary_routes() {
    assert_eq!(
        guided_form(7, "fixture\nsuspend").unwrap()["body"]["enabled"],
        false
    );
    assert_eq!(
        guided_form(8, "fixture\nnever").unwrap()["body"]["expires_at"],
        Value::Null
    );
    assert!(guided_form(8, "fixture\n-1").is_err());
    let mut value = serde_json::json!({"password":"secret-a","nested":{"access_token":"secret-b","notes":"<b>plain text</b>"}});
    redact(&mut value);
    assert!(!value.to_string().contains("secret-a"));
    assert!(!value.to_string().contains("secret-b"));
    assert_eq!(value["nested"]["notes"], "<b>plain text</b>");
    assert_eq!(OPERATIONS.len(), 35);
    assert_eq!(CATEGORIES.len(), 9);
    for op in OPERATIONS {
        assert!(
            !op.path.starts_with("/owner")
                && !op.path.contains("/pair")
                && !op.path.contains("profile/download")
        );
        if !op.example.is_empty() {
            assert!(
                serde_json::from_str::<Value>(op.example).is_ok(),
                "{}",
                op.label
            );
        }
    }
    for id in [
        "0",
        "-1",
        "+101",
        "0101",
        "101 ",
        "nullcx",
        "9223372036854775808",
    ] {
        assert!(positive_id(id).is_none());
    }
    assert_eq!(positive_id("101"), Some(101));
    assert!(!valid_segment("../owner"));
    assert_eq!(
        encode_query("note & 日本"),
        "note%20%26%20%E6%97%A5%E6%9C%AC"
    );
}

#[test]
fn management_api_token_reader_accepts_only_bounded_regular_canonical_file_content() {
    let root = std::env::temp_dir().join(format!("telegram-management-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&root).unwrap();
    let path = root.join("fixture-token");
    for value in [
        token(),
        format!("{}\n", token()),
        format!("{}\r\n", token()),
    ] {
        std::fs::write(&path, value).unwrap();
        assert!(read_api_token(&path).is_ok());
    }
    for value in [
        "x".repeat(257),
        "https://example.test".into(),
        format!(" {}", token()),
        format!("{}\nextra", token()),
        format!("mtapi_{}_{}", "é".repeat(16), "b".repeat(64)),
    ] {
        std::fs::write(&path, value).unwrap();
        assert!(read_api_token(&path).is_err());
    }
    assert!(read_api_token(&root).is_err());
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_dir(&root).unwrap();
}

#[tokio::test]
async fn menus_hide_writes_without_immutable_target_or_revision_read_permissions() {
    let state = fixture(&["users:write"]).await;
    let manager = manager();
    let scopes = vec!["users:write".to_owned()];
    manager.menu(&state, Some(0), &scopes).await.unwrap();
    let output = serde_json::to_string(&calls(&state).await).unwrap();
    assert!(output.contains("Add user"));
    assert!(!output.contains("Delete user"));
    assert!(!output.contains("Suspend / activate"));
    assert!(
        manager
            .prepare(
                &state,
                5,
                serde_json::json!({"args":{"username":"fixture"}}),
                &scopes
            )
            .await
            .is_err()
    );
    assert!(permitted(
        &OPERATIONS[5],
        &["users:write".into(), "groups:read".into()]
    ));
    assert!(!permitted(&OPERATIONS[19], &["groups:write".into()]));
    assert!(!permitted(&OPERATIONS[33], &["telegram:write".into()]));
    assert!(permitted(
        &OPERATIONS[33],
        &["telegram:write".into(), "telegram:read".into()]
    ));
}

#[tokio::test]
async fn backpressure_cancels_pending_actions_and_still_attempts_private_form_deletion() {
    let callback_nonce_1 = fresh_nonce();
    let callback_nonce_2 = fresh_nonce();
    let callback_nonce_3 = fresh_nonce();
    let state = fixture(&["users:password", "groups:read"]).await;
    let manager = manager();
    *manager.admission.lock().await = (now(), 30);
    control(
        &manager,
        &callback_nonce_3,
        Action::Confirm(prepared(
            9,
            "/vpn-users/fixture/password",
            Some(serde_json::json!({"password":"retained-secret"})),
        )),
    )
    .await;
    *manager.prompt.lock().await = Some(Prompt {
        message_id: 75,
        expires: now() + 300,
        operation: 9,
    });
    let mut form = message("fixture\nprivate-form-secret");
    form["message"]["reply_to_message"] =
        callback(&callback_nonce_1, 75)["callback_query"]["message"].clone();
    manager.handle(&state, &form, BOT).await;
    assert!(manager.controls.lock().await.is_empty());
    assert!(manager.prompt.lock().await.is_none());
    assert_eq!(request_count(&state).await, 0);
    let observed = calls(&state).await;
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0].0, "deleteMessage");
    assert!(!serde_json::to_string(&observed).unwrap().contains("secret"));
    control(&manager, &callback_nonce_2, Action::Cancel).await;
    manager
        .handle(&state, &callback(&callback_nonce_2, 75), BOT)
        .await;
    assert!(manager.controls.lock().await.is_empty());
    assert_eq!(request_count(&state).await, 0);
}
