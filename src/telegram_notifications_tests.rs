use super::*;

async fn database() -> SqlitePool {
    let database = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::migrate!().run(&database).await.unwrap();
    database
}
fn state(database: SqlitePool) -> AppState {
    AppState {
        database,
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
        dummy_password_hash: String::new(),
        telegram: Arc::new(Notifications::disabled()),
        api_access: Arc::new(crate::management_api::ApiAccess::default()),
    }
}
async fn session(role: Option<&str>) -> Session {
    let session = Session::new(None, Arc::new(tower_sessions::MemoryStore::default()), None);
    if let Some(role) = role {
        session.insert(SESSION_ROLE, role).await.unwrap();
        session
            .insert(SESSION_USER_ID, "fixture@example.test")
            .await
            .unwrap();
    }
    session
        .insert("owner_authenticated_at", now())
        .await
        .unwrap();
    session.insert(SESSION_CSRF, "fixture-csrf").await.unwrap();
    session
}
fn csrf() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(CSRF_HEADER, HeaderValue::from_static("fixture-csrf"));
    headers
}
fn request() -> SettingsRequest {
    SettingsRequest {
        revision: 1,
        enabled: false,
        router_alerts: true,
        storage_alerts: true,
        certificate_alerts: true,
        account_expiry_alerts: true,
        storage_min_mib: 64,
        certificate_days: 30,
        account_expiry_days: 7,
        cooldown_minutes: 60,
        recipient_pairing_id: None,
    }
}
fn condition(active: bool) -> Condition {
    Condition {
        key: "routeros",
        active,
        body: "Router unavailable.".into(),
        recovery: Some("Router recovered."),
    }
}
async fn bodies(db: &SqlitePool) -> Vec<String> {
    sqlx::query_scalar("SELECT body FROM telegram_notification_outbox ORDER BY id")
        .fetch_all(db)
        .await
        .unwrap()
}

#[test]
fn token_and_recipient_validation_rejects_urls_usernames_and_injections() {
    assert!(valid_token("123456:AAAAAAAAAAAAAAAAAAAA_BBBBBBBB-CCCCCCC"));
    for token in [
        "https://example.test",
        "123:short",
        "1:a/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "1:secret\nAAAAAAAAAAAAAAAAAAAAAAAAA",
        "1:AAAAAAAAAAAAAAAAAAAA?query=x",
    ] {
        assert!(!valid_token(token));
    }
    for id in [
        "@nullcx",
        "-100123",
        "0",
        "01",
        "+1",
        "1.0",
        "https://example.test",
        "9223372036854775808",
    ] {
        assert!(!valid_chat_id(id));
    }
    assert!(valid_chat_id("123456789"));
    assert!(!valid_bot_username("bot/anything"));
}

#[test]
fn token_file_is_bounded_regular_and_trimmed() {
    let dir = std::env::temp_dir().join(format!("telegram-token-fixture-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("token");
    std::fs::write(&path, "123456:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n").unwrap();
    assert!(read_token(&path).is_ok());
    std::fs::write(&path, vec![b'a'; 1025]).unwrap();
    assert!(read_token(&path).is_err());
    assert!(read_token(&dir).is_err());
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn thresholds_are_strict_and_unknown_input_is_rejected() {
    let mut settings = request();
    assert!(validate_settings(&settings).is_ok());
    settings.storage_min_mib = 63;
    assert!(validate_settings(&settings).is_err());
    settings = request();
    settings.cooldown_minutes = 14;
    assert!(validate_settings(&settings).is_err());
    settings = request();
    settings.account_expiry_days = 31;
    assert!(validate_settings(&settings).is_err());
    assert!(
        serde_json::from_value::<SettingsRequest>(
            serde_json::json!({"enabled":false,"chat_id":"123","token":"secret"})
        )
        .is_err()
    );
}

#[test]
fn telegram_responses_are_bounded_and_errors_never_retain_raw_details() {
    let secret = "https://api.telegram.org/bot123456:SECRET/getMe";
    let reply = serde_json::json!({"ok":false,"error_code":403,"description":secret});
    let error = parse_reply(StatusCode::OK, &serde_json::to_vec(&reply).unwrap()).unwrap_err();
    assert!(error.permanent);
    assert!(!format!("{error:?}").contains(secret));
    let reply = serde_json::json!({"ok":false,"error_code":429,"parameters":{"retry_after":7200},"description":secret});
    let error = parse_reply(
        StatusCode::TOO_MANY_REQUESTS,
        &serde_json::to_vec(&reply).unwrap(),
    )
    .unwrap_err();
    assert_eq!(error.retry_after, 7200);
    assert!(!error.permanent);
    assert!(parse_reply(StatusCode::OK, &vec![b'a'; MAX_REPLY_BYTES + 1]).is_err());
    assert!(parse_reply(StatusCode::OK, b"{broken json").is_err());
    assert_eq!(
        parse_reply(StatusCode::OK, b"{\"ok\":true,\"result\":{\"id\":1}}").unwrap()["id"],
        1
    );
}

#[tokio::test]
async fn owner_only_endpoints_require_recent_auth_and_explicit_csrf() {
    let state = state(database().await);
    for role in [None, Some("client"), Some("operator"), Some("viewer")] {
        let session = session(role).await;
        assert!(
            settings(State(state.clone()), session.clone())
                .await
                .is_err()
        );
        assert!(
            update(
                State(state.clone()),
                session.clone(),
                csrf(),
                Json(request())
            )
            .await
            .is_err()
        );
        assert!(
            test_message(State(state.clone()), session.clone(), csrf())
                .await
                .is_err()
        );
        assert!(
            pair(State(state.clone()), session.clone(), csrf())
                .await
                .is_err()
        );
        assert!(
            pair_check(
                State(state.clone()),
                session,
                csrf(),
                Json(PairRequest {
                    pairing_id: "anything".into()
                })
            )
            .await
            .is_err()
        );
    }
    let owner = session(Some("owner")).await;
    assert!(settings(State(state.clone()), owner.clone()).await.is_ok());
    assert_eq!(
        update(
            State(state.clone()),
            owner.clone(),
            HeaderMap::new(),
            Json(request())
        )
        .await
        .err()
        .unwrap()
        .1
        .0
        .error,
        "csrf_token_invalid"
    );
    owner
        .insert("owner_authenticated_at", now() - 301)
        .await
        .unwrap();
    assert_eq!(
        update(State(state), owner, csrf(), Json(request()))
            .await
            .err()
            .unwrap()
            .1
            .0
            .error,
        "owner_reauthentication_required"
    );
}

#[tokio::test]
async fn settings_do_not_expose_secrets_and_cannot_enable_without_setup() {
    let state = state(database().await);
    let owner = session(Some("owner")).await;
    let response = settings(State(state.clone()), owner.clone())
        .await
        .ok()
        .unwrap()
        .0;
    let json = serde_json::to_string(&response).unwrap();
    assert!(json.contains("\"token_configured\":false"));
    assert!(!json.contains("https://api.telegram.org"));
    assert!(!json.contains("TELEGRAM_BOT_TOKEN_FILE"));
    let mut request = request();
    request.enabled = true;
    assert_eq!(
        update(State(state), owner, csrf(), Json(request))
            .await
            .err()
            .unwrap()
            .1
            .0
            .error,
        "telegram_setup_required"
    );
}

#[test]
fn pairing_matches_only_recent_private_same_sender_and_exact_one_time_code() {
    let challenge = PairChallenge {
        id: "pair-id".into(),
        digest: credential_stamp("a-random-code"),
        binding: "binding".into(),
        created_at: 100,
        expires_at: 700,
        generation: 1,
        offset: 0,
        recipient: None,
        next_check_at: 0,
    };
    let good = serde_json::json!({"update_id":1,"message":{"date":110,"text":"/start a-random-code","chat":{"id":123,"type":"private"},"from":{"id":123,"is_bot":false,"username":"nullcx"}}});
    assert_eq!(
        match_recipient(&good, &challenge, 120).unwrap().chat_id,
        "123"
    );
    for (pointer, value) in [
        ("/message/chat/type", serde_json::json!("group")),
        ("/message/from/id", serde_json::json!(124)),
        ("/message/from/is_bot", serde_json::json!(true)),
        ("/message/date", serde_json::json!(80)),
        ("/message/date", serde_json::json!(200)),
        ("/message/text", serde_json::json!("/start wrong")),
        (
            "/message/text",
            serde_json::json!("/start a-random-code extra"),
        ),
    ] {
        let mut bad = good.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert!(match_recipient(&bad, &challenge, 120).is_none());
    }
}

#[tokio::test]
async fn pairing_is_session_generation_and_expiry_bound_before_network() {
    let state = state(database().await);
    let owner = session(Some("owner")).await;
    let make = |binding: String, generation: i64, expires_at: i64| PairChallenge {
        id: "pair-id".into(),
        digest: "hash".into(),
        binding,
        created_at: now(),
        expires_at,
        generation,
        offset: 0,
        recipient: Some(Recipient {
            chat_id: "123".into(),
            username: None,
        }),
        next_check_at: 0,
    };
    for challenge in [
        make("wrong-session".into(), 1, now() + 60),
        make(binding(&owner).await.ok().unwrap(), 2, now() + 60),
        make(binding(&owner).await.ok().unwrap(), 1, now() - 1),
    ] {
        *state.telegram.pairing.lock().await = Some(challenge);
        assert_eq!(
            pair_check(
                State(state.clone()),
                owner.clone(),
                csrf(),
                Json(PairRequest {
                    pairing_id: "pair-id".into()
                })
            )
            .await
            .err()
            .unwrap()
            .1
            .0
            .error,
            "telegram_pairing_expired"
        );
    }
    *state.telegram.pairing.lock().await =
        Some(make(binding(&owner).await.ok().unwrap(), 1, now() + 60));
    let result = pair_check(
        State(state),
        owner,
        csrf(),
        Json(PairRequest {
            pairing_id: "pair-id".into(),
        }),
    )
    .await
    .ok()
    .unwrap()
    .0;
    assert_eq!(result.status, "matched");
    assert_eq!(result.chat_id.as_deref(), Some("123"));
}

#[tokio::test]
async fn new_recipient_requires_explicit_save_and_consumes_pairing() {
    let state = state(database().await);
    let owner = session(Some("owner")).await;
    *state.telegram.pairing.lock().await = Some(PairChallenge {
        id: "pair-id".into(),
        digest: "hash".into(),
        binding: binding(&owner).await.ok().unwrap(),
        created_at: now(),
        expires_at: now() + 60,
        generation: 1,
        offset: 0,
        recipient: Some(Recipient {
            chat_id: "123".into(),
            username: None,
        }),
        next_check_at: 0,
    });
    assert!(load(&state.database).await.unwrap().chat_id.is_none());
    let mut request = request();
    request.recipient_pairing_id = Some("pair-id".into());
    assert!(
        update(State(state.clone()), owner, csrf(), Json(request))
            .await
            .is_ok()
    );
    assert_eq!(
        load(&state.database).await.unwrap().chat_id.as_deref(),
        Some("123")
    );
    assert!(state.telegram.pairing.lock().await.is_none());
}

#[tokio::test]
async fn durable_cooldown_deduplicates_restarts_and_flapping() {
    let db = database().await;
    let settings = load(&db).await.unwrap();
    queue_conditions(&db, &settings, &[condition(false)], 100000)
        .await
        .unwrap();
    assert!(bodies(&db).await.is_empty());
    queue_conditions(&db, &settings, &[condition(true)], 100001)
        .await
        .unwrap();
    assert_eq!(bodies(&db).await.len(), 1);
    queue_conditions(&db, &settings, &[condition(true)], 100061)
        .await
        .unwrap();
    assert_eq!(bodies(&db).await.len(), 1);
    sqlx::query("DELETE FROM telegram_notification_outbox")
        .execute(&db)
        .await
        .unwrap();
    let restored = load(&db).await.unwrap();
    queue_conditions(&db, &restored, &[condition(true)], 100121)
        .await
        .unwrap();
    assert!(bodies(&db).await.is_empty());
    queue_conditions(&db, &restored, &[condition(false)], 100181)
        .await
        .unwrap();
    assert_eq!(bodies(&db).await, vec!["Router recovered."]);
    queue_conditions(&db, &restored, &[condition(true)], 100241)
        .await
        .unwrap();
    assert!(bodies(&db).await.is_empty());
    queue_conditions(&db, &restored, &[condition(false)], 100301)
        .await
        .unwrap();
    assert!(bodies(&db).await.is_empty());
    queue_conditions(
        &db,
        &restored,
        &[condition(true)],
        100181 + settings.cooldown_minutes * 60,
    )
    .await
    .unwrap();
    assert_eq!(bodies(&db).await.len(), 1);
}

#[tokio::test]
async fn resolved_warning_and_old_generation_jobs_are_removed() {
    let db = database().await;
    let mut settings = load(&db).await.unwrap();
    let warning = Condition {
        key: "storage",
        active: true,
        body: "Low space".into(),
        recovery: None,
    };
    queue_conditions(&db, &settings, &[warning], 100000)
        .await
        .unwrap();
    assert_eq!(bodies(&db).await.len(), 1);
    let recovered = Condition {
        key: "storage",
        active: false,
        body: "Low space".into(),
        recovery: None,
    };
    queue_conditions(&db, &settings, &[recovered], 100060)
        .await
        .unwrap();
    assert!(bodies(&db).await.is_empty());
    queue_conditions(&db, &settings, &[condition(true)], 100061)
        .await
        .unwrap();
    assert_eq!(bodies(&db).await.len(), 1);
    settings.generation += 1;
    queue_conditions(&db, &settings, &[], 100062).await.unwrap();
    assert!(bodies(&db).await.is_empty());
}

#[tokio::test]
async fn deferred_recovery_survives_unchanged_healthy_samples_and_unknown_checks() {
    let db = database().await;
    let settings = load(&db).await.unwrap();
    queue_conditions(&db, &settings, &[condition(true)], 100000)
        .await
        .unwrap();
    queue_conditions(&db, &settings, &[condition(false)], 100060)
        .await
        .unwrap();
    let recovery:(i64,String,i64,i64,i64)=sqlx::query_as("SELECT id,body,created_at,next_attempt_at,attempts FROM telegram_notification_outbox WHERE alert_key='routeros'").fetch_one(&db).await.unwrap();
    assert_eq!(recovery.1, "Router recovered.");
    record_delivery(
        &db,
        &settings,
        recovery.0,
        0,
        100060,
        Err(DeliveryError {
            code: "telegram_rate_limited",
            retry_after: 7200,
            permanent: false,
        }),
    )
    .await
    .unwrap();
    let deferred:(i64,String,i64,i64,i64)=sqlx::query_as("SELECT id,body,created_at,next_attempt_at,attempts FROM telegram_notification_outbox WHERE alert_key='routeros'").fetch_one(&db).await.unwrap();
    assert_eq!(deferred.3, 107260);
    assert_eq!(deferred.4, 1);
    for (conditions, at) in [
        (vec![condition(false)], 100120),
        (vec![], 100180),
        (vec![condition(false)], 100240),
    ] {
        queue_conditions(&db, &settings, &conditions, at)
            .await
            .unwrap();
        let retained:(i64,String,i64,i64,i64)=sqlx::query_as("SELECT id,body,created_at,next_attempt_at,attempts FROM telegram_notification_outbox WHERE alert_key='routeros'").fetch_one(&db).await.unwrap();
        assert_eq!(retained, deferred);
    }
    record_delivery(&db, &settings, recovery.0, 1, 107260, Ok(()))
        .await
        .unwrap();
    assert!(bodies(&db).await.is_empty());
    queue_conditions(&db, &settings, &[condition(false)], 107320)
        .await
        .unwrap();
    assert!(bodies(&db).await.is_empty());
}

#[tokio::test]
async fn retries_are_bounded_persistent_and_honor_telegram_retry_after() {
    let db = database().await;
    let settings = load(&db).await.unwrap();
    queue_conditions(&db, &settings, &[condition(true)], 100000)
        .await
        .unwrap();
    let id: i64 = sqlx::query_scalar("SELECT id FROM telegram_notification_outbox")
        .fetch_one(&db)
        .await
        .unwrap();
    record_delivery(
        &db,
        &settings,
        id,
        0,
        100000,
        Err(DeliveryError {
            code: "telegram_rate_limited",
            retry_after: 7200,
            permanent: false,
        }),
    )
    .await
    .unwrap();
    let row: (i64, i64) =
        sqlx::query_as("SELECT attempts,next_attempt_at FROM telegram_notification_outbox")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(row, (1, 107200));
    assert_eq!(load(&db).await.unwrap().delivery_not_before, 107200);
    record_delivery(&db, &settings, id, 4, 107200, Err(DeliveryError::retry()))
        .await
        .unwrap();
    assert!(bodies(&db).await.is_empty());
    assert_eq!(
        load(&db).await.unwrap().last_delivery_status.as_deref(),
        Some("failed")
    );
}

#[tokio::test]
async fn successful_delivery_removes_job_and_records_timestamp() {
    let db = database().await;
    let settings = load(&db).await.unwrap();
    queue_conditions(&db, &settings, &[condition(true)], 100000)
        .await
        .unwrap();
    let id: i64 = sqlx::query_scalar("SELECT id FROM telegram_notification_outbox")
        .fetch_one(&db)
        .await
        .unwrap();
    record_delivery(&db, &settings, id, 0, 100000, Ok(()))
        .await
        .unwrap();
    assert!(bodies(&db).await.is_empty());
    let settings = load(&db).await.unwrap();
    assert_eq!(settings.last_delivery_at, Some(100000));
    assert_eq!(settings.last_delivery_status.as_deref(), Some("sent"));
}

#[tokio::test]
async fn delivery_retry_never_shortens_a_later_telegram_pause() {
    let db = database().await;
    let settings = load(&db).await.unwrap();
    queue_conditions(&db, &settings, &[condition(true)], 100000)
        .await
        .unwrap();
    let id: i64 = sqlx::query_scalar("SELECT id FROM telegram_notification_outbox")
        .fetch_one(&db)
        .await
        .unwrap();
    // call() may already have persisted a pause from Telegram at request finish.
    sqlx::query("UPDATE telegram_notification_settings SET delivery_not_before=110000 WHERE id=1")
        .execute(&db)
        .await
        .unwrap();
    record_delivery(
        &db,
        &settings,
        id,
        0,
        100008,
        Err(DeliveryError {
            code: "telegram_rate_limited",
            retry_after: 7200,
            permanent: false,
        }),
    )
    .await
    .unwrap();
    assert_eq!(load(&db).await.unwrap().delivery_not_before, 110000);
    let pending: (i64, i64) =
        sqlx::query_as("SELECT attempts,next_attempt_at FROM telegram_notification_outbox")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(pending, (1, 110000));
}

#[tokio::test]
async fn disabling_clears_outbox_and_settings_audit_has_no_recipient_or_credential() {
    let state = state(database().await);
    let config = load(&state.database).await.unwrap();
    queue_conditions(&state.database, &config, &[condition(true)], 100000)
        .await
        .unwrap();
    assert!(
        update(
            State(state.clone()),
            session(Some("owner")).await,
            csrf(),
            Json(request())
        )
        .await
        .is_ok()
    );
    assert!(bodies(&state.database).await.is_empty());
    let metadata: Option<String> = sqlx::query_scalar(
        "SELECT metadata FROM portal_audit_event WHERE action='configure_telegram'",
    )
    .fetch_one(&state.database)
    .await
    .unwrap();
    assert!(metadata.is_none());
}

#[tokio::test]
async fn stale_settings_are_rejected_and_saves_do_not_bypass_telegram_backoff() {
    let state = state(database().await);
    sqlx::query("UPDATE telegram_notification_settings SET delivery_not_before=? WHERE id=1")
        .bind(now() + 7200)
        .execute(&state.database)
        .await
        .unwrap();
    let owner = session(Some("owner")).await;
    assert!(
        update(State(state.clone()), owner.clone(), csrf(), Json(request()))
            .await
            .is_ok()
    );
    assert_eq!(
        update(State(state.clone()), owner, csrf(), Json(request()))
            .await
            .err()
            .unwrap()
            .1
            .0
            .error,
        "telegram_settings_changed"
    );
    assert!(load(&state.database).await.unwrap().delivery_not_before >= now() + 7199);
}

#[tokio::test]
async fn test_message_attempts_have_persistent_cooldown_without_external_network() {
    let state = state(database().await);
    sqlx::query("UPDATE telegram_notification_settings SET chat_id='123' WHERE id=1")
        .execute(&state.database)
        .await
        .unwrap();
    let owner = session(Some("owner")).await;
    let first = test_message(State(state.clone()), owner.clone(), csrf())
        .await
        .err()
        .unwrap();
    assert_eq!(first.1.0.error, "telegram_token_not_configured");
    let second = test_message(State(state), owner, csrf())
        .await
        .err()
        .unwrap();
    assert_eq!(second.0, StatusCode::TOO_MANY_REQUESTS);
}
