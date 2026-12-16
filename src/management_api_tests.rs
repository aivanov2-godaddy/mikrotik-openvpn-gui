use super::*;
use axum::{body::to_bytes, http::Request as HttpRequest};
use tower_sessions::MemoryStore;

const PASSWORD: &str = "fixture-owner-password-482";
struct Fixture {
    app: Router,
    db: SqlitePool,
    cookie: String,
    csrf: String,
    access: Arc<ApiAccess>,
    store: MemoryStore,
}
async fn fixture() -> Fixture {
    fixture_timeout(Duration::from_secs(60)).await
}
async fn fixture_timeout(timeout: Duration) -> Fixture {
    let db = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::migrate!().run(&db).await.unwrap();
    let hash = hash_password(Zeroizing::new(PASSWORD.to_owned()))
        .await
        .unwrap();
    sqlx::query("INSERT INTO owner_account(id,email,password_hash) VALUES(1,?,?)")
        .bind(TEST_OWNER_EMAIL)
        .bind(&hash)
        .execute(&db)
        .await
        .unwrap();
    let access = Arc::new(ApiAccess {
        operation_timeout: timeout,
        ..ApiAccess::default()
    });
    let state = AppState {
        database: db.clone(),
        redis: None,
        routeros: None,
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
        telegram: Arc::new(telegram_notifications::Notifications::disabled()),
        api_access: access.clone(),
        dummy_password_hash: hash,
    };
    let store = MemoryStore::default();
    let app = app(state, store.clone());
    let initial = call(&app, "GET", "/api/session", "", "", None, None).await;
    let cookie = cookie(&initial);
    let initial = json(initial).await;
    let login = call(
        &app,
        "POST",
        "/api/session",
        &cookie,
        initial["csrf_token"].as_str().unwrap(),
        None,
        Some(serde_json::json!({"identity":TEST_OWNER_EMAIL,"password":PASSWORD})),
    )
    .await;
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = cookie_from(&login);
    let csrf = json(login).await["csrf_token"].as_str().unwrap().to_owned();
    Fixture {
        app,
        db,
        cookie,
        csrf,
        access,
        store,
    }
}
fn cookie(response: &Response) -> String {
    cookie_from(response)
}
fn cookie_from(response: &Response) -> String {
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}
fn saved_owner_session(f: &Fixture) -> Session {
    let id = f.cookie.split_once('=').unwrap().1.parse().unwrap();
    Session::new(Some(id), Arc::new(f.store.clone()), None)
}
async fn json(response: Response) -> serde_json::Value {
    serde_json::from_slice(&to_bytes(response.into_body(), 1024 * 1024).await.unwrap()).unwrap()
}
async fn call(
    app: &Router,
    method: &str,
    path: &str,
    cookie: &str,
    csrf: &str,
    token: Option<&str>,
    body: Option<serde_json::Value>,
) -> Response {
    let mut request = HttpRequest::builder()
        .method(method)
        .uri(path)
        .extension(ConnectInfo(
            "192.0.2.1:32100".parse::<SocketAddr>().unwrap(),
        ));
    if !cookie.is_empty() {
        request = request.header(header::COOKIE, cookie);
    }
    if !csrf.is_empty() {
        request = request.header(CSRF_HEADER, csrf);
    }
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    if body.is_some() {
        request = request.header(header::CONTENT_TYPE, "application/json");
    }
    app.clone()
        .oneshot(
            request
                .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
                .unwrap(),
        )
        .await
        .unwrap()
}
async fn issue(f: &Fixture, scopes: &[&str]) -> (String, String) {
    issue_days(f, scopes, 30).await
}
async fn issue_days(f: &Fixture, scopes: &[&str], days: i64) -> (String, String) {
    let result = call(
        &f.app,
        "POST",
        "/api/owner/api-tokens",
        &f.cookie,
        &f.csrf,
        None,
        Some(
            serde_json::json!({"name":"Automation fixture","scopes":scopes,"expires_in_days":days}),
        ),
    )
    .await;
    assert_eq!(result.status(), StatusCode::CREATED);
    let result = json(result).await;
    assert_eq!(result["entry"]["expires_at"].is_null(), days == 0);
    (
        result["token"].as_str().unwrap().into(),
        result["entry"]["id"].as_str().unwrap().into(),
    )
}

#[tokio::test]
async fn owner_token_creation_is_once_only_hash_stored_and_catalog_bounded() {
    let f = fixture().await;
    let (token, id) = issue(&f, &["groups:read"]).await;
    assert_eq!(token.len(), 103);
    assert_eq!(&token[6..38], id);
    let stored: (String, String) =
        sqlx::query_as("SELECT token_hash,prefix FROM management_api_token WHERE id=?")
            .bind(&id)
            .fetch_one(&f.db)
            .await
            .unwrap();
    assert_eq!(stored.0, hash(&token));
    assert!(!stored.1.contains(&token[39..]));
    let listing = json(
        call(
            &f.app,
            "GET",
            "/api/owner/api-tokens",
            &f.cookie,
            "",
            None,
            None,
        )
        .await,
    )
    .await;
    assert_eq!(listing["scopes"].as_array().unwrap().len(), 18);
    assert_eq!(listing["rate_limit_per_minute"], 300);
    assert!(!listing.to_string().contains(&token));
    assert!(!listing.to_string().contains(&stored.0));
    assert_eq!(listing["tokens"][0]["id"], id);
}

#[tokio::test]
async fn browser_cookie_never_authenticates_api_and_api_does_not_change_owner_session() {
    let f = fixture().await;
    let (token, _) = issue(&f, &["groups:read"]).await;
    let denied = call(
        &f.app,
        "GET",
        "/api/v1/info",
        &f.cookie,
        &f.csrf,
        None,
        None,
    )
    .await;
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    assert!(!denied.headers().contains_key(header::SET_COOKIE));
    let accepted = call(
        &f.app,
        "GET",
        "/api/v1/info",
        &f.cookie,
        "forged",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(accepted.status(), StatusCode::OK);
    assert!(!accepted.headers().contains_key(header::SET_COOKIE));
    assert_eq!(accepted.headers()[header::CACHE_CONTROL], "no-store");
    assert!(
        accepted
            .headers()
            .contains_key(header::CONTENT_SECURITY_POLICY)
    );
    let owner = json(call(&f.app, "GET", "/api/session", &f.cookie, "", None, None).await).await;
    assert_eq!(owner["role"], "owner");
    assert_eq!(owner["csrf_token"], f.csrf);
    let browser = call(
        &f.app,
        "GET",
        "/api/owner/api-tokens",
        "",
        "",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(browser.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn malformed_duplicate_unicode_and_query_credentials_fail_without_cookie_fallback() {
    let f = fixture().await;
    let (token, _) = issue(&f, &["groups:read"]).await;
    let duplicate = HttpRequest::builder()
        .uri("/api/v1/info")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        f.app.clone().oneshot(duplicate).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    for header in [
        "Basic abc".to_owned(),
        format!("Bearer {token} "),
        format!("Bearer mtapi_{}", "é".repeat(60)),
        format!("Bearer {}", "x".repeat(5000)),
    ] {
        let request = HttpRequest::builder()
            .uri("/api/v1/info")
            .header(
                header::AUTHORIZATION,
                HeaderValue::from_bytes(header.as_bytes()).unwrap(),
            )
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            f.app.clone().oneshot(request).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
    for query in [
        "token=secret",
        "access_token=secret",
        "api_key=secret",
        "access%5ftoken=secret",
    ] {
        assert_eq!(
            call(
                &f.app,
                "GET",
                &format!("/api/v1/info?{query}"),
                "",
                "",
                Some(&token),
                None
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
    }
}

#[tokio::test]
async fn exact_method_paths_scopes_and_forbidden_privileged_routes_are_audited() {
    let f = fixture().await;
    let (token, id) = issue(&f, &["groups:read"]).await;
    assert_eq!(
        call(
            &f.app,
            "GET",
            "/api/v1/user-groups",
            "",
            "",
            Some(&token),
            None
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        call(
            &f.app,
            "POST",
            "/api/v1/user-groups",
            "",
            "",
            Some(&token),
            Some(serde_json::json!({"name":"Denied"}))
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    for path in [
        "/api/v1/owner/api-tokens",
        "/api/v1/session",
        "/api/v1/setup",
        "/api/v1/owner/security",
        "/api/v1/administrators",
        "/api/v1/me/profile",
        "/api/v1/notifications/telegram/pair",
    ] {
        assert_eq!(
            call(&f.app, "GET", path, "", "", Some(&token), None)
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
    }
    for method in ["HEAD", "OPTIONS", "TRACE"] {
        assert_eq!(
            call(
                &f.app,
                method,
                "/api/v1/user-groups",
                "",
                "",
                Some(&token),
                None
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
    }
    for path in [
        "/api/v1/user-groups/",
        "/api/v1//user-groups",
        "/api/v1/vpn-users/a%2Fb",
        "/api/v1/vpn-users/%2e%2e",
    ] {
        assert_eq!(
            call(&f.app, "GET", path, "", "", Some(&token), None)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    let rows: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT actor,actor_role,metadata FROM portal_audit_event WHERE action='api_request'",
    )
    .fetch_all(&f.db)
    .await
    .unwrap();
    assert!(rows.len() > 10);
    assert!(
        rows.iter()
            .all(|(actor, role, metadata)| actor == &format!("api:{id}")
                && role == "api"
                && !metadata.as_deref().unwrap_or("").contains(&token))
    );
}

#[tokio::test]
async fn real_group_business_handlers_use_ids_no_cookie_and_api_audit_role() {
    let f = fixture().await;
    let (token, id) = issue(&f, &["groups:read", "groups:write"]).await;
    let created = call(
        &f.app,
        "POST",
        "/api/v1/user-groups",
        "",
        "",
        Some(&token),
        Some(serde_json::json!({"name":"Automation group"})),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    assert!(!created.headers().contains_key(header::SET_COOKIE));
    let group = json(created).await;
    let group_id = group["id"].as_str().unwrap();
    let edited = call(
        &f.app,
        "PUT",
        &format!("/api/v1/user-groups/{group_id}"),
        "",
        "",
        Some(&token),
        Some(serde_json::json!({"name":"Renamed","expected_revision":group["revision"]})),
    )
    .await;
    assert_eq!(edited.status(), StatusCode::NO_CONTENT);
    let edited: (i64,) = sqlx::query_as("SELECT revision FROM vpn_user_group WHERE id=?")
        .bind(group_id)
        .fetch_one(&f.db)
        .await
        .unwrap();
    let removed = call(
        &f.app,
        "DELETE",
        &format!("/api/v1/user-groups/{group_id}"),
        "",
        "",
        Some(&token),
        Some(serde_json::json!({"expected_revision":edited.0})),
    )
    .await;
    assert_eq!(removed.status(), StatusCode::NO_CONTENT);
    let roles: Vec<(String, String)> = sqlx::query_as(
        "SELECT actor,actor_role FROM portal_audit_event WHERE action='create_user_group'",
    )
    .fetch_all(&f.db)
    .await
    .unwrap();
    assert_eq!(roles, vec![(format!("api:{id}"), "api".into())]);
}

#[tokio::test]
async fn token_revocation_expiry_and_queued_requests_check_durable_state() {
    let f = fixture().await;
    let (token, id) = issue_days(&f, &["groups:read"], 0).await;
    let guard = f.access.operation.lock().await;
    let app = f.app.clone();
    let key = token.clone();
    let queued =
        tokio::spawn(
            async move { call(&app, "GET", "/api/v1/info", "", "", Some(&key), None).await },
        );
    tokio::task::yield_now().await;
    sqlx::query("UPDATE management_api_token SET revoked_at=unixepoch() WHERE id=?")
        .bind(&id)
        .execute(&f.db)
        .await
        .unwrap();
    drop(guard);
    assert_eq!(queued.await.unwrap().status(), StatusCode::UNAUTHORIZED);
    let (token, id) = issue(&f, &["groups:read"]).await;
    assert_eq!(
        call(
            &f.app,
            "DELETE",
            &format!("/api/owner/api-tokens/{id}"),
            &f.cookie,
            &f.csrf,
            None,
            None
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&f.app, "GET", "/api/v1/info", "", "", Some(&token), None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let (token, id) = issue(&f, &["groups:read"]).await;
    sqlx::query("UPDATE management_api_token SET expires_at=unixepoch() WHERE id=?")
        .bind(&id)
        .execute(&f.db)
        .await
        .unwrap();
    assert_eq!(
        call(&f.app, "GET", "/api/v1/info", "", "", Some(&token), None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn per_token_rate_count_saturation_and_bounded_global_admission() {
    let f = fixture().await;
    let (token, id) = issue(&f, &["groups:read"]).await;
    sqlx::query("UPDATE management_api_token SET rate_window_started_at=unixepoch(),rate_window_count=? WHERE id=?").bind(TOKEN_RATE).bind(&id).execute(&f.db).await.unwrap();
    let limited = call(&f.app, "GET", "/api/v1/info", "", "", Some(&token), None).await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers().contains_key(header::RETRY_AFTER));
    sqlx::query("UPDATE management_api_token SET rate_window_started_at=unixepoch()-61,request_count=9223372036854775807 WHERE id=?").bind(&id).execute(&f.db).await.unwrap();
    assert_eq!(
        call(&f.app, "GET", "/api/v1/info", "", "", Some(&token), None)
            .await
            .status(),
        StatusCode::OK
    );
    let count: i64 =
        sqlx::query_scalar("SELECT request_count FROM management_api_token WHERE id=?")
            .bind(&id)
            .fetch_one(&f.db)
            .await
            .unwrap();
    assert_eq!(count, i64::MAX);
    let permits = f.access.admission.acquire_many(4).await.unwrap();
    assert_eq!(
        call(&f.app, "GET", "/api/v1/info", "", "", Some(&token), None)
            .await
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    drop(permits);
    *f.access.global.lock().await = (Instant::now(), GLOBAL_RATE);
    f.db.close().await;
    assert_eq!(
        call(&f.app, "GET", "/api/v1/info", "", "", Some(&token), None)
            .await
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn token_validation_csrf_recent_auth_and_atomic_audit_failure() {
    let f = fixture().await;
    for request in [
        serde_json::json!({"name":"","scopes":["users:read"],"expires_in_days":1}),
        serde_json::json!({"name":"ok","scopes":["*"],"expires_in_days":1}),
        serde_json::json!({"name":"ok","scopes":["users:read","users:read"],"expires_in_days":1}),
        serde_json::json!({"name":"ok","scopes":["users:read"],"expires_in_days":366}),
    ] {
        assert_eq!(
            call(
                &f.app,
                "POST",
                "/api/owner/api-tokens",
                &f.cookie,
                &f.csrf,
                None,
                Some(request)
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        call(
            &f.app,
            "POST",
            "/api/owner/api-tokens",
            &f.cookie,
            "",
            None,
            Some(serde_json::json!({"name":"ok","scopes":["groups:read"],"expires_in_days":1}))
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    sqlx::query("CREATE TRIGGER reject_token_audit BEFORE INSERT ON portal_audit_event WHEN NEW.action='create_api_token' BEGIN SELECT RAISE(FAIL,'fixture rejection'); END").execute(&f.db).await.unwrap();
    assert_eq!(call(&f.app,"POST","/api/owner/api-tokens",&f.cookie,&f.csrf,None,Some(serde_json::json!({"name":"Atomic fixture","scopes":["groups:read"],"expires_in_days":1}))).await.status(),StatusCode::SERVICE_UNAVAILABLE);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM management_api_token")
        .fetch_one(&f.db)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn expired_reauthentication_and_nonowner_browser_roles_cannot_administer_tokens() {
    let f = fixture().await;
    let (_, token_id) = issue(&f, &["groups:read"]).await;
    let session = saved_owner_session(&f);
    session
        .insert("owner_authenticated_at", now() - 301)
        .await
        .unwrap();
    session.save().await.unwrap();
    let create =
        serde_json::json!({"name":"Forbidden","scopes":["groups:read"],"expires_in_days":1});
    for (method, path, body) in [
        (
            "POST",
            "/api/owner/api-tokens".to_owned(),
            Some(create.clone()),
        ),
        ("DELETE", format!("/api/owner/api-tokens/{token_id}"), None),
    ] {
        let response = call(&f.app, method, &path, &f.cookie, &f.csrf, None, body).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            json(response).await["error"],
            "owner_reauthentication_required"
        );
    }
    for role in ["operator", "viewer", "client"] {
        let role_fixture = fixture().await;
        let session = saved_owner_session(&role_fixture);
        session
            .insert("owner_authenticated_at", now())
            .await
            .unwrap();
        session.insert(SESSION_ROLE, role).await.unwrap();
        session.save().await.unwrap();
        for (method, path, body) in [
            ("GET", "/api/owner/api-tokens".to_owned(), None),
            (
                "POST",
                "/api/owner/api-tokens".to_owned(),
                Some(create.clone()),
            ),
            ("DELETE", format!("/api/owner/api-tokens/{token_id}"), None),
        ] {
            let status = call(
                &role_fixture.app,
                method,
                &path,
                &role_fixture.cookie,
                &role_fixture.csrf,
                None,
                body,
            )
            .await
            .status();
            assert!(
                matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN),
                "{role} {method}: {status}"
            );
        }
    }
    let row: (i64, Option<i64>) =
        sqlx::query_as("SELECT count(*),revoked_at FROM management_api_token")
            .fetch_one(&f.db)
            .await
            .unwrap();
    assert_eq!(row, (1, None));
}

#[tokio::test]
async fn token_allows_300_requests_then_rate_limits_the_next_request() {
    let f = fixture().await;
    let (token, _) = issue(&f, &["groups:read"]).await;
    for request in 0..300 {
        let response = call(&f.app, "GET", "/api/v1/info", "", "", Some(&token), None).await;
        assert_eq!(response.status(), StatusCode::OK, "request {}", request + 1);
        assert_eq!(json(response).await["rate_limit_per_minute"], 300);
    }
    let blocked = call(&f.app, "GET", "/api/v1/info", "", "", Some(&token), None).await;
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.headers().contains_key(header::RETRY_AFTER));
}

#[tokio::test]
async fn non_expiring_tokens_report_null_enforce_rates_and_remain_revocable() {
    let f = fixture().await;
    let (token, id) = issue_days(&f, &["groups:read"], 0).await;
    let stored: i64 = sqlx::query_scalar("SELECT expires_at FROM management_api_token WHERE id=?")
        .bind(&id)
        .fetch_one(&f.db)
        .await
        .unwrap();
    assert_eq!(stored, 0);
    let listing = json(
        call(
            &f.app,
            "GET",
            "/api/owner/api-tokens",
            &f.cookie,
            "",
            None,
            None,
        )
        .await,
    )
    .await;
    assert!(listing["tokens"][0]["expires_at"].is_null());
    let info = call(&f.app, "GET", "/api/v1/info", "", "", Some(&token), None).await;
    assert_eq!(info.status(), StatusCode::OK);
    assert!(json(info).await["token"]["expires_at"].is_null());
    let count: i64 =
        sqlx::query_scalar("SELECT request_count FROM management_api_token WHERE id=?")
            .bind(&id)
            .fetch_one(&f.db)
            .await
            .unwrap();
    assert_eq!(count, 1);
    sqlx::query("UPDATE management_api_token SET rate_window_count=? WHERE id=?")
        .bind(TOKEN_RATE)
        .bind(&id)
        .execute(&f.db)
        .await
        .unwrap();
    assert_eq!(
        call(&f.app, "GET", "/api/v1/info", "", "", Some(&token), None)
            .await
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        call(
            &f.app,
            "DELETE",
            &format!("/api/owner/api-tokens/{id}"),
            &f.cookie,
            &f.csrf,
            None,
            None
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&f.app, "GET", "/api/v1/info", "", "", Some(&token), None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn retention_pruning_preserves_oldest_active_non_expiring_token() {
    let f = fixture().await;
    let (token, id) = issue_days(&f, &["groups:read"], 0).await;
    sqlx::query("UPDATE management_api_token SET created_at=0 WHERE id=?")
        .bind(&id)
        .execute(&f.db)
        .await
        .unwrap();
    for index in 1..RETAINED_LIMIT {
        let inactive_id = format!("{index:032x}");
        // Include both timed expired and revoked non-expiring records.
        let (expires, revoked) = if index % 2 == 0 {
            (0, Some(2_i64))
        } else {
            (2, None)
        };
        sqlx::query("INSERT INTO management_api_token(id,name,prefix,token_hash,scopes_json,created_at,expires_at,revoked_at) VALUES(?,'Inactive','public',?,'[\"groups:read\"]',1,?,?)")
            .bind(&inactive_id).bind(hash(&inactive_id)).bind(expires).bind(revoked).execute(&f.db).await.unwrap();
    }
    issue(&f, &["groups:read"]).await;
    issue(&f, &["groups:read"]).await;
    for index in 1..=2 {
        let removed: i64 =
            sqlx::query_scalar("SELECT count(*) FROM management_api_token WHERE id=?")
                .bind(format!("{index:032x}"))
                .fetch_one(&f.db)
                .await
                .unwrap();
        assert_eq!(removed, 0);
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM management_api_token")
        .fetch_one(&f.db)
        .await
        .unwrap();
    assert_eq!(count, RETAINED_LIMIT);
    assert_eq!(
        call(&f.app, "GET", "/api/v1/info", "", "", Some(&token), None)
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn no_expire_requires_an_explicit_zero_and_negative_storage_fails_closed() {
    let f = fixture().await;
    for days in [
        None,
        Some(serde_json::Value::Null),
        Some(serde_json::json!(-1)),
        Some(serde_json::json!(366)),
    ] {
        let mut body = serde_json::json!({"name":"Invalid expiry","scopes":["groups:read"]});
        if let Some(days) = days {
            body["expires_in_days"] = days;
        }
        let status = call(
            &f.app,
            "POST",
            "/api/owner/api-tokens",
            &f.cookie,
            &f.csrf,
            None,
            Some(body),
        )
        .await
        .status();
        assert!(status.is_client_error());
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM management_api_token")
        .fetch_one(&f.db)
        .await
        .unwrap();
    assert_eq!(count, 0);
    let (token, id) = issue_days(&f, &["groups:read"], 0).await;
    sqlx::query("UPDATE management_api_token SET expires_at=-1 WHERE id=?")
        .bind(&id)
        .execute(&f.db)
        .await
        .unwrap();
    assert_eq!(
        call(&f.app, "GET", "/api/v1/info", "", "", Some(&token), None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn active_token_limit_and_inactive_retention_are_enforced() {
    let f = fixture().await;
    for _ in 0..TOKEN_LIMIT {
        issue_days(&f, &["groups:read"], 0).await;
    }
    let response = call(
        &f.app,
        "POST",
        "/api/owner/api-tokens",
        &f.cookie,
        &f.csrf,
        None,
        Some(serde_json::json!({"name":"Over limit","scopes":["groups:read"],"expires_in_days":1})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(json(response).await["error"], "api_token_limit_reached");
    sqlx::query("UPDATE management_api_token SET revoked_at=unixepoch()")
        .execute(&f.db)
        .await
        .unwrap();
    for index in TOKEN_LIMIT..RETAINED_LIMIT {
        let id = format!("{index:032x}");
        sqlx::query("INSERT INTO management_api_token(id,name,prefix,token_hash,scopes_json,created_at,expires_at,revoked_at) VALUES(?,'Inactive','public',?,'[\"groups:read\"]',1,2,2)")
            .bind(&id).bind(hash(&id)).execute(&f.db).await.unwrap();
    }
    let (token, id) = issue(&f, &["groups:read"]).await;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM management_api_token")
        .fetch_one(&f.db)
        .await
        .unwrap();
    assert_eq!(count, RETAINED_LIMIT);
    assert_eq!(
        call(&f.app, "GET", "/api/v1/info", "", "", Some(&token), None)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(entry(&f.db, &id).await.ok().unwrap().revoked_at, None);
}

#[tokio::test]
async fn every_catalog_operation_requires_its_exact_scope_before_business_dispatch() {
    let f = fixture().await;
    let (token, _) = issue(&f, &["groups:read"]).await;
    for operation in OPERATIONS
        .iter()
        .filter(|op| !op.scope.is_empty() && op.scope != "groups:read")
    {
        let path = format!(
            "/api/v1{}",
            operation
                .path
                .replace("{username}", "fixture")
                .replace("{device_id}", "fixture-device")
                .replace("{id}", "fixture-id")
        );
        let response = call(
            &f.app,
            operation.method,
            &path,
            "",
            "",
            Some(&token),
            Some(serde_json::json!({})),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "{} {}",
            operation.method,
            path
        );
        assert_eq!(json(response).await["error"], "api_scope_required");
    }
}

struct PendingBody;
impl http_body::Body for PendingBody {
    type Data = bytes::Bytes;
    type Error = std::convert::Infallible;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Pending
    }
}
#[tokio::test]
async fn never_ending_body_and_queued_deadline_release_operation_and_admission() {
    let f = fixture_timeout(Duration::from_millis(150)).await;
    let (token, id) = issue(&f, &["groups:write"]).await;
    let request = HttpRequest::builder()
        .method("POST")
        .uri("/api/v1/user-groups")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::new(PendingBody))
        .unwrap();
    let response = f.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(json(response).await["error"], "api_operation_timed_out");
    assert!(f.access.operation.try_lock().is_ok());
    assert_eq!(f.access.admission.available_permits(), 4);
    assert_eq!(
        call(
            &f.app,
            "DELETE",
            &format!("/api/owner/api-tokens/{id}"),
            &f.cookie,
            &f.csrf,
            None,
            None
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    let (token, _) = issue(&f, &["groups:read"]).await;
    let guard = f.access.operation.lock().await;
    assert_eq!(
        call(&f.app, "GET", "/api/v1/info", "", "", Some(&token), None)
            .await
            .status(),
        StatusCode::GATEWAY_TIMEOUT
    );
    drop(guard);
    assert_eq!(f.access.admission.available_permits(), 4);
}

#[tokio::test]
async fn api_body_limit_and_telegram_browser_pairing_boundary() {
    let f = fixture().await;
    let (token, _) = issue(&f, &["groups:write", "telegram:write"]).await;
    let large = call(
        &f.app,
        "POST",
        "/api/v1/user-groups",
        "",
        "",
        Some(&token),
        Some(serde_json::json!({"name":"x".repeat(18000)})),
    )
    .await;
    assert_eq!(large.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let pairing = call(
        &f.app,
        "PUT",
        "/api/v1/notifications/telegram",
        "",
        "",
        Some(&token),
        Some(serde_json::json!({"recipient_pairing_id":"owner-browser-pairing"})),
    )
    .await;
    assert_eq!(pairing.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json(pairing).await["error"],
        "api_telegram_pairing_browser_only"
    );
}

#[test]
fn catalog_is_unique_and_has_no_privilege_escalation_or_credential_export_routes() {
    let mut seen = HashSet::new();
    for operation in OPERATIONS {
        assert!(seen.insert((operation.method, operation.path)));
        assert!(
            operation.scope.is_empty() || SCOPES.iter().any(|scope| scope.id == operation.scope)
        );
        assert!(
            !operation.path.contains("/owner/")
                && !operation.path.starts_with("/me/")
                && !operation.path.ends_with("/profile")
                && !operation.path.ends_with("/pair")
        );
    }
    for method in ["HEAD", "OPTIONS", "CONNECT"] {
        for operation in OPERATIONS {
            assert!(classify(method, operation.path).is_none());
        }
    }
}

#[tokio::test]
async fn migration_preserves_audit_rows_indexes_and_deleted_id_high_water_without_default_tokens() {
    let db = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    for sql in [
        include_str!("../migrations/0001_initial.sql"),
        include_str!("../migrations/0002_vpn_account_lifecycle.sql"),
        include_str!("../migrations/0003_vpn_device_lifecycle.sql"),
        include_str!("../migrations/0004_vpn_device_pending_issuance.sql"),
        include_str!("../migrations/0005_vpn_device_profile_vault.sql"),
        include_str!("../migrations/0006_vpn_device_issuance_material.sql"),
        include_str!("../migrations/0007_portal_audit_history.sql"),
        include_str!("../migrations/0008_password_update_guard.sql"),
        include_str!("../migrations/0009_account_expiry.sql"),
        include_str!("../migrations/0010_usage_accounting.sql"),
        include_str!("../migrations/0011_owner_security.sql"),
        include_str!("../migrations/0012_access_policies.sql"),
        include_str!("../migrations/0013_client_profile_revision.sql"),
        include_str!("../migrations/0014_staff_admin.sql"),
        include_str!("../migrations/0015_connection_history.sql"),
        include_str!("../migrations/0016_telegram_notifications.sql"),
        include_str!("../migrations/0017_user_groups.sql"),
    ] {
        sqlx::raw_sql(sql).execute(&db).await.unwrap();
    }
    sqlx::query("INSERT INTO portal_audit_event(id,actor,actor_role,action,outcome) VALUES(5,'a','owner','kept','success'),(100,'b','client','removed','failure')").execute(&db).await.unwrap();
    sqlx::query("DELETE FROM portal_audit_event WHERE id=100")
        .execute(&db)
        .await
        .unwrap();
    sqlx::raw_sql(include_str!("../migrations/0018_management_api.sql"))
        .execute(&db)
        .await
        .unwrap();
    let kept: (i64, String, String) =
        sqlx::query_as("SELECT id,actor_role,action FROM portal_audit_event")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(kept, (5, "owner".into(), "kept".into()));
    let inserted=sqlx::query("INSERT INTO portal_audit_event(actor,actor_role,action,outcome) VALUES('api:fixture','api','api_request','success')").execute(&db).await.unwrap();
    assert_eq!(inserted.last_insert_rowid(), 101);
    let indexes:i64=sqlx::query_scalar("SELECT count(*) FROM sqlite_master WHERE type='index' AND tbl_name='portal_audit_event' AND name IN ('portal_audit_event_created_id','portal_audit_event_action_id','portal_audit_event_outcome_id')").fetch_one(&db).await.unwrap();
    assert_eq!(indexes, 3);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM management_api_token")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(count, 0);
    assert!(
        sqlx::query("PRAGMA foreign_key_check")
            .fetch_all(&db)
            .await
            .unwrap()
            .is_empty()
    );
}
