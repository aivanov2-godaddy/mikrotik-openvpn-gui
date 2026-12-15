use super::*;
use axum::{body::to_bytes, http::Request};
use serde_json::{Value, json};
use tower::ServiceExt;
use tower_sessions::MemoryStore;

const PASSWORD: &str = "fixture-groups-password-493";

async fn fixture() -> (Router, SqlitePool, Arc<Mutex<()>>) {
    let database = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::query("PRAGMA foreign_keys=ON")
        .execute(&database)
        .await
        .unwrap();
    sqlx::migrate!().run(&database).await.unwrap();
    let hash = hash_password(Zeroizing::new(PASSWORD.to_owned()))
        .await
        .unwrap();
    sqlx::query("INSERT INTO owner_account(id,email,password_hash) VALUES(1,?,?)")
        .bind(TEST_OWNER_EMAIL)
        .bind(&hash)
        .execute(&database)
        .await
        .unwrap();
    for role in ["operator", "viewer"] {
        sqlx::query("INSERT INTO staff_admin(id,email,password_hash,role) VALUES(?,?,?,?)")
            .bind(role)
            .bind(format!("{role}@example.test"))
            .bind(&hash)
            .bind(role)
            .execute(&database)
            .await
            .unwrap();
    }
    for (name, id) in [
        ("alice", "account-a"),
        ("bob", "account-b"),
        ("carol", "account-c"),
    ] {
        sqlx::query("INSERT INTO vpn_account(username,email,password_hash,routeros_id,account_id,status) VALUES(?,?,?,'*A',?,'active')")
            .bind(name).bind(format!("{name}@example.test")).bind(&hash).bind(id)
            .execute(&database).await.unwrap();
    }
    let state = AppState {
        database: database.clone(),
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
        telegram: Arc::new(crate::telegram_notifications::Notifications::disabled()),
        api_access: Arc::new(crate::management_api::ApiAccess::default()),
        dummy_password_hash: hash,
    };
    let lock = state.account_lifecycle_lock.clone();
    (app(state, MemoryStore::default()), database, lock)
}

async fn call(
    app: &Router,
    method: &str,
    path: &str,
    cookie: &str,
    csrf: &str,
    body: Option<Value>,
) -> Response {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .extension(ConnectInfo(
            "192.0.2.1:12345".parse::<SocketAddr>().unwrap(),
        ));
    if !cookie.is_empty() {
        request = request.header(header::COOKIE, cookie);
    }
    if !csrf.is_empty() {
        request = request.header(CSRF_HEADER, csrf);
    }
    if body.is_some() {
        request = request.header(header::CONTENT_TYPE, "application/json");
    }
    app.clone()
        .oneshot(
            request
                .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn json(response: Response) -> Value {
    serde_json::from_slice(&to_bytes(response.into_body(), 1_000_000).await.unwrap()).unwrap()
}

fn cookie(response: &Response) -> String {
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn login(app: &Router, identity: &str, role: &str) -> (String, String) {
    let response = call(app, "GET", "/api/session", "", "", None).await;
    let anonymous_cookie = cookie(&response);
    let csrf = json(response).await["csrf_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let response = call(
        app,
        "POST",
        "/api/session",
        &anonymous_cookie,
        &csrf,
        Some(json!({"identity":identity,"password":PASSWORD})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let authenticated_cookie = cookie(&response);
    let data = json(response).await;
    assert_eq!(data["role"], role);
    (
        authenticated_cookie,
        data["csrf_token"].as_str().unwrap().to_owned(),
    )
}

async fn create(app: &Router, cookie: &str, csrf: &str, name: &str) -> Value {
    let response = call(
        app,
        "POST",
        "/api/user-groups",
        cookie,
        csrf,
        Some(json!({"name":name})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    json(response).await
}

#[allow(clippy::too_many_arguments)]
async fn edit(
    app: &Router,
    cookie: &str,
    csrf: &str,
    username: &str,
    account: &str,
    revision: i64,
    group: Option<&str>,
    notes: &str,
) -> Response {
    call(app,"PUT",&format!("/api/vpn-user-metadata/{username}"),cookie,csrf,
        Some(json!({"expected_account_id":account,"expected_revision":revision,"group_id":group,"notes":notes}))).await
}

#[tokio::test]
async fn group_metadata_permissions_csrf_and_no_sensitive_columns() {
    let (app, _, _) = fixture().await;
    for path in [
        "/api/user-groups",
        "/api/vpn-user-metadata",
        "/api/vpn-user-metadata/alice",
    ] {
        assert_eq!(
            call(&app, "GET", path, "", "", None).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let (owner, csrf) = login(&app, TEST_OWNER_EMAIL, "owner").await;
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/user-groups",
            &owner,
            "",
            Some(json!({"name":"Family"}))
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    let group = create(&app, &owner, &csrf, "Family").await;
    let id = group["id"].as_str().unwrap();
    for role in ["viewer", "operator"] {
        let (cookie, token) = login(&app, &format!("{role}@example.test"), role).await;
        let response = call(&app, "GET", "/api/vpn-user-metadata", &cookie, "", None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let data = json(response).await;
        assert_eq!(data["users"].as_array().unwrap().len(), 3);
        let serialized = data.to_string();
        for forbidden_field in ["password", "routeros_id", "email", "credential_stamp"] {
            assert!(
                !serialized.contains(forbidden_field),
                "metadata contained a forbidden field"
            );
        }
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/user-groups",
                &cookie,
                &token,
                Some(json!({"name":"Staff"}))
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("/api/user-groups/{id}"),
                &cookie,
                &token,
                Some(json!({"name":"Staff","expected_revision":1}))
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "DELETE",
                &format!("/api/user-groups/{id}"),
                &cookie,
                &token,
                Some(json!({"expected_revision":1}))
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        let response = edit(
            &app,
            &cookie,
            &token,
            "alice",
            "account-a",
            0,
            Some(id),
            "Support contact",
        )
        .await;
        assert_eq!(
            response.status(),
            if role == "operator" {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            }
        );
    }
}

#[tokio::test]
async fn notes_group_search_pagination_revision_and_atomic_audit() {
    let (app, db, _) = fixture().await;
    let (owner, csrf) = login(&app, TEST_OWNER_EMAIL, "owner").await;
    let group = create(&app, &owner, &csrf, "Guests").await;
    let id = group["id"].as_str().unwrap();
    let notes = "Support case 100%_ready\n<script>alert('plain text')</script>";
    let response = edit(
        &app,
        &owner,
        &csrf,
        "alice",
        "account-a",
        0,
        Some(id),
        notes,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let data = json(response).await;
    assert_eq!(data["notes"], notes);
    assert_eq!(data["revision"], 1);
    let group_response = json(call(&app, "GET", "/api/user-groups", &owner, "", None).await).await;
    assert_eq!(group_response["groups"][0]["member_count"], 1);
    let response = edit(
        &app,
        &owner,
        &csrf,
        "alice",
        "account-a",
        0,
        Some(id),
        "Stale overwrite",
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(
        json(
            call(
                &app,
                "GET",
                "/api/vpn-user-metadata?q=100%25_ready",
                &owner,
                "",
                None
            )
            .await
        )
        .await["users"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(
        json(
            call(
                &app,
                "GET",
                "/api/vpn-user-metadata?q=missing%25",
                &owner,
                "",
                None
            )
            .await
        )
        .await["users"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        json(
            call(
                &app,
                "GET",
                "/api/vpn-user-metadata?q=guests",
                &owner,
                "",
                None
            )
            .await
        )
        .await["users"][0]["username"],
        "alice"
    );
    let filtered = json(
        call(
            &app,
            "GET",
            &format!("/api/vpn-user-metadata?group_id={id}"),
            &owner,
            "",
            None,
        )
        .await,
    )
    .await;
    assert_eq!(filtered["users"].as_array().unwrap().len(), 1);
    assert_eq!(filtered["users"][0]["account_id"], "account-a");
    let page = json(
        call(
            &app,
            "GET",
            "/api/vpn-user-metadata?limit=1",
            &owner,
            "",
            None,
        )
        .await,
    )
    .await;
    assert_eq!(page["users"][0]["username"], "alice");
    assert_eq!(page["next_after"], "alice");
    let page = json(
        call(
            &app,
            "GET",
            "/api/vpn-user-metadata?limit=1&after=alice",
            &owner,
            "",
            None,
        )
        .await,
    )
    .await;
    assert_eq!(page["users"][0]["username"], "bob");
    let ungrouped = json(
        call(
            &app,
            "GET",
            "/api/vpn-user-metadata?group_id=ungrouped",
            &owner,
            "",
            None,
        )
        .await,
    )
    .await;
    assert_eq!(ungrouped["users"].as_array().unwrap().len(), 2);
    let audits: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT target,metadata FROM portal_audit_event WHERE action='edit_user_organization'",
    )
    .fetch_all(&db)
    .await
    .unwrap();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].0, "account-a");
    assert_eq!(
        serde_json::from_str::<Value>(audits[0].1.as_deref().unwrap()).unwrap(),
        json!({"group_changed":true,"notes_changed":true})
    );
    let all: String = sqlx::query_scalar(
        "SELECT group_concat(COALESCE(metadata,''),' ') FROM portal_audit_event",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    assert!(!all.contains("Support case"));
    // Saving unchanged content does not create another audit or revision.
    let unchanged = json(
        edit(
            &app,
            &owner,
            &csrf,
            "alice",
            "account-a",
            1,
            Some(id),
            notes,
        )
        .await,
    )
    .await;
    assert_eq!(unchanged["revision"], 1);
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM portal_audit_event WHERE action='edit_user_organization'",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
async fn group_rename_delete_preserve_notes_and_reject_stale_dialogs() {
    let (app, db, _) = fixture().await;
    let (owner, csrf) = login(&app, TEST_OWNER_EMAIL, "owner").await;
    let group = create(&app, &owner, &csrf, "Family").await;
    let id = group["id"].as_str().unwrap();
    assert_eq!(
        edit(
            &app,
            &owner,
            &csrf,
            "alice",
            "account-a",
            0,
            Some(id),
            "Keep this note"
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        call(
            &app,
            "PUT",
            &format!("/api/user-groups/{id}"),
            &owner,
            &csrf,
            Some(json!({"name":"Household","expected_revision":1}))
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    // A stale delete rolls back member changes and produces no delete audit.
    assert_eq!(
        call(
            &app,
            "DELETE",
            &format!("/api/user-groups/{id}"),
            &owner,
            &csrf,
            Some(json!({"expected_revision":1}))
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    let unchanged = json(
        call(
            &app,
            "GET",
            "/api/vpn-user-metadata/alice",
            &owner,
            "",
            None,
        )
        .await,
    )
    .await;
    assert_eq!(unchanged["group_id"], id);
    assert_eq!(unchanged["group_name"], "Household");
    assert_eq!(unchanged["revision"], 1);
    assert_eq!(
        call(
            &app,
            "DELETE",
            &format!("/api/user-groups/{id}"),
            &owner,
            &csrf,
            Some(json!({"expected_revision":2}))
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    let current = json(
        call(
            &app,
            "GET",
            "/api/vpn-user-metadata/alice",
            &owner,
            "",
            None,
        )
        .await,
    )
    .await;
    assert!(current["group_id"].is_null());
    assert_eq!(current["notes"], "Keep this note");
    assert_eq!(current["revision"], 2);
    assert_eq!(
        edit(
            &app,
            &owner,
            &csrf,
            "alice",
            "account-a",
            1,
            Some(id),
            "Stale"
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM portal_audit_event WHERE action='delete_user_group'",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
async fn deleted_recreated_username_cannot_inherit_or_receive_stale_metadata() {
    let (app, db, _) = fixture().await;
    let (owner, csrf) = login(&app, TEST_OWNER_EMAIL, "owner").await;
    let group = create(&app, &owner, &csrf, "Staff").await;
    let id = group["id"].as_str().unwrap();
    assert_eq!(
        edit(
            &app,
            &owner,
            &csrf,
            "alice",
            "account-a",
            0,
            Some(id),
            "Private predecessor note"
        )
        .await
        .status(),
        StatusCode::OK
    );
    sqlx::query("DELETE FROM vpn_account WHERE account_id='account-a'")
        .execute(&db)
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vpn_user_metadata")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(count, 0);
    sqlx::query("INSERT INTO vpn_account(username,email,password_hash,routeros_id,account_id,status) VALUES('alice','new-alice@example.test','unused','*B','account-new','active')").execute(&db).await.unwrap();
    let data = json(
        call(
            &app,
            "GET",
            "/api/vpn-user-metadata/alice",
            &owner,
            "",
            None,
        )
        .await,
    )
    .await;
    assert_eq!(data["account_id"], "account-new");
    assert_eq!(data["notes"], "");
    assert_eq!(data["revision"], 0);
    assert!(data["group_id"].is_null());
    assert_eq!(
        edit(
            &app,
            &owner,
            &csrf,
            "alice",
            "account-a",
            0,
            Some(id),
            "Misrouted"
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        edit(
            &app,
            &owner,
            &csrf,
            "alice",
            "account-new",
            0,
            None,
            "Replacement note"
        )
        .await
        .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn validation_limits_group_duplicates_and_missing_group_are_safe() {
    let (app, db, _) = fixture().await;
    let (owner, csrf) = login(&app, TEST_OWNER_EMAIL, "owner").await;
    create(&app, &owner, &csrf, "Staff").await;
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/user-groups",
            &owner,
            &csrf,
            Some(json!({"name":" staff "}))
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    for name in [
        "".to_owned(),
        " ".into(),
        "bad\nname".into(),
        "x".repeat(65),
    ] {
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/user-groups",
                &owner,
                &csrf,
                Some(json!({"name":name}))
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
    }
    for notes in [
        "x".repeat(2001),
        "secret\rheader".into(),
        "NUL\0value".into(),
    ] {
        assert_eq!(
            edit(&app, &owner, &csrf, "alice", "account-a", 0, None, &notes)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        edit(
            &app,
            &owner,
            &csrf,
            "alice",
            "account-a",
            0,
            Some("missing"),
            "Valid"
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    for path in [
        "/api/vpn-user-metadata?limit=101",
        "/api/vpn-user-metadata?limit=0",
        "/api/vpn-user-metadata?after=bad%2Fname",
        "/api/vpn-user-metadata?unknown=1",
    ] {
        assert_eq!(
            call(&app, "GET", path, &owner, "", None).await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    sqlx::query("UPDATE vpn_account SET status='pending' WHERE username='alice'")
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(
        call(
            &app,
            "GET",
            "/api/vpn-user-metadata/alice",
            &owner,
            "",
            None
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    let users = json(call(&app, "GET", "/api/vpn-user-metadata", &owner, "", None).await).await;
    assert_eq!(users["users"].as_array().unwrap().len(), 2);
    let mut transaction = db.begin().await.unwrap();
    for number in 1..100 {
        sqlx::query("INSERT INTO vpn_user_group(id,name) VALUES(?,?)")
            .bind(format!("fixture-{number}"))
            .bind(format!("Group {number}"))
            .execute(&mut *transaction)
            .await
            .unwrap();
    }
    transaction.commit().await.unwrap();
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/user-groups",
            &owner,
            &csrf,
            Some(json!({"name":"Excess"}))
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn queued_operator_revocation_blocks_notes_write_after_lifecycle_wait() {
    let (app, db, lock) = fixture().await;
    let (operator, csrf) = login(&app, "operator@example.test", "operator").await;
    let held = lock.lock().await;
    let queued_app = app.clone();
    let request = tokio::spawn(async move {
        edit(
            &queued_app,
            &operator,
            &csrf,
            "alice",
            "account-a",
            0,
            None,
            "Should never be written",
        )
        .await
    });
    // Yield until the spawned request has a chance to enter its lifecycle wait.
    tokio::task::yield_now().await;
    sqlx::query(
        "UPDATE staff_admin SET enabled=0,session_revision=session_revision+1 WHERE id='operator'",
    )
    .execute(&db)
    .await
    .unwrap();
    drop(held);
    assert_eq!(request.await.unwrap().status(), StatusCode::UNAUTHORIZED);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vpn_user_metadata")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(count, 0);
}
