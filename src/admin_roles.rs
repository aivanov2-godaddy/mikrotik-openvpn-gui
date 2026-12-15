//! Staff sessions are checked against durable account state on every API call.
//! Role, password, disable and delete changes invalidate existing cookies.
use super::*;

type ApiResult<T> = Result<T, (StatusCode, Json<ApiError>)>;
const STAFF_STAMP: &str = "staff_session_stamp";

#[derive(Serialize, FromRow)]
struct StaffSummary {
    id: String,
    email: String,
    role: String,
    enabled: bool,
    created_at: i64,
    updated_at: i64,
}

#[derive(FromRow)]
struct StaffSession {
    id: String,
    email: String,
    role: String,
    password_hash: String,
    session_revision: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateStaff {
    email: String,
    role: String,
    password: Zeroizing<String>,
    password_confirmation: Zeroizing<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateStaff {
    role: String,
    enabled: bool,
    password: Option<Zeroizing<String>>,
    password_confirmation: Option<Zeroizing<String>>,
}

fn unavailable() -> (StatusCode, Json<ApiError>) {
    api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "administrators_unavailable",
    )
}

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/administrators", get(list).post(create))
        .route("/api/administrators/{id}", put(update).delete(remove))
}

pub(super) fn is_staff(role: &str) -> bool {
    matches!(role, "viewer" | "operator")
}

fn stamp(account: &StaffSession) -> String {
    credential_stamp(&format!(
        "{}:{}:{}:{}",
        account.id, account.password_hash, account.role, account.session_revision
    ))
}

async fn session_account(state: &AppState, id: &str) -> ApiResult<Option<StaffSession>> {
    sqlx::query_as::<_, StaffSession>("SELECT id,email,role,password_hash,session_revision FROM staff_admin WHERE id=? AND enabled=1")
        .bind(id).fetch_optional(&state.database).await.map_err(|_| unavailable())
}

pub(super) async fn register_session(
    state: &AppState,
    session: &Session,
    credential: &StoredCredential,
) -> ApiResult<()> {
    let account = session_account(state, &credential.account_id)
        .await?
        .filter(|a| {
            a.role == credential.role
                && a.email == credential.user_id
                && a.password_hash == credential.password_hash
        })
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "credentials_invalid"))?;
    session
        .insert(STAFF_STAMP, stamp(&account))
        .await
        .map_err(|_| unavailable())
}

pub(super) async fn valid_session(
    state: &AppState,
    session: &Session,
    role: &str,
) -> ApiResult<bool> {
    let id = session
        .get::<String>(SESSION_ACCOUNT_ID)
        .await
        .map_err(|_| unavailable())?;
    let saved = session
        .get::<String>(STAFF_STAMP)
        .await
        .map_err(|_| unavailable())?;
    let identity = session
        .get::<String>(SESSION_USER_ID)
        .await
        .map_err(|_| unavailable())?;
    let (Some(id), Some(saved), Some(identity)) = (id, saved, identity) else {
        return Ok(false);
    };
    Ok(session_account(state, &id)
        .await?
        .is_some_and(|a| a.role == role && a.email == identity && saved == stamp(&a)))
}

/// Recheck after acquiring the shared lifecycle lock. A request may have
/// passed middleware before the owner disabled or downgraded its account.
pub(super) async fn require_current_user_manager(
    state: &AppState,
    session: &Session,
) -> ApiResult<()> {
    require_user_manager(session).await?;
    if let Some(role) = session_user(session).await?.1
        && is_staff(&role)
        && !valid_session(state, session, &role).await?
    {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
        ));
    }
    Ok(())
}

pub(super) async fn identity_reserved(
    database: &SqlitePool,
    username: &str,
    email: &str,
) -> ApiResult<bool> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM staff_admin WHERE email=? COLLATE NOCASE OR email=? COLLATE NOCASE)")
        .bind(username).bind(email).fetch_one(database).await.map_err(|_| unavailable())
}

fn validate_password(password: &str, confirmation: &str) -> ApiResult<()> {
    if password != confirmation {
        return Err(api_error(StatusCode::BAD_REQUEST, "passwords_do_not_match"));
    }
    if !(12..=128).contains(&password.len()) || password.chars().any(char::is_control) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "password_length_invalid",
        ));
    }
    Ok(())
}

async fn list(
    State(state): State<AppState>,
    session: Session,
) -> ApiResult<Json<Vec<StaffSummary>>> {
    require_owner(&session).await?;
    let rows = sqlx::query_as::<_, StaffSummary>("SELECT id,email,role,enabled,created_at,updated_at FROM staff_admin ORDER BY email COLLATE NOCASE LIMIT 50")
        .fetch_all(&state.database).await.map_err(|_| unavailable())?;
    Ok(Json(rows))
}

async fn create(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Json(request): Json<CreateStaff>,
) -> ApiResult<StatusCode> {
    owner_security::recent(&session).await?;
    validate_csrf(&session, &headers).await?;
    if !valid_email(request.email.trim())
        || request.email.chars().any(char::is_control)
        || !is_staff(&request.role)
    {
        return Err(api_error(StatusCode::BAD_REQUEST, "administrator_invalid"));
    }
    validate_password(&request.password, &request.password_confirmation)?;
    let email = request.email.trim().to_ascii_lowercase();
    let hash = hash_password(request.password)
        .await
        .map_err(|_| unavailable())?;
    let _operation = state.account_lifecycle_lock.lock().await;
    if sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM staff_admin")
        .fetch_one(&state.database)
        .await
        .map_err(|_| unavailable())?
        >= 50
    {
        return Err(api_error(StatusCode::CONFLICT, "administrator_limit"));
    }
    let mut transaction = state.database.begin().await.map_err(|_| unavailable())?;
    let inserted =
        sqlx::query("INSERT INTO staff_admin(id,email,password_hash,role) VALUES(?,?,?,?)")
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(&email)
            .bind(hash)
            .bind(&request.role)
            .execute(&mut *transaction)
            .await;
    if let Err(error) = inserted {
        return Err(if matches!(error, sqlx::Error::Database(_)) {
            api_error(StatusCode::CONFLICT, "administrator_identity_reserved")
        } else {
            unavailable()
        });
    }
    audit(&mut transaction, &session, "create_administrator", &email).await?;
    transaction.commit().await.map_err(|_| unavailable())?;
    Ok(StatusCode::CREATED)
}

async fn update(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(request): Json<UpdateStaff>,
) -> ApiResult<StatusCode> {
    owner_security::recent(&session).await?;
    validate_csrf(&session, &headers).await?;
    if !is_staff(&request.role) {
        return Err(api_error(StatusCode::BAD_REQUEST, "administrator_invalid"));
    }
    let hash = match (request.password, request.password_confirmation) {
        (None, None) => None,
        (Some(password), Some(confirmation)) => {
            validate_password(&password, &confirmation)?;
            Some(hash_password(password).await.map_err(|_| unavailable())?)
        }
        _ => return Err(api_error(StatusCode::BAD_REQUEST, "passwords_do_not_match")),
    };
    let _operation = state.account_lifecycle_lock.lock().await;
    let mut transaction = state.database.begin().await.map_err(|_| unavailable())?;
    let email = sqlx::query_scalar::<_, String>("SELECT email FROM staff_admin WHERE id=?")
        .bind(&id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|_| unavailable())?
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "administrator_not_found"))?;
    sqlx::query("UPDATE staff_admin SET role=?,enabled=?,password_hash=COALESCE(?,password_hash),session_revision=session_revision+1,updated_at=unixepoch() WHERE id=?")
        .bind(&request.role).bind(request.enabled).bind(hash).bind(&id).execute(&mut *transaction).await.map_err(|_| unavailable())?;
    audit(&mut transaction, &session, "update_administrator", &email).await?;
    transaction.commit().await.map_err(|_| unavailable())?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    owner_security::recent(&session).await?;
    validate_csrf(&session, &headers).await?;
    let _operation = state.account_lifecycle_lock.lock().await;
    let mut transaction = state.database.begin().await.map_err(|_| unavailable())?;
    let email =
        sqlx::query_scalar::<_, String>("DELETE FROM staff_admin WHERE id=? RETURNING email")
            .bind(&id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(|_| unavailable())?
            .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "administrator_not_found"))?;
    audit(&mut transaction, &session, "delete_administrator", &email).await?;
    transaction.commit().await.map_err(|_| unavailable())?;
    Ok(StatusCode::NO_CONTENT)
}

// Account mutation and its audit event are committed together; no password is logged.
async fn audit(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    session: &Session,
    action: &str,
    email: &str,
) -> ApiResult<()> {
    let (Some(actor), _) = session_user(session).await? else {
        return Err(unavailable());
    };
    sqlx::query("INSERT INTO portal_audit_event(actor,actor_role,action,target,outcome) VALUES(?,'owner',?,?,'success')")
        .bind(actor).bind(action).bind(email).execute(&mut **transaction).await.map_err(|_| unavailable())?;
    sqlx::query("DELETE FROM portal_audit_event WHERE id NOT IN (SELECT id FROM portal_audit_event ORDER BY id DESC LIMIT 10000)")
        .execute(&mut **transaction).await.map_err(|_| unavailable())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, http::Request};
    use serde_json::{Value, json};
    use tower::ServiceExt;
    use tower_sessions::MemoryStore;

    const PASSWORD: &str = "fixture-staff-password-493";

    async fn database() -> SqlitePool {
        let database = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!().run(&database).await.unwrap();
        database
    }

    async fn fixture() -> (Router, SqlitePool, Arc<Mutex<()>>) {
        let database = database().await;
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
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .extension(ConnectInfo(
                "192.0.2.1:12345".parse::<SocketAddr>().unwrap(),
            ));
        if !cookie.is_empty() {
            builder = builder.header(header::COOKIE, cookie);
        }
        if !csrf.is_empty() {
            builder = builder.header(CSRF_HEADER, csrf);
        }
        if body.is_some() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        app.clone()
            .oneshot(
                builder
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

    #[tokio::test]
    async fn staff_roles_enforce_operational_reads_and_deny_owner_security() {
        let (app, _, _) = fixture().await;
        for role in ["operator", "viewer"] {
            let (cookie, csrf) = login(&app, &format!("{role}@example.test"), role).await;
            for path in [
                "/api/usage",
                "/api/audit-history",
                "/api/access-policies",
                "/api/health-diagnostics",
                "/api/connection-history",
            ] {
                assert_eq!(
                    call(&app, "GET", path, &cookie, "", None).await.status(),
                    StatusCode::OK,
                    "{role} {path}"
                );
            }
            assert_eq!(
                call(&app, "GET", "/api/routeros/inventory", &cookie, "", None)
                    .await
                    .status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
            for path in [
                "/api/owner/security",
                "/api/administrators",
                "/api/routeros/openvpn/setup",
                "/api/vpn-users/test/devices",
            ] {
                assert_eq!(
                    call(&app, "GET", path, &cookie, "", None).await.status(),
                    StatusCode::FORBIDDEN,
                    "{role} {path}"
                );
            }
            for path in [
                "/api/me/profile",
                "/api/me/vpn-status",
                "/api/me/onboarding",
            ] {
                assert_eq!(
                    call(&app, "GET", path, &cookie, "", None).await.status(),
                    StatusCode::FORBIDDEN,
                    "{role} {path}"
                );
            }
            assert_eq!(
                call(
                    &app,
                    "POST",
                    "/api/access-policies",
                    &cookie,
                    &csrf,
                    Some(json!({"name":"Guest","base_profile":"default"}))
                )
                .await
                .status(),
                StatusCode::FORBIDDEN
            );
            assert_eq!(call(&app,"POST","/api/administrators",&cookie,&csrf,Some(json!({"email":"new@example.test","role":"viewer","password":PASSWORD,"password_confirmation":PASSWORD}))).await.status(),StatusCode::FORBIDDEN);
        }
    }

    #[tokio::test]
    async fn viewer_cannot_mutate_vpn_users_but_operator_reaches_lifecycle_validation() {
        let (app, _, _) = fixture().await;
        let routes = [
            (
                "POST",
                "/api/vpn-users",
                Some(
                    json!({"username":"test","email":"test@example.test","password":PASSWORD,"password_confirmation":PASSWORD}),
                ),
            ),
            (
                "PATCH",
                "/api/vpn-users/test",
                Some(json!({"profile":"default"})),
            ),
            (
                "PATCH",
                "/api/vpn-users/test/state",
                Some(json!({"enabled":false,"disconnect_sessions":false})),
            ),
            (
                "PUT",
                "/api/vpn-users/test/password",
                Some(
                    json!({"password":PASSWORD,"password_confirmation":PASSWORD,"disconnect_sessions":false}),
                ),
            ),
            ("DELETE", "/api/vpn-users/test", None),
            ("POST", "/api/vpn-users/test/disconnect", None),
            (
                "PATCH",
                "/api/vpn-users/test/expiry",
                Some(json!({"expires_at":null})),
            ),
            (
                "POST",
                "/api/vpn-users/bulk/preview",
                Some(json!({"action":"suspend","rows":[{"username":"test"}]})),
            ),
        ];
        for role in ["viewer", "operator"] {
            let (cookie, csrf) = login(&app, &format!("{role}@example.test"), role).await;
            for (method, path, body) in &routes {
                let response = call(&app, method, path, &cookie, &csrf, body.clone()).await;
                if role == "viewer" {
                    assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {path}");
                } else {
                    assert!(
                        matches!(
                            response.status(),
                            StatusCode::NOT_FOUND | StatusCode::SERVICE_UNAVAILABLE
                        ),
                        "{method} {path}: {}",
                        response.status()
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn owner_manages_staff_with_csrf_recent_auth_and_sanitized_audit() {
        let (app, database, _) = fixture().await;
        let (owner, csrf) = login(&app, TEST_OWNER_EMAIL, "owner").await;
        let body = json!({"email":"new@example.test","role":"operator","password":PASSWORD,"password_confirmation":PASSWORD});
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/administrators",
                &owner,
                "wrong",
                Some(body.clone())
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/administrators",
                &owner,
                &csrf,
                Some(body)
            )
            .await
            .status(),
            StatusCode::CREATED
        );
        let listed = json(call(&app, "GET", "/api/administrators", &owner, "", None).await).await;
        assert_eq!(listed.as_array().unwrap().len(), 3);
        assert!(!listed.to_string().contains("password"));
        assert!(!listed.to_string().contains("session_revision"));
        let id = listed
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["email"] == "new@example.test")
            .unwrap()["id"]
            .as_str()
            .unwrap();
        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("/api/administrators/{id}"),
                &owner,
                &csrf,
                Some(json!({"role":"viewer","enabled":false}))
            )
            .await
            .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            call(
                &app,
                "DELETE",
                &format!("/api/administrators/{id}"),
                &owner,
                &csrf,
                None
            )
            .await
            .status(),
            StatusCode::NO_CONTENT
        );
        let events = json(call(&app, "GET", "/api/audit-history", &owner, "", None).await).await;
        assert!(!events.to_string().contains(PASSWORD));
        let count:i64=sqlx::query_scalar("SELECT COUNT(*) FROM portal_audit_event WHERE action IN ('create_administrator','update_administrator','delete_administrator') AND actor_role='owner'").fetch_one(&database).await.unwrap();
        assert_eq!(count, 3);
        // Expiring recent auth does not revoke the owner session, but rejects a sensitive mutation.
        let store = Session::new(None, Arc::new(MemoryStore::default()), None);
        store.insert(SESSION_ROLE, "owner").await.unwrap();
        assert_eq!(
            owner_security::recent(&store).await.unwrap_err().0,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn changed_role_disabled_reenabled_deleted_and_password_sessions_never_revive() {
        let (app, database, _) = fixture().await;
        let (owner, owner_csrf) = login(&app, TEST_OWNER_EMAIL, "owner").await;
        for update_body in [
            json!({"role":"viewer","enabled":true}),
            json!({"role":"operator","enabled":false}),
            json!({"role":"operator","enabled":true,"password":PASSWORD,"password_confirmation":PASSWORD}),
        ] {
            sqlx::query("UPDATE staff_admin SET role='operator',enabled=1 WHERE id='operator'")
                .execute(&database)
                .await
                .unwrap();
            let (staff, csrf) = login(&app, "operator@example.test", "operator").await;
            assert_eq!(
                call(
                    &app,
                    "PUT",
                    "/api/administrators/operator",
                    &owner,
                    &owner_csrf,
                    Some(update_body)
                )
                .await
                .status(),
                StatusCode::NO_CONTENT
            );
            sqlx::query("UPDATE staff_admin SET role='operator',enabled=1 WHERE id='operator'")
                .execute(&database)
                .await
                .unwrap();
            assert_eq!(
                call(
                    &app,
                    "POST",
                    "/api/vpn-users/test/disconnect",
                    &staff,
                    &csrf,
                    None
                )
                .await
                .status(),
                StatusCode::UNAUTHORIZED
            );
            let data = json(call(&app, "GET", "/api/session", &staff, "", None).await).await;
            assert_eq!(data["authenticated"], false);
        }
        let (staff, _) = login(&app, "operator@example.test", "operator").await;
        assert_eq!(
            call(
                &app,
                "DELETE",
                "/api/administrators/operator",
                &owner,
                &owner_csrf,
                None
            )
            .await
            .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            call(&app, "GET", "/api/usage", &staff, "", None)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let audit:String=sqlx::query_scalar("SELECT actor_role FROM portal_audit_event WHERE actor='operator@example.test' AND action='sign_in' ORDER BY id DESC LIMIT 1").fetch_one(&database).await.unwrap();
        assert_eq!(audit, "operator");
    }

    #[tokio::test]
    async fn reserved_identity_guards_work_in_both_directions_even_for_disabled_staff() {
        let (app, database, _) = fixture().await;
        let (owner, csrf) = login(&app, TEST_OWNER_EMAIL, "owner").await;
        for identity in [TEST_OWNER_EMAIL, "viewer@example.test"] {
            assert_eq!(call(&app,"POST","/api/administrators",&owner,&csrf,Some(json!({"email":identity,"role":"viewer","password":PASSWORD,"password_confirmation":PASSWORD}))).await.status(),StatusCode::CONFLICT);
        }
        sqlx::query("UPDATE staff_admin SET enabled=0 WHERE id='viewer'")
            .execute(&database)
            .await
            .unwrap();
        assert!(
            identity_reserved(&database, "test", "VIEWER@example.test")
                .await
                .ok()
                .unwrap()
        );
        assert_eq!(call(&app,"POST","/api/vpn-users",&owner,&csrf,Some(json!({"username":"test","email":"viewer@example.test","password":PASSWORD,"password_confirmation":PASSWORD}))).await.status(),StatusCode::CONFLICT);
        assert!(sqlx::query("INSERT INTO vpn_account(username,email,password_hash,routeros_id,account_id) VALUES('test','viewer@example.test','hash','*1','vpn-test')").execute(&database).await.is_err());
        sqlx::query("INSERT INTO vpn_account(username,email,password_hash,routeros_id,account_id) VALUES('real.user','existing@example.test','hash','*2','vpn-real')").execute(&database).await.unwrap();
        assert_eq!(call(&app,"POST","/api/administrators",&owner,&csrf,Some(json!({"email":"EXISTING@example.test","role":"viewer","password":PASSWORD,"password_confirmation":PASSWORD}))).await.status(),StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn administrator_permissions_fail_closed_for_anonymous_and_unknown_roles() {
        let store = Arc::new(MemoryStore::default());
        for role in [
            None,
            Some("client"),
            Some("OWNER"),
            Some("admin"),
            Some("unknown"),
        ] {
            let session = Session::new(None, store.clone(), None);
            if let Some(role) = role {
                session.insert(SESSION_ROLE, role).await.unwrap();
            }
            assert!(require_admin_read(&session).await.is_err());
            assert!(require_user_manager(&session).await.is_err());
        }
        let session = Session::new(None, store, None);
        session.insert(SESSION_ROLE, "viewer").await.unwrap();
        assert!(require_admin_read(&session).await.is_ok());
        assert!(require_user_manager(&session).await.is_err());
    }

    #[tokio::test]
    async fn queued_operator_mutation_rechecks_revocation_after_owner_releases_lifecycle_lock() {
        let (app, database, lock) = fixture().await;
        let (staff, csrf) = login(&app, "operator@example.test", "operator").await;
        // Simulate an owner operation already holding the lifecycle lock. The
        // queued API request can pass middleware while this state is still enabled.
        let owner_operation = lock.lock().await;
        let request = call(
            &app,
            "POST",
            "/api/vpn-users",
            &staff,
            &csrf,
            Some(
                json!({"username":"queued","email":"queued@example.test","password":PASSWORD,"password_confirmation":PASSWORD}),
            ),
        );
        tokio::pin!(request);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut request)
                .await
                .is_err()
        );
        sqlx::query("UPDATE staff_admin SET enabled=0,session_revision=session_revision+1 WHERE id='operator'").execute(&database).await.unwrap();
        drop(owner_operation);
        // Without the post-lock check this reaches the missing-router branch
        // (503); authorization must fail before any RouterOS interaction.
        assert_eq!(request.await.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM vpn_account")
                .fetch_one(&database)
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn staff_migration_preserves_existing_audit_rows_and_autoincrement_high_water() {
        let database = SqlitePoolOptions::new()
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
        ] {
            sqlx::raw_sql(sql).execute(&database).await.unwrap();
        }
        sqlx::query("INSERT INTO portal_audit_event(id,actor,actor_role,action,outcome) VALUES(5,'a','owner','kept','success'),(100,'b','client','removed','failure')").execute(&database).await.unwrap();
        sqlx::query("DELETE FROM portal_audit_event WHERE id=100")
            .execute(&database)
            .await
            .unwrap();
        sqlx::raw_sql(include_str!("../migrations/0014_staff_admin.sql"))
            .execute(&database)
            .await
            .unwrap();
        let kept: (i64, String) = sqlx::query_as("SELECT id,action FROM portal_audit_event")
            .fetch_one(&database)
            .await
            .unwrap();
        assert_eq!(kept, (5, "kept".into()));
        let result=sqlx::query("INSERT INTO portal_audit_event(actor,actor_role,action,outcome) VALUES('staff','operator','sign_in','success')").execute(&database).await.unwrap();
        assert_eq!(result.last_insert_rowid(), 101);
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM staff_admin")
                .fetch_one(&database)
                .await
                .unwrap(),
            0
        );
    }
}
