//! Account-bound organizational metadata. Never changes RouterOS configuration.
use super::*;

type ApiResult<T> = Result<T, (StatusCode, Json<ApiError>)>;
const MAX_GROUPS: i64 = 100;

#[derive(Serialize, FromRow)]
struct UserGroup {
    id: String,
    name: String,
    revision: i64,
    member_count: i64,
}

#[derive(Serialize)]
struct GroupList {
    groups: Vec<UserGroup>,
}

#[derive(Serialize, FromRow)]
struct UserMetadata {
    account_id: String,
    username: String,
    group_id: Option<String>,
    group_name: Option<String>,
    notes: String,
    revision: i64,
}

#[derive(Serialize)]
struct MetadataList {
    users: Vec<UserMetadata>,
    next_after: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct MetadataQuery {
    q: Option<String>,
    group_id: Option<String>,
    after: Option<String>,
    limit: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateGroup {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateGroup {
    name: String,
    expected_revision: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteGroup {
    expected_revision: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateMetadata {
    expected_account_id: String,
    expected_revision: i64,
    group_id: Option<String>,
    notes: String,
}

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/user-groups", get(list_groups).post(create_group))
        .route(
            "/api/user-groups/{id}",
            put(update_group).delete(delete_group),
        )
        .route("/api/vpn-user-metadata", get(list_metadata))
        .route(
            "/api/vpn-user-metadata/{username}",
            get(get_metadata).put(update_metadata),
        )
}

fn unavailable() -> (StatusCode, Json<ApiError>) {
    api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "user_organization_unavailable",
    )
}

fn conflict() -> (StatusCode, Json<ApiError>) {
    api_error(StatusCode::CONFLICT, "user_organization_changed")
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && !id.chars().any(char::is_control)
}

fn validate_name(name: &str) -> ApiResult<&str> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "user_group_name_invalid",
        ));
    }
    Ok(name)
}

fn validate_notes(notes: &str) -> ApiResult<()> {
    if notes.chars().count() > 2000
        || notes
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(api_error(StatusCode::BAD_REQUEST, "user_notes_invalid"));
    }
    Ok(())
}

async fn list_groups(
    State(state): State<AppState>,
    session: Session,
) -> ApiResult<Json<GroupList>> {
    require_admin_read(&session).await?;
    let groups = sqlx::query_as::<_, UserGroup>(
        "SELECT g.id,g.name,g.revision,COUNT(a.account_id) AS member_count
         FROM vpn_user_group g LEFT JOIN vpn_user_metadata m ON m.group_id=g.id
         LEFT JOIN vpn_account a ON a.account_id=m.account_id AND a.status='active'
         GROUP BY g.id ORDER BY g.name COLLATE NOCASE,g.id LIMIT 100",
    )
    .fetch_all(&state.database)
    .await
    .map_err(|_| unavailable())?;
    Ok(Json(GroupList { groups }))
}

async fn create_group(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Json(request): Json<CreateGroup>,
) -> ApiResult<(StatusCode, Json<UserGroup>)> {
    require_owner(&session).await?;
    validate_csrf(&session, &headers).await?;
    let name = validate_name(&request.name)?;
    let _operation = state.account_lifecycle_lock.lock().await;
    require_owner(&session).await?;
    let mut transaction = state.database.begin().await.map_err(|_| unavailable())?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vpn_user_group")
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| unavailable())?;
    if count >= MAX_GROUPS {
        return Err(api_error(StatusCode::CONFLICT, "user_group_limit"));
    }
    let id = uuid::Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO vpn_user_group(id,name) VALUES(?,?)")
        .bind(&id)
        .bind(name)
        .execute(&mut *transaction)
        .await
        .map_err(group_write_error)?;
    audit(&mut transaction, &session, "create_user_group", &id, None).await?;
    transaction.commit().await.map_err(|_| unavailable())?;
    Ok((
        StatusCode::CREATED,
        Json(UserGroup {
            id,
            name: name.into(),
            revision: 1,
            member_count: 0,
        }),
    ))
}

fn group_write_error(error: sqlx::Error) -> (StatusCode, Json<ApiError>) {
    if matches!(&error, sqlx::Error::Database(e) if e.is_unique_violation()) {
        api_error(StatusCode::CONFLICT, "user_group_exists")
    } else {
        unavailable()
    }
}

async fn update_group(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(request): Json<UpdateGroup>,
) -> ApiResult<StatusCode> {
    require_owner(&session).await?;
    validate_csrf(&session, &headers).await?;
    let name = validate_name(&request.name)?;
    if !valid_id(&id) || !(1..i64::MAX).contains(&request.expected_revision) {
        return Err(api_error(StatusCode::BAD_REQUEST, "user_group_invalid"));
    }
    let _operation = state.account_lifecycle_lock.lock().await;
    require_owner(&session).await?;
    let mut transaction = state.database.begin().await.map_err(|_| unavailable())?;
    let changed = sqlx::query("UPDATE vpn_user_group SET name=?,revision=revision+1,updated_at=unixepoch() WHERE id=? AND revision=?")
        .bind(name).bind(&id).bind(request.expected_revision)
        .execute(&mut *transaction).await.map_err(group_write_error)?.rows_affected();
    if changed != 1 {
        return Err(conflict());
    }
    audit(&mut transaction, &session, "rename_user_group", &id, None).await?;
    transaction.commit().await.map_err(|_| unavailable())?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_group(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(request): Json<DeleteGroup>,
) -> ApiResult<StatusCode> {
    require_owner(&session).await?;
    validate_csrf(&session, &headers).await?;
    if !valid_id(&id) || request.expected_revision < 1 {
        return Err(api_error(StatusCode::BAD_REQUEST, "user_group_invalid"));
    }
    let _operation = state.account_lifecycle_lock.lock().await;
    require_owner(&session).await?;
    let mut transaction = state.database.begin().await.map_err(|_| unavailable())?;
    // Increment member revisions before clearing the group. A stale Edit dialog
    // must not silently overwrite metadata after its group was removed.
    sqlx::query("UPDATE vpn_user_metadata SET group_id=NULL,revision=revision+1,updated_at=unixepoch() WHERE group_id=?")
        .bind(&id).execute(&mut *transaction).await.map_err(|_| unavailable())?;
    let deleted = sqlx::query("DELETE FROM vpn_user_group WHERE id=? AND revision=?")
        .bind(&id)
        .bind(request.expected_revision)
        .execute(&mut *transaction)
        .await
        .map_err(|_| unavailable())?
        .rows_affected();
    if deleted != 1 {
        return Err(conflict());
    }
    audit(&mut transaction, &session, "delete_user_group", &id, None).await?;
    transaction.commit().await.map_err(|_| unavailable())?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_metadata(
    State(state): State<AppState>,
    session: Session,
    Query(query): Query<MetadataQuery>,
) -> ApiResult<Json<MetadataList>> {
    require_admin_read(&session).await?;
    let q = query.q.unwrap_or_default();
    let limit = query.limit.unwrap_or(100);
    let group = query.group_id.filter(|g| !g.is_empty());
    let after = query.after.filter(|v| !v.is_empty());
    if q.chars().count() > 200
        || q.chars().any(char::is_control)
        || !(1..=100).contains(&limit)
        || group.as_deref().is_some_and(|g| !valid_id(g))
        || after.as_deref().is_some_and(|a| !valid_vpn_username(a))
    {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "user_organization_filter_invalid",
        ));
    }
    // instr() treats '%' and '_' literally: search input cannot expand into SQL
    // wildcards. SQLite lower() is ASCII case-insensitive, documented in UI help.
    let mut users = sqlx::query_as::<_, UserMetadata>(
        "SELECT a.account_id,a.username,m.group_id,g.name AS group_name,
                COALESCE(m.notes,'') AS notes,COALESCE(m.revision,0) AS revision
         FROM vpn_account a LEFT JOIN vpn_user_metadata m ON m.account_id=a.account_id
         LEFT JOIN vpn_user_group g ON g.id=m.group_id
         WHERE a.status='active'
           AND (? IS NULL OR a.username>? COLLATE NOCASE)
           AND (? IS NULL OR (?='ungrouped' AND m.group_id IS NULL) OR m.group_id=?)
           AND (?='' OR instr(lower(a.username),lower(?))>0
                OR instr(lower(a.email),lower(?))>0
                OR instr(lower(COALESCE(m.notes,'')),lower(?))>0
                OR instr(lower(COALESCE(g.name,'')),lower(?))>0)
         ORDER BY a.username COLLATE NOCASE LIMIT ?",
    )
    .bind(after.as_deref())
    .bind(after.as_deref())
    .bind(group.as_deref())
    .bind(group.as_deref())
    .bind(group.as_deref())
    .bind(&q)
    .bind(&q)
    .bind(&q)
    .bind(&q)
    .bind(&q)
    .bind(limit + 1)
    .fetch_all(&state.database)
    .await
    .map_err(|_| unavailable())?;
    let next_after = if users.len() > limit as usize {
        users.truncate(limit as usize);
        users.last().map(|u| u.username.clone())
    } else {
        None
    };
    Ok(Json(MetadataList { users, next_after }))
}

async fn metadata(database: &SqlitePool, username: &str) -> ApiResult<UserMetadata> {
    sqlx::query_as::<_, UserMetadata>(
        "SELECT a.account_id,a.username,m.group_id,g.name AS group_name,
                COALESCE(m.notes,'') AS notes,COALESCE(m.revision,0) AS revision
         FROM vpn_account a LEFT JOIN vpn_user_metadata m ON m.account_id=a.account_id
         LEFT JOIN vpn_user_group g ON g.id=m.group_id
         WHERE a.username=? COLLATE NOCASE AND a.status='active'",
    )
    .bind(username)
    .fetch_optional(database)
    .await
    .map_err(|_| unavailable())?
    .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "vpn_user_not_found"))
}

async fn get_metadata(
    State(state): State<AppState>,
    session: Session,
    Path(username): Path<String>,
) -> ApiResult<Json<UserMetadata>> {
    require_admin_read(&session).await?;
    if !valid_vpn_username(&username) {
        return Err(api_error(StatusCode::BAD_REQUEST, "vpn_username_invalid"));
    }
    Ok(Json(metadata(&state.database, &username).await?))
}

async fn update_metadata(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(request): Json<UpdateMetadata>,
) -> ApiResult<Json<UserMetadata>> {
    require_user_manager(&session).await?;
    validate_csrf(&session, &headers).await?;
    if !valid_vpn_username(&username)
        || !valid_id(&request.expected_account_id)
        || !(0..i64::MAX).contains(&request.expected_revision)
        || request.group_id.as_deref().is_some_and(|g| !valid_id(g))
    {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "user_organization_invalid",
        ));
    }
    validate_notes(&request.notes)?;
    let _operation = state.account_lifecycle_lock.lock().await;
    admin_roles::require_current_user_manager(&state, &session).await?;
    let current = metadata(&state.database, &username).await?;
    if current.account_id != request.expected_account_id
        || current.revision != request.expected_revision
    {
        return Err(conflict());
    }
    if current.group_id == request.group_id && current.notes == request.notes {
        return Ok(Json(current));
    }
    let mut transaction = state.database.begin().await.map_err(|_| unavailable())?;
    if let Some(group) = &request.group_id {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM vpn_user_group WHERE id=?)")
                .bind(group)
                .fetch_one(&mut *transaction)
                .await
                .map_err(|_| unavailable())?;
        if !exists {
            return Err(api_error(StatusCode::CONFLICT, "user_group_not_found"));
        }
    }
    let changed = sqlx::query(
        "INSERT INTO vpn_user_metadata(account_id,group_id,notes) VALUES(?,?,?)
         ON CONFLICT(account_id) DO UPDATE SET group_id=excluded.group_id,notes=excluded.notes,
            revision=vpn_user_metadata.revision+1,updated_at=unixepoch()
         WHERE vpn_user_metadata.revision=?",
    )
    .bind(&current.account_id)
    .bind(&request.group_id)
    .bind(&request.notes)
    .bind(request.expected_revision)
    .execute(&mut *transaction)
    .await
    .map_err(|_| unavailable())?
    .rows_affected();
    if changed != 1 {
        return Err(conflict());
    }
    let details = serde_json::json!({"group_changed": current.group_id != request.group_id,
        "notes_changed": current.notes != request.notes});
    audit(
        &mut transaction,
        &session,
        "edit_user_organization",
        &current.account_id,
        Some(&details.to_string()),
    )
    .await?;
    transaction.commit().await.map_err(|_| unavailable())?;
    Ok(Json(metadata(&state.database, &username).await?))
}

async fn audit(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    session: &Session,
    action: &str,
    target: &str,
    metadata: Option<&str>,
) -> ApiResult<()> {
    let (Some(actor), Some(role)) = session_user(session).await? else {
        return Err(unavailable());
    };
    sqlx::query("INSERT INTO portal_audit_event(actor,actor_role,action,target,outcome,metadata) VALUES(?,?,?,?,'success',?)")
        .bind(&actor).bind(if management_api::api_actor(&actor) { "api" } else { role.as_str() }).bind(action).bind(target).bind(metadata)
        .execute(&mut **transaction).await.map_err(|_| unavailable())?;
    sqlx::query("DELETE FROM portal_audit_event WHERE id NOT IN (SELECT id FROM portal_audit_event ORDER BY id DESC LIMIT 10000)")
        .execute(&mut **transaction).await.map_err(|_| unavailable())?;
    Ok(())
}

#[cfg(test)]
#[path = "user_groups_tests.rs"]
mod tests;
