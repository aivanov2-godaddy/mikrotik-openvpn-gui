use super::*;

type ApiResult<T> = Result<T, (StatusCode, Json<ApiError>)>;

pub(super) fn validate(query: &AuditHistoryQuery) -> ApiResult<()> {
    if query.before.is_some_and(|id| id <= 0) {
        return Err(api_error(StatusCode::BAD_REQUEST, "audit_cursor_invalid"));
    }
    if query.action.as_deref().is_some_and(|a| {
        !a.is_empty()
            && !matches!(
                a,
                "create_administrator"
                    | "create_api_token"
                    | "revoke_api_token"
                    | "api_request"
                    | "create_user_group"
                    | "rename_user_group"
                    | "delete_user_group"
                    | "edit_user_organization"
                    | "configure_telegram"
                    | "test_telegram"
                    | "update_administrator"
                    | "delete_administrator"
                    | "bulk_preview"
                    | "owner_reauthenticate"
                    | "register_owner_passkey"
                    | "remove_owner_passkey"
                    | "regenerate_recovery_codes"
                    | "revoke_owner_session"
                    | "save_access_policy"
                    | "delete_access_policy"
                    | "sign_in"
                    | "sign_out"
                    | "create_user"
                    | "edit_user_profile"
                    | "change_user_password"
                    | "suspend_user"
                    | "activate_user"
                    | "delete_user"
                    | "download_profile"
                    | "disconnect_user"
                    | "set_user_expiry"
                    | "expire_user"
            )
    }) || query
        .outcome
        .as_deref()
        .is_some_and(|o| !o.is_empty() && !matches!(o, "success" | "failure" | "rate_limited"))
        || query
            .username
            .as_deref()
            .is_some_and(|u| u.len() > 254 || u.chars().any(char::is_control))
    {
        return Err(api_error(StatusCode::BAD_REQUEST, "audit_filter_invalid"));
    }
    for date in [&query.from, &query.until]
        .into_iter()
        .flatten()
        .filter(|v| !v.is_empty())
    {
        if !valid_date(date) {
            return Err(api_error(StatusCode::BAD_REQUEST, "audit_filter_invalid"));
        }
    }
    if let (Some(from), Some(until)) = (
        query.from.as_deref().filter(|v| !v.is_empty()),
        query.until.as_deref().filter(|v| !v.is_empty()),
    ) && from > until
    {
        return Err(api_error(StatusCode::BAD_REQUEST, "audit_filter_invalid"));
    }
    Ok(())
}

fn valid_date(value: &str) -> bool {
    if value.len() != 10
        || !value.is_ascii()
        || value.as_bytes()[4] != b'-'
        || value.as_bytes()[7] != b'-'
        || value
            .bytes()
            .enumerate()
            .any(|(i, b)| i != 4 && i != 7 && !b.is_ascii_digit())
    {
        return false;
    }
    let (Ok(year), Ok(month), Ok(day)) = (
        value[..4].parse::<i32>(),
        value[5..7].parse::<u8>(),
        value[8..].parse::<u8>(),
    ) else {
        return false;
    };
    time::Month::try_from(month)
        .ok()
        .and_then(|month| time::Date::from_calendar_date(year, month, day).ok())
        .is_some()
}

pub(super) async fn load(
    database: &SqlitePool,
    query: &AuditHistoryQuery,
    limit: i64,
) -> ApiResult<Vec<AuditEvent>> {
    let action = query.action.as_deref().filter(|v| !v.is_empty());
    let outcome = query.outcome.as_deref().filter(|v| !v.is_empty());
    let username = query.username.as_deref().filter(|v| !v.is_empty());
    let from = query.from.as_deref().filter(|v| !v.is_empty());
    let until = query.until.as_deref().filter(|v| !v.is_empty());
    sqlx::query_as::<_, AuditEvent>(
        "SELECT id,actor,actor_role,action,target,outcome,metadata,created_at FROM portal_audit_event
        WHERE (? IS NULL OR action=?) AND (? IS NULL OR outcome=?)
        AND (? IS NULL OR actor=? OR target=?)
        AND (? IS NULL OR created_at >= ? || ' 00:00:00')
        AND (? IS NULL OR created_at <= ? || ' 23:59:59')
        AND (? IS NULL OR id < ?) ORDER BY id DESC LIMIT ?")
        .bind(action).bind(action).bind(outcome).bind(outcome)
        .bind(username).bind(username).bind(username)
        .bind(from).bind(from).bind(until).bind(until)
        .bind(query.before).bind(query.before).bind(limit)
        .fetch_all(database).await.map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE,"audit_history_unavailable"))
}

// Quote every cell and neutralize spreadsheet formulas, including whitespace prefixes.
fn csv_cell(value: &str) -> String {
    let formula = value.trim_start().starts_with(['=', '+', '-', '@'])
        || value.starts_with(['\t', '\r', '\n']);
    format!(
        "\"{}{}\"",
        if formula { "'" } else { "" },
        value.replace('"', "\"\"")
    )
}

pub(super) async fn export(
    State(state): State<AppState>,
    session: Session,
    Query(mut query): Query<AuditHistoryQuery>,
) -> ApiResult<Response> {
    require_admin_read(&session).await?;
    validate(&query)?;
    // Export the complete filtered retained history, irrespective of page cursor.
    query.before = None;
    let rows = load(&state.database, &query, 10000).await?;
    let mut csv = String::from("\u{feff}UTC time,Actor,Role,Action,Target,Outcome,Details\r\n");
    for event in rows {
        let fields = [
            event.created_at,
            event.actor,
            event.actor_role,
            event.action,
            event.target.unwrap_or_default(),
            event.outcome,
            event.metadata.unwrap_or_default(),
        ];
        csv.push_str(
            &fields
                .iter()
                .map(|v| csv_cell(v))
                .collect::<Vec<_>>()
                .join(","),
        );
        csv.push_str("\r\n");
    }
    Ok((
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"vpn-history.csv\"",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        csv,
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn query() -> AuditHistoryQuery {
        AuditHistoryQuery {
            limit: None,
            before: None,
            action: None,
            outcome: None,
            username: None,
            from: None,
            until: None,
        }
    }
    #[test]
    fn dates_and_csv_are_validated() {
        assert!(valid_date("2028-02-29"));
        for value in [
            "2027-02-29",
            "2026-13-01",
            "2026-01-00",
            "2026-1-01",
            "garbage",
            "ééééé",
        ] {
            assert!(!valid_date(value));
        }
        let mut q = query();
        q.from = Some("2026-12-14".into());
        q.until = Some("2026-12-13".into());
        assert!(validate(&q).is_err());
        assert_eq!(csv_cell(" =cmd()"), "\"' =cmd()\"");
        assert_eq!(csv_cell("a,\"b"), "\"a,\"\"b\"");
    }
    #[tokio::test]
    async fn filters_match_actor_or_target_dates_and_literal_user() {
        let db = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::raw_sql(include_str!("../migrations/0007_portal_audit_history.sql"))
            .execute(&db)
            .await
            .unwrap();
        for (actor, target, date) in [
            ("owner", "alice", "2026-12-13 00:00:00"),
            ("alice", "other", "2026-12-13 23:59:59"),
            ("owner", "alice", "2026-12-14 00:00:00"),
            ("bob", "alice%", "2026-12-13 12:00:00"),
        ] {
            sqlx::query("INSERT INTO portal_audit_event(actor,actor_role,action,target,outcome,created_at) VALUES (?,'owner','sign_in',?,'success',?)").bind(actor).bind(target).bind(date).execute(&db).await.unwrap();
        }
        let mut q = query();
        q.username = Some("alice".into());
        q.from = Some("2026-12-13".into());
        q.until = Some("2026-12-13".into());
        let rows = load(&db, &q, 100).await.ok().unwrap();
        assert_eq!(rows.len(), 2);
        q.before = Some(rows[0].id);
        assert_eq!(load(&db, &q, 100).await.ok().unwrap().len(), 1);
    }
}
