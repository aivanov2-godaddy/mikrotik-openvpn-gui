//! Explicitly-created, portal-owned PPP profiles. No policy is installed by startup.
use super::*;
use std::collections::BTreeMap;

type ApiResult<T> = Result<T, (StatusCode, Json<ApiError>)>;
type Settings = BTreeMap<String, String>;
const COPY_FIELDS: &[&str] = &[
    "local-address",
    "remote-address",
    "dns-server",
    "use-encryption",
    "use-compression",
    "change-tcp-mss",
    "use-ipv6",
    "only-one",
    "bridge",
    "bridge-learning",
    "bridge-horizon",
    "bridge-path-cost",
    "incoming-filter",
    "outgoing-filter",
    "address-list",
    "interface-list",
    "queue-type",
    "insert-queue-before",
    "remote-ipv6-prefix-pool",
    "remote-ipv6-prefix",
    "dhcpv6-pd-pool",
    "dhcpv6-use-radius",
    "idle-timeout",
];

#[derive(Clone, Serialize, sqlx::FromRow)]
pub(super) struct AccessPolicy {
    id: String,
    name: String,
    base_profile: String,
    profile_name: String,
    #[serde(skip_serializing)]
    routeros_id: Option<String>,
    upload_mbps: Option<i64>,
    download_mbps: Option<i64>,
    session_minutes: Option<i64>,
    #[serde(skip_serializing)]
    settings_json: String,
    status: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PolicyRequest {
    name: String,
    base_profile: String,
    upload_mbps: Option<i64>,
    download_mbps: Option<i64>,
    session_minutes: Option<i64>,
}

#[derive(Deserialize)]
struct RouterProfile {
    #[serde(rename = ".id")]
    id: String,
    name: String,
    #[serde(default)]
    comment: String,
    #[serde(flatten)]
    values: BTreeMap<String, serde_json::Value>,
}

#[derive(Serialize)]
pub(super) struct PolicyList {
    policies: Vec<AccessPolicy>,
    base_profiles: Vec<String>,
    routeros_available: bool,
}

fn failure(code: &'static str) -> (StatusCode, Json<ApiError>) {
    api_error(StatusCode::CONFLICT, code)
}
fn validate(request: &PolicyRequest) -> ApiResult<()> {
    if request.name.trim().is_empty()
        || request.name.trim().len() > 80
        || request.name.chars().any(char::is_control)
        || request.base_profile.is_empty()
        || request.base_profile.len() > 128
        || request.base_profile.chars().any(char::is_control)
        || request
            .upload_mbps
            .is_some_and(|v| !(1..=100_000).contains(&v))
        || request
            .download_mbps
            .is_some_and(|v| !(1..=100_000).contains(&v))
        || request
            .session_minutes
            .is_some_and(|v| !(1..=10_080).contains(&v))
    {
        return Err(api_error(StatusCode::BAD_REQUEST, "access_policy_invalid"));
    }
    Ok(())
}
fn marker(id: &str) -> String {
    format!("vpn-portal-policy:{id}")
}
fn owned<'a>(
    policy: &AccessPolicy,
    profiles: &'a [RouterProfile],
) -> ApiResult<Option<&'a RouterProfile>> {
    let rows: Vec<_> = profiles
        .iter()
        .filter(|p| p.name == policy.profile_name || p.comment == marker(&policy.id))
        .collect();
    if rows.is_empty() {
        return Ok(None);
    }
    if rows.len() != 1
        || rows[0].name != policy.profile_name
        || rows[0].comment != marker(&policy.id)
        || policy
            .routeros_id
            .as_ref()
            .is_some_and(|id| id != &rows[0].id)
        || !valid_routeros_id(&rows[0].id)
    {
        return Err(failure("access_policy_routeros_mismatch"));
    }
    Ok(Some(rows[0]))
}
fn value<'a>(profile: &'a RouterProfile, key: &str) -> &'a str {
    profile
        .values
        .get(key)
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
}
fn rate_parts(raw: &str) -> Option<(u64, u64)> {
    fn rate(raw: &str) -> Option<u64> {
        let (digits, scale) = match raw.as_bytes().last()? {
            b'k' | b'K' => (&raw[..raw.len() - 1], 1_000),
            b'm' | b'M' => (&raw[..raw.len() - 1], 1_000_000),
            b'g' | b'G' => (&raw[..raw.len() - 1], 1_000_000_000),
            _ => (raw, 1),
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse::<u64>().ok()?.checked_mul(scale)
    }
    if raw.is_empty() {
        return Some((0, 0));
    }
    let mut parts = raw.split('/');
    let upload = rate(parts.next()?)?;
    let download = parts.next().map(rate).unwrap_or(Some(upload))?;
    if parts.next().is_some() {
        return None;
    }
    Some((upload, download))
}
fn duration_seconds(raw: &str) -> Option<u64> {
    if raw.is_empty() || raw == "0" {
        return Some(0);
    }
    if raw.contains(':') {
        let fields: Vec<_> = raw.split(':').collect();
        if fields.len() != 3 {
            return None;
        }
        let split = fields[0]
            .char_indices()
            .rev()
            .find(|(_, c)| !c.is_ascii_digit())
            .map_or(0, |(i, c)| i + c.len_utf8());
        let prefix = if split == 0 {
            0
        } else {
            duration_seconds(&fields[0][..split])?
        };
        let hours = fields[0][split..].parse::<u64>().ok()?;
        let minutes = fields[1].parse::<u64>().ok()?;
        let seconds = fields[2].parse::<u64>().ok()?;
        if minutes >= 60 || seconds >= 60 {
            return None;
        }
        return prefix
            .checked_add(hours.checked_mul(3600)?)?
            .checked_add(minutes * 60)?
            .checked_add(seconds);
    }
    let mut total = 0u64;
    let mut digits = String::new();
    for c in raw.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        let scale = match c {
            'w' => 604800,
            'd' => 86400,
            'h' => 3600,
            'm' => 60,
            's' => 1,
            _ => return None,
        };
        let amount = digits.parse::<u64>().ok()?;
        digits.clear();
        total = total.checked_add(amount.checked_mul(scale)?)?;
    }
    if digits.is_empty() { Some(total) } else { None }
}
fn verified(policy: &AccessPolicy, profile: &RouterProfile) -> bool {
    let Ok(settings) = serde_json::from_str::<Settings>(&policy.settings_json) else {
        return false;
    };
    settings
        .iter()
        .all(|(key, expected)| value(profile, key) == expected)
        && rate_parts(value(profile, "rate-limit"))
            == Some((
                policy.upload_mbps.unwrap_or(0) as u64 * 1_000_000,
                policy.download_mbps.unwrap_or(0) as u64 * 1_000_000,
            ))
        && duration_seconds(value(profile, "session-timeout"))
            == Some(policy.session_minutes.unwrap_or(0) as u64 * 60)
}
async fn profiles(router: &RouterOsClient) -> ApiResult<Vec<RouterProfile>> {
    let properties = format!(
        ".id,name,comment,rate-limit,session-timeout,on-up,on-down,{}",
        COPY_FIELDS.join(",")
    );
    router
        .get_json("ppp/profile", &properties)
        .await
        .map_err(|_| {
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "access_policy_routeros_unavailable",
            )
        })
}
/// Caller holds the account lifecycle lock. Existing non-policy PPP profiles keep
/// their original assignment behavior; managed policies must be active and match
/// their last verified configuration at the moment of assignment.
pub(super) async fn validate_assignment(state: &AppState, profile_name: &str) -> ApiResult<()> {
    let policy =
        sqlx::query_as::<_, AccessPolicy>("SELECT * FROM access_policy WHERE profile_name = ?")
            .bind(profile_name)
            .fetch_optional(&state.database)
            .await
            .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "access_policy_unavailable"))?;
    let Some(policy) = policy else {
        return Ok(());
    };
    if policy.status != "active" {
        return Err(failure("access_policy_not_ready"));
    }
    let router = state
        .routeros
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
    let rows = profiles(router).await?;
    let row = owned(&policy, &rows)?.ok_or_else(|| failure("access_policy_not_ready"))?;
    if !verified(&policy, row) {
        return Err(failure("access_policy_not_ready"));
    }
    Ok(())
}
async fn find(state: &AppState, id: &str) -> ApiResult<AccessPolicy> {
    if uuid::Uuid::parse_str(id).is_err() {
        return Err(api_error(StatusCode::NOT_FOUND, "access_policy_not_found"));
    }
    sqlx::query_as::<_, AccessPolicy>("SELECT * FROM access_policy WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.database)
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "access_policy_unavailable"))?
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "access_policy_not_found"))
}
pub(super) async fn list(
    State(state): State<AppState>,
    session: Session,
) -> ApiResult<Json<PolicyList>> {
    require_admin_read(&session).await?;
    let mut policies = sqlx::query_as::<_, AccessPolicy>(
        "SELECT * FROM access_policy ORDER BY name COLLATE NOCASE",
    )
    .fetch_all(&state.database)
    .await
    .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "access_policy_unavailable"))?;
    let remote = match &state.routeros {
        Some(router) => profiles(router).await.ok(),
        None => None,
    };
    for policy in &mut policies {
        if policy.status == "active" {
            policy.status = match &remote {
                None => "unverified",
                Some(rows) => match owned(policy, rows) {
                    Ok(Some(row)) if verified(policy, row) => "active",
                    _ => "drifted",
                },
            }
            .into();
        }
    }
    let mut base_profiles: Vec<_> = remote
        .as_ref()
        .map(|rows| {
            rows.iter()
                .filter(|p| !p.comment.starts_with("vpn-portal-policy:"))
                .map(|p| p.name.clone())
                .collect()
        })
        .unwrap_or_default();
    base_profiles.sort();
    base_profiles.dedup();
    Ok(Json(PolicyList {
        policies,
        base_profiles,
        routeros_available: remote.is_some(),
    }))
}
pub(super) async fn create(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Json(request): Json<PolicyRequest>,
) -> ApiResult<Json<AccessPolicy>> {
    save(&state, &session, &headers, None, request).await
}
pub(super) async fn update(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(request): Json<PolicyRequest>,
) -> ApiResult<Json<AccessPolicy>> {
    save(&state, &session, &headers, Some(&id), request).await
}
async fn save(
    state: &AppState,
    session: &Session,
    headers: &HeaderMap,
    id: Option<&str>,
    request: PolicyRequest,
) -> ApiResult<Json<AccessPolicy>> {
    let result=async {
        validate_csrf(session,headers).await?;require_owner(session).await?;validate(&request)?;
        let _operation=state.account_lifecycle_lock.lock().await;
        let old=match id {Some(id)=>Some(find(state,id).await?),None=>None};
        if old.as_ref().is_some_and(|p|p.status=="deleting") {return Err(failure("access_policy_delete_pending"));}
        let router=state.routeros.as_ref().ok_or_else(||api_error(StatusCode::SERVICE_UNAVAILABLE,"routeros_unavailable"))?;
        let before=profiles(router).await?;
        if let Some(policy)=&old { owned(policy,&before)?; }
        let base=before.iter().find(|p|p.name==request.base_profile && !p.comment.starts_with("vpn-portal-policy:"))
            .ok_or_else(||failure("access_policy_base_invalid"))?;
        if !value(base,"on-up").is_empty() || !value(base,"on-down").is_empty() {return Err(failure("access_policy_scripted_base_unsupported"));}
        let mut settings=Settings::new();
        for key in COPY_FIELDS {if let Some(v)=base.values.get(*key) {let v=v.as_str().ok_or_else(||failure("access_policy_base_invalid"))?;if v.len()>1024 || v.chars().any(char::is_control){return Err(failure("access_policy_base_invalid"));}settings.insert((*key).into(),v.into());}}
        let id=old.as_ref().map(|p|p.id.clone()).unwrap_or_else(||uuid::Uuid::new_v4().to_string());
        let profile_name=old.as_ref().map(|p|p.profile_name.clone()).unwrap_or_else(||format!("vp-policy-{}",&id[..8]));
        let policy=AccessPolicy {id,name:request.name.trim().into(),base_profile:request.base_profile,profile_name,routeros_id:old.as_ref().and_then(|p|p.routeros_id.clone()),upload_mbps:request.upload_mbps,download_mbps:request.download_mbps,session_minutes:request.session_minutes,settings_json:serde_json::to_string(&settings).map_err(|_|failure("access_policy_invalid"))?,status:"pending".into()};
        let remote=owned(&policy,&before)?;
        if old.is_none() {
            let count:i64=sqlx::query_scalar("SELECT COUNT(*) FROM access_policy").fetch_one(&state.database).await.map_err(|_|failure("access_policy_unavailable"))?;
            if count>=100 {return Err(failure("access_policy_limit"));}
            sqlx::query("INSERT INTO access_policy(id,name,base_profile,profile_name,upload_mbps,download_mbps,session_minutes,settings_json,status) VALUES(?,?,?,?,?,?,?,?,'pending')")
                .bind(&policy.id).bind(&policy.name).bind(&policy.base_profile).bind(&policy.profile_name).bind(policy.upload_mbps).bind(policy.download_mbps).bind(policy.session_minutes).bind(&policy.settings_json).execute(&state.database).await
                .map_err(|_|failure("access_policy_name_exists"))?;
        } else {
            sqlx::query("UPDATE access_policy SET name=?,base_profile=?,upload_mbps=?,download_mbps=?,session_minutes=?,settings_json=?,status='pending',updated_at=CURRENT_TIMESTAMP WHERE id=?")
                .bind(&policy.name).bind(&policy.base_profile).bind(policy.upload_mbps).bind(policy.download_mbps).bind(policy.session_minutes).bind(&policy.settings_json).bind(&policy.id).execute(&state.database).await
                .map_err(|_|failure("access_policy_name_exists"))?;
        }
        let mut body=settings;body.insert("name".into(),policy.profile_name.clone());body.insert("comment".into(),marker(&policy.id));
        body.insert("rate-limit".into(),if policy.upload_mbps.is_none()&&policy.download_mbps.is_none(){String::new()}else{format!("{}M/{}M",policy.upload_mbps.unwrap_or(0),policy.download_mbps.unwrap_or(0))});
        body.insert("session-timeout".into(),policy.session_minutes.map(|v|format!("{v}m")).unwrap_or_else(||"0s".into()));
        // A failed/ambiguous write is reconciled by readback, never blindly repeated.
        let _write=router.write_setup_resource(if remote.is_some(){Method::PATCH}else{Method::PUT},"ppp/profile",remote.map(|p|p.id.as_str()),&body).await;
        let after=profiles(router).await?;
        let actual=owned(&policy,&after)?.ok_or_else(||failure("access_policy_write_unverified"))?;
        if !verified(&policy,actual){return Err(failure("access_policy_write_unverified"));}
        sqlx::query("UPDATE access_policy SET status='active',routeros_id=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(&actual.id).bind(&policy.id).execute(&state.database).await.map_err(|_|failure("access_policy_unavailable"))?;
        record_session_audit(&state.database,session,"save_access_policy",Some(&policy.id),"success",None).await?;
        Ok(Json(AccessPolicy {status:"active".into(),routeros_id:Some(actual.id.clone()),..policy}))
    }.await;
    if let Err((status, error)) = &result {
        record_failed_owner_action(
            &state.database,
            session,
            "save_access_policy",
            id,
            *status,
            error.0.error,
        )
        .await;
    }
    result
}
pub(super) async fn remove(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let result = async {
        validate_csrf(&session, &headers).await?;
        require_owner(&session).await?;
        let _operation = state.account_lifecycle_lock.lock().await;
        let policy = find(&state, &id).await?;
        let router = state
            .routeros
            .as_ref()
            .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "routeros_unavailable"))?;
        let before = profiles(router).await?;
        let actual = owned(&policy, &before)?;
        if let Some(actual) = actual {
            let secrets = router
                .read_ppp_secrets()
                .await
                .map_err(|_| failure("access_policy_usage_unverified"))?;
            if secrets
                .iter()
                .any(|s| s.profile.as_deref() == Some(&policy.profile_name))
            {
                return Err(failure("access_policy_in_use"));
            }
            // PPP profiles are shared by all PPP services, including server defaults.
            for resource in [
                "interface/ovpn-server/server",
                "interface/pppoe-server/server",
                "interface/pptp-server/server",
                "interface/l2tp-server/server",
                "interface/sstp-server/server",
            ] {
                let raw: serde_json::Value = router
                    .get_json(resource, "default-profile")
                    .await
                    .map_err(|_| failure("access_policy_usage_unverified"))?;
                let rows = match raw {
                    serde_json::Value::Array(rows) => rows,
                    serde_json::Value::Object(_) => vec![raw],
                    _ => return Err(failure("access_policy_usage_unverified")),
                };
                if rows.iter().any(|row| {
                    row.get("default-profile")
                        .and_then(serde_json::Value::as_str)
                        == Some(&policy.profile_name)
                }) {
                    return Err(failure("access_policy_in_use"));
                }
            }
            sqlx::query("UPDATE access_policy SET status='deleting' WHERE id=?")
                .bind(&id)
                .execute(&state.database)
                .await
                .map_err(|_| failure("access_policy_unavailable"))?;
            let mut url = router
                .base_url
                .join("ppp/profile")
                .map_err(|_| failure("access_policy_write_unverified"))?;
            url.path_segments_mut()
                .map_err(|_| failure("access_policy_write_unverified"))?
                .push(&actual.id);
            let _write = router
                .write_json::<serde_json::Value>(Method::DELETE, url, None)
                .await;
            if owned(&policy, &profiles(router).await?)?.is_some() {
                return Err(failure("access_policy_write_unverified"));
            }
        }
        sqlx::query("DELETE FROM access_policy WHERE id=?")
            .bind(&id)
            .execute(&state.database)
            .await
            .map_err(|_| failure("access_policy_unavailable"))?;
        record_session_audit(
            &state.database,
            &session,
            "delete_access_policy",
            Some(&id),
            "success",
            None,
        )
        .await?;
        Ok(StatusCode::NO_CONTENT)
    }
    .await;
    if let Err((status, error)) = &result {
        record_failed_owner_action(
            &state.database,
            &session,
            "delete_access_policy",
            Some(&id),
            *status,
            error.0.error,
        )
        .await;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> PolicyRequest {
        PolicyRequest {
            name: "Standard".into(),
            base_profile: "default".into(),
            upload_mbps: Some(10),
            download_mbps: Some(100),
            session_minutes: Some(60),
        }
    }
    fn policy() -> AccessPolicy {
        AccessPolicy {
            id: "d1305f41-3048-4e27-a13b-7645066fe368".into(),
            name: "Standard".into(),
            base_profile: "default".into(),
            profile_name: "vp-policy-test".into(),
            routeros_id: Some("*A".into()),
            upload_mbps: Some(10),
            download_mbps: Some(100),
            session_minutes: Some(60),
            settings_json: r#"{"remote-address":"vpn-pool"}"#.into(),
            status: "active".into(),
        }
    }
    fn profile(policy: &AccessPolicy) -> RouterProfile {
        serde_json::from_value(serde_json::json!({".id":"*A","name":policy.profile_name,"comment":marker(&policy.id),"rate-limit":"10M/100M","session-timeout":"1h","remote-address":"vpn-pool"})).unwrap()
    }
    #[test]
    fn rejects_invalid_limits_and_control_fields() {
        for amount in [0, -1, 100001] {
            let mut r = request();
            r.upload_mbps = Some(amount);
            assert!(validate(&r).is_err());
        }
        let mut r = request();
        r.name = "bad\nname".into();
        assert!(validate(&r).is_err());
        assert!(validate(&request()).is_ok());
    }
    #[test]
    fn verifies_units_direction_duration_and_base_network_settings() {
        let p = policy();
        let mut remote = profile(&p);
        assert!(verified(&p, &remote));
        remote
            .values
            .insert("rate-limit".into(), serde_json::json!("100M/10M"));
        assert!(!verified(&p, &remote));
        remote
            .values
            .insert("rate-limit".into(), serde_json::json!("10000000/100000000"));
        assert!(verified(&p, &remote));
        remote
            .values
            .insert("remote-address".into(), serde_json::json!("different-pool"));
        assert!(!verified(&p, &remote));
        assert_eq!(duration_seconds("01:00:00"), Some(3600));
        assert_eq!(duration_seconds("1w2d3h4m5s"), Some(788645));
        assert_eq!(duration_seconds("1w2d03:04:05"), Some(788645));
        assert_eq!(duration_seconds("1hgarbage"), None);
        assert_eq!(duration_seconds("01:18446744073709551615:00"), None);
    }
    #[test]
    fn refuses_unmanaged_collisions_and_duplicate_markers() {
        let p = policy();
        let mut row = profile(&p);
        row.comment = "operator profile".into();
        assert!(owned(&p, &[row]).is_err());
        assert!(owned(&p, &[profile(&p), profile(&p)]).is_err());
        let rows = vec![profile(&p)];
        assert!(owned(&p, &rows).is_ok_and(|row| row.is_some()));
    }
}
