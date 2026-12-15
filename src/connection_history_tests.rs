use super::*;

async fn database() -> SqlitePool {
    let db = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::raw_sql("PRAGMA foreign_keys=ON; CREATE TABLE vpn_account(account_id TEXT PRIMARY KEY,username TEXT); INSERT INTO vpn_account VALUES('id1','alice');")
        .execute(&db).await.unwrap();
    sqlx::raw_sql(include_str!("../migrations/0015_connection_history.sql"))
        .execute(&db)
        .await
        .unwrap();
    db
}
fn sample(uptime: i64, counters: Option<(u64, u64)>) -> Sample {
    Sample {
        account_id: "id1".into(),
        key: "session1".into(),
        source_ip: Some("203.0.113.1".into()),
        assigned_ip: Some("10.8.0.2".into()),
        uptime: Some(uptime),
        counters,
        interface: Some("ovpn-alice".into()),
    }
}
fn bound() -> HashSet<&'static str> {
    HashSet::from(["id1"])
}
async fn scalar(db: &SqlitePool, query: &'static str) -> i64 {
    sqlx::query_scalar(query).fetch_one(db).await.unwrap()
}

#[tokio::test]
async fn continuous_deltas_end_observation_and_replay_are_conservative() {
    let db = database().await;
    persist(&db, &[sample(100, Some((100, 200)))], &bound(), 1000, 1000)
        .await
        .unwrap();
    persist(&db, &[sample(130, Some((150, 300)))], &bound(), 1030, 1030)
        .await
        .unwrap();
    persist(&db, &[sample(130, Some((150, 300)))], &bound(), 1030, 1030)
        .await
        .unwrap();
    assert_eq!(
        scalar(&db, "SELECT count(*) FROM vpn_connection_observation").await,
        1
    );
    assert_eq!(
        scalar(&db, "SELECT upload_bytes FROM vpn_connection_observation").await,
        50
    );
    assert_eq!(
        scalar(&db, "SELECT download_bytes FROM vpn_connection_observation").await,
        100
    );
    assert_eq!(
        scalar(
            &db,
            "SELECT measured_intervals FROM vpn_connection_observation"
        )
        .await,
        1
    );
    assert_eq!(
        scalar(
            &db,
            "SELECT estimated_started_at FROM vpn_connection_observation"
        )
        .await,
        900
    );
    persist(&db, &[], &bound(), 1060, 1060).await.unwrap();
    let ended: (i64, i64, String) = sqlx::query_as(
        "SELECT last_seen_at,ended_observed_at,end_reason FROM vpn_connection_observation",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(ended, (1030, 1060, "not_observed".into()));
}

#[tokio::test]
async fn short_failure_restart_long_gap_and_reboot_split_segments() {
    for reason in ["observation_gap", "collector_restart"] {
        let db = database().await;
        persist(&db, &[sample(100, Some((100, 200)))], &bound(), 1000, 1000)
            .await
            .unwrap();
        break_collection_at(&db, reason, 1010).await.unwrap();
        persist(&db, &[sample(130, Some((500, 600)))], &bound(), 1030, 1030)
            .await
            .unwrap();
        assert_eq!(
            scalar(&db, "SELECT count(*) FROM vpn_connection_observation").await,
            2
        );
        assert_eq!(
            scalar(
                &db,
                "SELECT sum(upload_bytes) FROM vpn_connection_observation"
            )
            .await,
            0
        );
        let end: String =
            sqlx::query_scalar("SELECT end_reason FROM vpn_connection_observation WHERE id=1")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(end, reason);
    }
    for (now, router, session, reason) in [
        (1200, 1200, 300, "observation_gap"),
        (1030, 5, 5, "router_restarted"),
        (1030, 1030, 1, "session_changed"),
    ] {
        let db = database().await;
        persist(&db, &[sample(100, Some((100, 200)))], &bound(), 1000, 1000)
            .await
            .unwrap();
        persist(
            &db,
            &[sample(session, Some((500, 600)))],
            &bound(),
            router,
            now,
        )
        .await
        .unwrap();
        let end: String =
            sqlx::query_scalar("SELECT end_reason FROM vpn_connection_observation WHERE id=1")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(end, reason);
        assert_eq!(
            scalar(
                &db,
                "SELECT sum(upload_bytes) FROM vpn_connection_observation"
            )
            .await,
            0
        );
    }
}

#[tokio::test]
async fn missing_ambiguous_and_reset_counters_never_backfill() {
    let db = database().await;
    for (step, counters) in [
        Some((100, 200)),
        None,
        Some((800, 900)),
        Some((20, 30)),
        Some((40, 60)),
    ]
    .into_iter()
    .enumerate()
    {
        persist(
            &db,
            &[sample(100 + step as i64 * 30, counters)],
            &bound(),
            1000 + step as i64 * 30,
            1000 + step as i64 * 30,
        )
        .await
        .unwrap();
    }
    assert_eq!(
        scalar(&db, "SELECT count(*) FROM vpn_connection_observation").await,
        1
    );
    assert_eq!(
        scalar(
            &db,
            "SELECT measured_intervals FROM vpn_connection_observation"
        )
        .await,
        1
    );
    assert_eq!(
        scalar(
            &db,
            "SELECT excluded_intervals FROM vpn_connection_observation"
        )
        .await,
        4
    );
    assert_eq!(
        scalar(&db, "SELECT upload_bytes FROM vpn_connection_observation").await,
        20
    );
}

#[tokio::test]
async fn multiple_sessions_missing_uptime_and_unbound_account_are_explicit() {
    let db = database().await;
    let mut second = sample(10, None);
    second.key = "session2".into();
    persist(&db, &[sample(100, None), second], &bound(), 1000, 1000)
        .await
        .unwrap();
    let mut missing = sample(130, None);
    missing.uptime = None;
    persist(&db, &[missing], &bound(), 1030, 1030)
        .await
        .unwrap();
    assert_eq!(
        scalar(
            &db,
            "SELECT count(*) FROM vpn_connection_observation WHERE end_reason='session_changed'"
        )
        .await,
        2
    );
    persist(&db, &[], &HashSet::new(), 1060, 1060)
        .await
        .unwrap();
    assert_eq!(
        scalar(
            &db,
            "SELECT count(*) FROM vpn_connection_observation WHERE end_reason='account_unbound'"
        )
        .await,
        1
    );
}

#[tokio::test]
async fn deleted_account_history_cannot_transfer_to_reused_username() {
    let db = database().await;
    persist(&db, &[sample(100, None)], &bound(), 1000, 1000)
        .await
        .unwrap();
    sqlx::query("DELETE FROM vpn_account WHERE account_id='id1'")
        .execute(&db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO vpn_account VALUES('replacement','alice')")
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(
        scalar(&db, "SELECT count(*) FROM vpn_connection_observation").await,
        0
    );
    let mut replacement = sample(130, None);
    replacement.account_id = "replacement".into();
    persist(
        &db,
        &[replacement],
        &HashSet::from(["replacement"]),
        1030,
        1030,
    )
    .await
    .unwrap();
    assert_eq!(
        scalar(&db, "SELECT first_seen_at FROM vpn_connection_observation").await,
        1030
    );
}

#[tokio::test]
async fn observation_binding_and_duplicate_identities_fail_closed() {
    let db = database().await;
    let accounts = vec![PortalAccountLink {
        account_id: "id1".into(),
        username: "alice".into(),
        routeros_id: "*1".into(),
        expires_at: None,
    }];
    let secret:RouterPppSecret=serde_json::from_value(serde_json::json!({".id":"*1","name":"alice","service":"ovpn","comment":"vpn-portal-managed:wrong"})).unwrap();
    let session = || {
        serde_json::from_value::<RouterActiveVpnSession>(serde_json::json!({".id":"*A","name":"alice","service":"ovpn","uptime":"1m","caller-id":"<script>"})).unwrap()
    };
    observe(&db, &accounts, &[secret], &[session()], &[], 1000, 1000)
        .await
        .unwrap();
    assert_eq!(
        scalar(&db, "SELECT count(*) FROM vpn_connection_observation").await,
        0
    );
    let secrets=vec![serde_json::from_value(serde_json::json!({".id":"*1","name":"alice","service":"ovpn","comment":"vpn-portal-managed:id1"})).unwrap()];
    assert!(
        observe(
            &db,
            &accounts,
            &secrets,
            &[session(), session()],
            &[],
            1030,
            1030
        )
        .await
        .is_err()
    );
    observe(&db, &accounts, &secrets, &[session()], &[], 1030, 1030)
        .await
        .unwrap();
    let source: Option<String> =
        sqlx::query_scalar("SELECT source_ip FROM vpn_connection_observation")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(source, None);
}

#[tokio::test]
async fn retention_caps_and_overflow_are_transactional() {
    let db = database().await;
    persist(&db, &[sample(100, Some((100, 200)))], &bound(), 1000, 1000)
        .await
        .unwrap();
    sqlx::query("UPDATE vpn_connection_observation SET upload_bytes=9223372036854775807")
        .execute(&db)
        .await
        .unwrap();
    assert!(
        persist(&db, &[sample(130, Some((101, 200)))], &bound(), 1030, 1030)
            .await
            .is_err()
    );
    assert_eq!(
        scalar(&db, "SELECT last_sample_at FROM vpn_connection_collection").await,
        1000
    );
    sqlx::query(
        "UPDATE vpn_connection_observation SET ended_observed_at=1001,end_reason='not_observed'",
    )
    .execute(&db)
    .await
    .unwrap();
    sqlx::query("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<20005) INSERT INTO vpn_connection_observation(account_id,session_key,first_seen_at,last_seen_at,ended_observed_at,end_reason,router_uptime) SELECT 'id1',CAST(i AS TEXT),1000,1000,1001,'not_observed',1000 FROM n").execute(&db).await.unwrap();
    persist(&db, &[], &bound(), 1030, 1030).await.unwrap();
    assert_eq!(
        scalar(&db, "SELECT count(*) FROM vpn_connection_observation").await,
        MAX_ROWS
    );
    persist(&db, &[], &bound(), 20_000_000, 20_000_000)
        .await
        .unwrap();
    assert_eq!(
        scalar(&db, "SELECT count(*) FROM vpn_connection_observation").await,
        0
    );
}

#[tokio::test]
async fn moved_interface_excludes_counter_jump_without_inventing_session_reconnect() {
    let db = database().await;
    persist(&db, &[sample(100, Some((100, 200)))], &bound(), 1000, 1000)
        .await
        .unwrap();
    let mut moved = sample(130, Some((9000, 10000)));
    moved.interface = Some("different-tunnel".into());
    persist(&db, &[moved], &bound(), 1030, 1030).await.unwrap();
    assert_eq!(
        scalar(&db, "SELECT count(*) FROM vpn_connection_observation").await,
        1
    );
    assert_eq!(
        scalar(&db, "SELECT upload_bytes FROM vpn_connection_observation").await,
        0
    );
    let mut resumed = sample(160, Some((9050, 10100)));
    resumed.interface = Some("different-tunnel".into());
    persist(&db, &[resumed], &bound(), 1060, 1060)
        .await
        .unwrap();
    assert_eq!(
        scalar(&db, "SELECT upload_bytes FROM vpn_connection_observation").await,
        50
    );
    assert_eq!(
        scalar(
            &db,
            "SELECT measured_intervals FROM vpn_connection_observation"
        )
        .await,
        1
    );
    assert_eq!(
        scalar(
            &db,
            "SELECT excluded_intervals FROM vpn_connection_observation"
        )
        .await,
        2
    );
}
