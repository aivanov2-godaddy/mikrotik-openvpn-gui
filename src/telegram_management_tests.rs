use super::*;

#[test]
fn read_report_defaults_and_typed_filters_cannot_select_a_write_or_unsupported_period() {
    for (index, op) in OPERATIONS.iter().enumerate() {
        let report = ReadReport::new(index);
        assert_eq!(
            report.is_ok(),
            op.method == "GET" && !op.path.contains('{'),
            "{index}"
        );
        if let Ok(report) = report {
            let form = report.form().unwrap();
            assert!(form.as_object().unwrap().keys().all(|key| key == "query"));
            assert!(report.older(0).is_err());
        }
    }
    assert_eq!(
        ReadReport::new(24).unwrap().form().unwrap(),
        serde_json::json!({"query":{"days":30}})
    );
    assert_eq!(
        ReadReport::new(25).unwrap().form().unwrap(),
        serde_json::json!({"query":{"days":7,"limit":25}})
    );
    assert_eq!(
        ReadReport::new(26).unwrap().form().unwrap(),
        serde_json::json!({"query":{"limit":25}})
    );
    assert_eq!(
        ReadReport::new(21).unwrap().form().unwrap(),
        serde_json::json!({"query":{"q":"","limit":25}})
    );
    assert_eq!(
        ReadReport::new(27).unwrap().form().unwrap(),
        serde_json::json!({"query":{}})
    );
    assert!(ReadReport::new(24).unwrap().period(1).is_err());
    assert_eq!(
        ReadReport::new(25).unwrap().period(1).unwrap().days,
        Some(1)
    );
    let older = ReadReport::new(25)
        .unwrap()
        .period(30)
        .unwrap()
        .older(88)
        .unwrap();
    assert_eq!(
        older.form().unwrap(),
        serde_json::json!({"query":{"days":30,"limit":25,"before":88}})
    );
    assert_eq!(older.period(7).unwrap().before, None);
    for bad in [
        ReadReport {
            operation: 2,
            days: None,
            before: None,
        },
        ReadReport {
            operation: 24,
            days: Some(1),
            before: None,
        },
        ReadReport {
            operation: 25,
            days: Some(7),
            before: Some(-1),
        },
        ReadReport {
            operation: usize::MAX,
            days: None,
            before: None,
        },
    ] {
        assert!(bad.validate().is_err());
    }
}
#[test]
fn report_buttons_only_keep_real_positive_cursors_and_supported_periods() {
    let report = ReadReport::new(25).unwrap().period(30).unwrap();
    let buttons = report_buttons(report, &serde_json::json!({"next_before":88})).unwrap();
    let older = buttons
        .iter()
        .find_map(|(_, a)| {
            if let Action::ReadReport(r) = a {
                r.before.map(|_| *r)
            } else {
                None
            }
        })
        .unwrap();
    assert_eq!(older.days, Some(30));
    assert_eq!(older.before, Some(88));
    for (_, action) in &buttons {
        if let Action::ReadReport(r) = action {
            if r.before.is_none() {
                assert!(matches!(r.days, Some(1 | 7 | 30)))
            }
        } else {
            panic!("non-read report button")
        }
    }
    for invalid in [
        Value::Null,
        serde_json::json!({"next_before":0}),
        serde_json::json!({"next_before":-1}),
        serde_json::json!({"next_before":"88"}),
    ] {
        assert!(
            report_buttons(report, &invalid)
                .unwrap()
                .iter()
                .all(|(_, a)| matches!(a,Action::ReadReport(r) if r.before.is_none()))
        );
    }
    let usage = report_buttons(ReadReport::new(24).unwrap(), &Value::Null).unwrap();
    assert_eq!(usage.len(), 2);
    assert!(
        usage
            .iter()
            .all(|(_, a)| matches!(a,Action::ReadReport(r) if matches!(r.days,Some(7|30))))
    );
}
#[test]
fn account_picker_parses_real_user_wrappers_filters_accounts_and_pages_without_large_state() {
    let mut users: Vec<_> = (0..12)
        .map(|i| serde_json::json!({"username":format!("user{i:02}"),"managed_by_portal":true}))
        .collect();
    users.extend([
        serde_json::json!({"username":"external","managed_by_portal":false}),
        serde_json::json!({"username":"../bad","managed_by_portal":true}),
        serde_json::json!({"username":".","managed_by_portal":true}),
        serde_json::json!({"username":"..","managed_by_portal":true}),
        serde_json::json!({"username":"user00","managed_by_portal":true}),
    ]);
    let value = serde_json::json!({"users":users});
    let (page, next) = account_page(10, None, &value).unwrap();
    assert_eq!(page.len(), 8);
    assert_eq!(page[0], "user00");
    assert_eq!(next.as_deref(), Some("user07"));
    let (page, next) = account_page(10, next.as_deref(), &value).unwrap();
    assert_eq!(page, vec!["user08", "user09", "user10", "user11"]);
    assert!(next.is_none());
    assert!(account_page(10, None, &serde_json::json!([])).is_err());
    let notes =
        serde_json::json!({"users":[{"username":"Bob","account_id":"bound"}],"next_after":"Bob"});
    let (page, next) = account_page(22, Some("alice"), &notes).unwrap();
    assert_eq!(page, vec!["Bob"]);
    assert_eq!(next.as_deref(), Some("Bob"));
    for index in [2, 5, 12, 23, usize::MAX] {
        assert!(validate_account_read(index, Some("alice")).is_err());
    }
    for name in [".", "..", "a/b", "a?x=1", ""] {
        assert!(validate_account_read(10, Some(name)).is_err());
    }
}
async fn seed_read_account(state: &AppState, index: usize, name: &str) {
    sqlx::query("INSERT INTO vpn_account(username,email,password_hash,routeros_id,account_id) VALUES(?,?,'hash',?,?)").bind(name).bind(format!("read{index}@example.test")).bind(format!("*{}",index+100)).bind(format!("read-account-{index}")).execute(&state.database).await.unwrap();
}
#[tokio::test]
async fn all_information_operations_open_without_reply_forms_and_csv_exports_directly() {
    let permissions = [
        "users:read",
        "devices:read",
        "policies:read",
        "groups:read",
        "stats:read",
        "history:read",
        "history:export",
        "health:read",
        "router:setup:read",
        "telegram:read",
    ];
    let state = fixture(&permissions).await;
    let manager = manager();
    let scopes = permissions
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>();
    for (index, op) in OPERATIONS
        .iter()
        .enumerate()
        .filter(|(_, op)| op.method == "GET")
    {
        manager.clear_flow().await;
        manager
            .begin_operation(&state, index, &scopes)
            .await
            .unwrap();
        assert!(
            manager.prompt.lock().await.is_none(),
            "{} unexpectedly asked for input",
            op.label
        );
        assert!(manager.create_flow.lock().await.is_none());
        assert!(
            manager
                .controls
                .lock()
                .await
                .values()
                .all(|control| !matches!(control.action, Action::Confirm(_)))
        );
    }
    let observed = calls(&state).await;
    for (_, body) in observed
        .iter()
        .filter(|(method, _)| *method == "sendMessage")
    {
        let text = body["text"].as_str().unwrap();
        assert!(!text.contains("Reply to this message"));
        assert!(!text.contains("JSON envelope"));
    }
    assert!(
        observed
            .iter()
            .any(|(method, body)| *method == "sendDocument"
                && body["name"] == "portal-history.csv"
                && body["protect_content"] == true)
    );
    let accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM vpn_account")
        .fetch_one(&state.database)
        .await
        .unwrap();
    assert_eq!(accounts, 0);
}
#[tokio::test]
async fn direct_usage_and_connection_callbacks_read_fresh_data_with_periods_and_single_use() {
    let state = fixture(&["stats:read"]).await;
    let manager = manager();
    let scopes = vec!["stats:read".into()];
    manager.begin_operation(&state, 24, &scopes).await.unwrap();
    let (nonce, id) = {
        let controls = manager.controls.lock().await;
        let (n, c) = controls
            .iter()
            .find(|(_, c)| matches!(c.action,Action::ReadReport(r) if r.days==Some(7)))
            .unwrap();
        (n.clone(), c.message_id)
    };
    let count = request_count(&state).await;
    let mut foreign = callback(&nonce, id);
    foreign["callback_query"]["from"]["id"] = serde_json::json!(OWNER + 1);
    manager.handle(&state, &foreign, BOT).await;
    assert_eq!(request_count(&state).await, count);
    manager.handle(&state, &callback(&nonce, id), BOT).await;
    assert_eq!(request_count(&state).await, count + 2);
    assert!(
        calls(&state).await.last().unwrap().1["text"]
            .as_str()
            .unwrap()
            .contains("Requested period: 7 days")
    );
    manager.handle(&state, &callback(&nonce, id), BOT).await;
    assert_eq!(request_count(&state).await, count + 2);
    let report = ReadReport::new(25)
        .unwrap()
        .period(30)
        .unwrap()
        .older(100)
        .unwrap();
    let prepared = manager
        .prepare(&state, 25, report.form().unwrap(), &scopes)
        .await
        .unwrap();
    assert!(prepared.path.contains("before=100"));
    assert!(prepared.path.contains("days=30"));
    assert!(prepared.path.contains("limit=25"));
    manager
        .present_read(
            &state,
            prepared,
            api_reply(serde_json::json!({"observations":[],"next_before":88})),
            Some(report),
        )
        .await
        .unwrap();
    let (nonce, id) = {
        let controls = manager.controls.lock().await;
        let (n, c) = controls
            .iter()
            .find(|(_, c)| matches!(c.action,Action::ReadReport(r) if r.before==Some(88)))
            .unwrap();
        (n.clone(), c.message_id)
    };
    manager.handle(&state, &callback(&nonce, id), BOT).await;
    assert!(
        calls(&state).await.last().unwrap().1["text"]
            .as_str()
            .unwrap()
            .contains("Requested period: 30 days. Older returned page.")
    );
    let (nonce, id) = {
        let controls = manager.controls.lock().await;
        let (n, c) = controls
            .iter()
            .find(|(_, c)| matches!(c.action,Action::ReadReport(r) if r.days==Some(1)))
            .unwrap();
        (n.clone(), c.message_id)
    };
    manager.handle(&state, &callback(&nonce, id), BOT).await;
    assert!(
        calls(&state).await.last().unwrap().1["text"]
            .as_str()
            .unwrap()
            .contains("Requested period: 1 day. Latest returned page.")
    );
}
#[tokio::test]
async fn read_controls_reject_revocation_expiry_bad_indices_and_scope_loss_without_business_writes()
{
    let state = fixture(&["stats:read"]).await;
    let manager = manager();
    let scopes = vec!["stats:read".into()];
    for bad in [
        ReadReport {
            operation: 2,
            days: None,
            before: None,
        },
        ReadReport {
            operation: 25,
            days: Some(7),
            before: Some(0),
        },
    ] {
        assert!(manager.read_report(&state, bad, &scopes).await.is_err());
    }
    assert!(
        manager
            .read_account(&state, 5, "alice", &scopes)
            .await
            .is_err()
    );
    assert_eq!(request_count(&state).await, 0);
    manager.begin_operation(&state, 24, &scopes).await.unwrap();
    let (nonce, id) = {
        let mut controls = manager.controls.lock().await;
        let (n, c) = controls
            .iter_mut()
            .find(|(_, c)| matches!(c.action, Action::ReadReport(_)))
            .unwrap();
        c.expires = now() - 1;
        (n.clone(), c.message_id)
    };
    let before = request_count(&state).await;
    manager.handle(&state, &callback(&nonce, id), BOT).await;
    assert_eq!(request_count(&state).await, before);
    manager.clear_flow().await;
    manager.begin_operation(&state, 24, &scopes).await.unwrap();
    let (nonce, id) = {
        let controls = manager.controls.lock().await;
        let (n, c) = controls
            .iter()
            .find(|(_, c)| matches!(c.action, Action::ReadReport(_)))
            .unwrap();
        (n.clone(), c.message_id)
    };
    sqlx::query("UPDATE management_api_token SET revoked_at=1")
        .execute(&state.database)
        .await
        .unwrap();
    let before = request_count(&state).await;
    manager.handle(&state, &callback(&nonce, id), BOT).await;
    assert_eq!(request_count(&state).await, before);
    assert!(
        manager
            .controls
            .lock()
            .await
            .values()
            .all(|c| matches!(c.action, Action::Home))
    );
}
#[tokio::test]
async fn notes_account_picker_uses_real_nocase_pages_and_never_chooses_the_first_account() {
    let state = fixture(&["groups:read"]).await;
    let manager = manager();
    let scopes = vec!["groups:read".into()];
    for (index, name) in [
        "a00", "a01", "a02", "a03", "a04", "a05", "a06", "alice", "Bob", "carol",
    ]
    .iter()
    .enumerate()
    {
        seed_read_account(&state, index, name).await;
    }
    manager.begin_operation(&state, 22, &scopes).await.unwrap();
    assert!(manager.prompt.lock().await.is_none());
    assert_eq!(request_count(&state).await, 1);
    let output = calls(&state).await.last().unwrap().1.to_string();
    assert!(output.contains("Nothing is selected automatically"));
    assert!(!output.contains("Notes:"));
    let (nonce, id) = {
        let controls = manager.controls.lock().await;
        assert!(controls.len() <= 12);
        let(n,c)=controls.iter().find(|(_,c)|matches!(&c.action,Action::PickAccount{operation:22,after:Some(a)} if a=="alice")).unwrap();
        (n.clone(), c.message_id)
    };
    manager.handle(&state, &callback(&nonce, id), BOT).await;
    let (nonce, id) = {
        let controls = manager.controls.lock().await;
        let(n,c)=controls.iter().find(|(_,c)|matches!(&c.action,Action::ReadAccount{operation:22,username} if username=="Bob")).unwrap();
        (n.clone(), c.message_id)
    };
    assert!(
        !calls(&state)
            .await
            .last()
            .unwrap()
            .1
            .to_string()
            .contains("Notes:")
    );
    manager.handle(&state, &callback(&nonce, id), BOT).await;
    let text = calls(&state).await.last().unwrap().1["text"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(text.contains("User: Bob"));
    assert!(text.contains("Notes: No notes"));
    assert!(manager.prompt.lock().await.is_none());
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM vpn_account")
        .fetch_one(&state.database)
        .await
        .unwrap();
    assert_eq!(count, 10);
}
#[tokio::test]
async fn device_picker_explains_dependent_permission_and_empty_notes_remain_button_only() {
    let state = fixture(&["devices:read"]).await;
    let manager = manager();
    manager
        .begin_operation(&state, 10, &["devices:read".into()])
        .await
        .unwrap();
    assert_eq!(request_count(&state).await, 0);
    assert!(manager.prompt.lock().await.is_none());
    let output = calls(&state).await.last().unwrap().1.to_string();
    assert!(output.contains("also needs users:read"));
    assert!(output.contains("No account was selected"));
    let state = fixture(&["groups:read"]).await;
    let manager = self::manager();
    manager
        .begin_operation(&state, 22, &["groups:read".into()])
        .await
        .unwrap();
    assert!(manager.prompt.lock().await.is_none());
    assert!(
        calls(&state)
            .await
            .last()
            .unwrap()
            .1
            .to_string()
            .contains("No eligible accounts")
    );
    assert!(
        manager
            .controls
            .lock()
            .await
            .values()
            .all(|c| !matches!(c.action, Action::ReadAccount { .. }))
    );
}

async fn field_reply(manager: &Manager, text: &str) -> Value {
    let id = manager.prompt.lock().await.as_ref().unwrap().message_id;
    let mut update = message(text);
    update["message"]["reply_to_message"] =
        callback(&fresh_nonce(), id)["callback_query"]["message"].clone();
    update
}
fn api_reply(value: Value) -> ApiReply {
    ApiReply {
        status: StatusCode::OK,
        bytes: Zeroizing::new(serde_json::to_vec(&value).unwrap()),
    }
}

#[test]
fn project_intents_are_exact_and_never_guess_ambiguous_or_negated_mutations() {
    for text in [
        "can you add me new vpn user",
        "Can you add me a new VPN user?",
        "add user",
    ] {
        assert_eq!(intent(text), Intent::Operation(2));
    }
    assert_eq!(intent("show users"), Intent::Operation(1));
    assert_eq!(intent("show connected users"), Intent::Category(4));
    assert_eq!(intent("router status"), Intent::Operation(0));
    assert_eq!(
        intent("how do I download my profile?"),
        Intent::Help(Help::Profile)
    );
    assert_eq!(intent("suspend user alice"), Intent::Operation(7));
    assert_eq!(intent("❓ Help"), Intent::Help(Help::Overview));
    for text in [
        "don't add user",
        "do not add user",
        "delete or add user",
        "show me how to delete user alice",
        "add user and delete user",
        "suspend user alice and bob",
        "run shell command",
        "add user for someone else please",
    ] {
        assert_eq!(intent(text), Intent::Help(Help::Unknown), "{text}");
    }
    assert_eq!(intent(&"a".repeat(401)), Intent::Help(Help::Unknown));
}
#[tokio::test]
async fn bottom_keyboard_is_persistent_navigation_only_and_inline_actions_are_two_columns() {
    let state = fixture(&["users:read", "users:write", "groups:read"]).await;
    let manager = manager();
    manager.handle(&state, &message("/menu"), BOT).await;
    let observed = calls(&state).await;
    let body = &observed
        .iter()
        .find(|(method, _)| *method == "sendMessage")
        .unwrap()
        .1;
    assert_eq!(body["reply_markup"]["is_persistent"], true);
    assert_eq!(body["reply_markup"]["resize_keyboard"], true);
    let rows = body["reply_markup"]["keyboard"].as_array().unwrap();
    assert!(rows.iter().all(|row| row.as_array().unwrap().len() <= 2));
    let serialized = body.to_string();
    assert!(serialized.contains("👥 VPN users"));
    assert!(!serialized.contains("Diagnostics"));
    assert!(manager.controls.lock().await.is_empty());
    assert_eq!(request_count(&state).await, 1);
    manager.handle(&state, &message(CATEGORIES[0]), BOT).await;
    let observed = calls(&state).await;
    let body = &observed.last().unwrap().1;
    let rows = body["reply_markup"]["inline_keyboard"].as_array().unwrap();
    assert!(rows.iter().all(|row| row.as_array().unwrap().len() <= 2));
    assert_eq!(rows[0][0]["text"], "👥 View users");
    assert_eq!(rows[0][1]["text"], "➕ Add user");
    assert!(!body.to_string().contains("Delete user"));
    assert!(body.to_string().contains("Manage users"));
    assert!(body.get("parse_mode").is_none());
}
#[tokio::test]
async fn guided_add_asks_bound_fields_and_only_prepares_one_confirmed_api_create() {
    let state = fixture(&["users:write"]).await;
    let manager = manager();
    manager
        .handle(&state, &message("can you add me new vpn user"), BOT)
        .await;
    assert!(matches!(
        manager.create_flow.lock().await.as_ref().unwrap().step,
        CreateStep::Username
    ));
    assert_eq!(
        calls(&state).await.last().unwrap().1["reply_markup"]["force_reply"],
        true
    );
    let username = field_reply(&manager, "new-user").await;
    manager.handle(&state, &username, BOT).await;
    assert!(matches!(
        manager.create_flow.lock().await.as_ref().unwrap().step,
        CreateStep::Email
    ));
    let email = field_reply(&manager, "new@example.test").await;
    manager.handle(&state, &email, BOT).await;
    assert!(matches!(
        manager.create_flow.lock().await.as_ref().unwrap().step,
        CreateStep::Password
    ));
    // This looks like a FAQ but is a field value because the reply binding wins.
    let password = "how do I connect";
    let input = field_reply(&manager, password).await;
    manager.handle(&state, &input, BOT).await;
    assert!(manager.create_flow.lock().await.is_none());
    assert!(manager.prompt.lock().await.is_none());
    let controls = manager.controls.lock().await;
    let prepared = controls
        .values()
        .find_map(|c| {
            if let Action::Confirm(p) = &c.action {
                Some(p)
            } else {
                None
            }
        })
        .unwrap();
    assert_eq!(prepared.path, "/vpn-users");
    assert_eq!(prepared.operation, 2);
    let body: Value = serde_json::from_str(prepared.body.as_ref().unwrap()).unwrap();
    assert_eq!(body["password"], password);
    assert_eq!(body["username"], "new-user");
    assert_eq!(body.as_object().unwrap().len(), 4);
    assert!(body.get("profile").is_none());
    assert!(body.get("expires_at").is_none());
    drop(controls);
    assert_eq!(request_count(&state).await, 4); // /info only, once for each authorized step.
    let output = serde_json::to_string(&calls(&state).await).unwrap();
    assert!(!output.contains(password));
    assert!(output.contains("Password: [hidden]"));
    assert!(output.contains("Initial expiry: No expiry"));
    assert_eq!(output.matches("Password: [hidden]").count(), 1);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM vpn_account")
        .fetch_one(&state.database)
        .await
        .unwrap();
    assert_eq!(count, 0);
}
#[tokio::test]
async fn wizard_cancel_expiry_wrong_reply_scope_loss_and_menu_drop_pending_state_without_writes() {
    let state = fixture(&["users:write"]).await;
    let manager = manager();
    manager.handle(&state, &message("add user"), BOT).await;
    let mut wrong = field_reply(&manager, "sensitive-value-not-echoed").await;
    wrong["message"]["reply_to_message"]["message_id"] = serde_json::json!(999999);
    manager.handle(&state, &wrong, BOT).await;
    assert!(matches!(
        manager.create_flow.lock().await.as_ref().unwrap().step,
        CreateStep::Username
    ));
    assert_eq!(request_count(&state).await, 1);
    let output = serde_json::to_string(&calls(&state).await).unwrap();
    assert!(!output.contains("sensitive-value-not-echoed"));
    assert!(output.contains("does not match the current prompt"));
    manager.handle(&state, &message("/cancel"), BOT).await;
    assert!(manager.create_flow.lock().await.is_none());
    assert!(manager.prompt.lock().await.is_none());
    manager.handle(&state, &message("add user"), BOT).await;
    manager.prompt.lock().await.as_mut().unwrap().expires = now() - 1;
    manager.create_flow.lock().await.as_mut().unwrap().expires = now() - 1;
    let expired = field_reply(&manager, "expired-private-input").await;
    manager.handle(&state, &expired, BOT).await;
    assert!(manager.create_flow.lock().await.is_none());
    assert!(manager.prompt.lock().await.is_none());
    manager.handle(&state, &message("add user"), BOT).await;
    sqlx::query("UPDATE management_api_token SET revoked_at=1")
        .execute(&state.database)
        .await
        .unwrap();
    let input = field_reply(&manager, "new-user").await;
    manager.handle(&state, &input, BOT).await;
    assert!(manager.create_flow.lock().await.is_none());
    assert!(manager.prompt.lock().await.is_none());
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM vpn_account")
        .fetch_one(&state.database)
        .await
        .unwrap();
    assert_eq!(count, 0);
}
#[tokio::test]
async fn bound_password_start_deep_link_is_a_deleted_hidden_field_not_pairing_navigation() {
    for password in ["/start private-generated-value", CATEGORIES[1]] {
        let state = fixture(&["users:write"]).await;
        let manager = manager();
        manager.handle(&state, &message("add user"), BOT).await;
        let input = field_reply(&manager, "new-user").await;
        manager.handle(&state, &input, BOT).await;
        let input = field_reply(&manager, "new@example.test").await;
        manager.handle(&state, &input, BOT).await;
        let input = field_reply(&manager, password).await;
        let previous = calls(&state).await.len();
        manager.handle(&state, &input, BOT).await;
        let observed = calls(&state).await;
        assert_eq!(observed[previous].0, "deleteMessage");
        assert!(!serde_json::to_string(&observed).unwrap().contains(password));
        let controls = manager.controls.lock().await;
        let prepared = controls
            .values()
            .find_map(|c| {
                if let Action::Confirm(p) = &c.action {
                    Some(p)
                } else {
                    None
                }
            })
            .unwrap();
        let body: Value = serde_json::from_str(prepared.body.as_ref().unwrap()).unwrap();
        assert_eq!(body["password"], password);
    }
}
#[tokio::test]
async fn faq_unknown_and_navigation_require_owner_and_never_create_business_writes() {
    let state = fixture(&["users:write"]).await;
    let manager = manager();
    for text in [
        "don't add user",
        "how do I download my profile?",
        "what can you do",
        "some unknown question",
    ] {
        manager.handle(&state, &message(text), BOT).await;
    }
    assert_eq!(request_count(&state).await, 4);
    assert!(manager.create_flow.lock().await.is_none());
    let mut foreign = message("add user");
    foreign["message"]["from"]["id"] = serde_json::json!(OWNER + 1);
    manager.handle(&state, &foreign, BOT).await;
    assert_eq!(request_count(&state).await, 4);
    assert!(manager.prompt.lock().await.is_none());
    let output = serde_json::to_string(&calls(&state).await).unwrap();
    assert!(output.contains("Download a VPN profile"));
    assert!(output.contains("could not match"));
}
#[tokio::test]
async fn cached_full_data_is_redacted_bounded_message_bound_single_use_and_reauthorized() {
    let state = fixture(&["groups:read"]).await;
    let manager = manager();
    manager.present(&state,prepared(17,"/user-groups",None),api_reply(serde_json::json!({"groups":[],"nested":{"privateKey":"must-not-escape","cookie":"must-not-escape"}}))).await.unwrap();
    let (nonce, id) = {
        let controls = manager.controls.lock().await;
        let (n, c) = controls
            .iter()
            .find(|(_, c)| matches!(c.action, Action::FullData { .. }))
            .unwrap();
        (n.clone(), c.message_id)
    };
    manager.handle(&state, &callback(&nonce, id + 1), BOT).await;
    assert_eq!(request_count(&state).await, 0);
    assert!(
        !calls(&state)
            .await
            .iter()
            .any(|(m, _)| *m == "sendDocument")
    );
    manager.handle(&state, &callback(&nonce, id), BOT).await;
    let docs: Vec<_> = calls(&state)
        .await
        .into_iter()
        .filter(|(m, _)| *m == "sendDocument")
        .collect();
    assert_eq!(docs.len(), 1);
    assert_eq!(docs[0].1["protect_content"], true);
    assert!(!docs[0].1.to_string().contains("must-not-escape"));
    assert!(docs[0].1.to_string().contains("[hidden]"));
    manager.handle(&state, &callback(&nonce, id), BOT).await;
    assert_eq!(
        calls(&state)
            .await
            .iter()
            .filter(|(m, _)| *m == "sendDocument")
            .count(),
        1
    );
    manager
        .present(
            &state,
            prepared(17, "/user-groups", None),
            api_reply(serde_json::json!({"groups":[]})),
        )
        .await
        .unwrap();
    let (nonce, id) = {
        let controls = manager.controls.lock().await;
        let (n, c) = controls
            .iter()
            .find(|(_, c)| matches!(c.action, Action::FullData { .. }))
            .unwrap();
        (n.clone(), c.message_id)
    };
    sqlx::query("UPDATE management_api_token SET scopes_json='[]'")
        .execute(&state.database)
        .await
        .unwrap();
    manager.handle(&state, &callback(&nonce, id), BOT).await;
    assert_eq!(
        calls(&state)
            .await
            .iter()
            .filter(|(m, _)| *m == "sendDocument")
            .count(),
        1
    );
    assert!(
        manager
            .controls
            .lock()
            .await
            .values()
            .all(|c| !matches!(c.action, Action::FullData { .. }))
    );
}
#[tokio::test]
async fn large_compact_exports_keep_readable_summary_and_malformed_replies_never_echo_raw_data() {
    let state = fixture(&["groups:read"]).await;
    let manager = manager();
    let rows: Vec<_> = (0..100)
        .map(|i| serde_json::json!({"id":i,"name":"long name".repeat(50),"member_count":0}))
        .collect();
    manager
        .present(
            &state,
            prepared(17, "/user-groups", None),
            api_reply(serde_json::json!({"groups":rows.clone()})),
        )
        .await
        .unwrap();
    let observed = calls(&state).await;
    assert_eq!(observed[0].0, "sendMessage");
    assert!(
        observed[0].1["text"]
            .as_str()
            .unwrap()
            .contains("100 returned")
    );
    assert!(
        observed[0].1["text"]
            .as_str()
            .unwrap()
            .encode_utf16()
            .count()
            < 4096
    );
    assert!(!observed.iter().any(|(method, _)| *method == "sendDocument"));
    assert!(
        observed[0].1["text"]
            .as_str()
            .unwrap()
            .contains("Open the portal or narrow the report")
    );
    assert!(
        manager
            .controls
            .lock()
            .await
            .values()
            .all(|c| !matches!(c.action, Action::FullData { .. }))
    );
    // Existing large non-GET result exports remain explicit operation results.
    manager
        .present(
            &state,
            prepared(18, "/user-groups", None),
            api_reply(serde_json::json!({"groups":rows})),
        )
        .await
        .unwrap();
    let observed = calls(&state).await;
    let document = &observed
        .iter()
        .find(|(m, _)| *m == "sendDocument")
        .unwrap()
        .1;
    assert!(document["content"].as_str().unwrap().len() <= MAX_API_REPLY);
    let exported: Value = serde_json::from_str(document["content"].as_str().unwrap()).unwrap();
    assert_eq!(exported["groups"].as_array().unwrap().len(), 100);
    manager
        .present(
            &state,
            prepared(17, "/user-groups", None),
            ApiReply {
                status: StatusCode::OK,
                bytes: Zeroizing::new(b"password=never-show-this-malformed-body".to_vec()),
            },
        )
        .await
        .unwrap();
    assert!(
        !serde_json::to_string(&calls(&state).await)
            .unwrap()
            .contains("never-show-this-malformed-body")
    );
    let csv = b"UTC time,Actor,Role,Action,Target,Outcome,Details\n";
    manager
        .present(
            &state,
            prepared(27, "/audit-history/export.csv", None),
            ApiReply {
                status: StatusCode::OK,
                bytes: Zeroizing::new(csv.to_vec()),
            },
        )
        .await
        .unwrap();
    let observed = calls(&state).await;
    let csvdoc = observed
        .iter()
        .find(|(m, b)| *m == "sendDocument" && b["name"] == "portal-history.csv")
        .unwrap();
    assert_eq!(csvdoc.1["content"], std::str::from_utf8(csv).unwrap());
}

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
    assert_eq!(observed.len(), 2);
    assert_eq!(observed[0].0, "deleteMessage");
    assert_eq!(observed[1].0, "sendMessage");
    assert!(
        observed[1].1["text"]
            .as_str()
            .unwrap()
            .contains("Too many management requests")
    );
    assert!(!serde_json::to_string(&observed).unwrap().contains("secret"));
    control(&manager, &callback_nonce_2, Action::Cancel).await;
    manager
        .handle(&state, &callback(&callback_nonce_2, 75), BOT)
        .await;
    assert!(manager.controls.lock().await.is_empty());
    assert_eq!(request_count(&state).await, 0);
}
