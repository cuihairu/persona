use super::*;

// ------------------------------------------------------------------ V1-QA-004

/// A2: once the desktop host locks, every client's next protected request
/// refuses — the CLI and bridge even though they still hold the env source,
/// the agent through its per-sign gate on keys already in memory — and
/// everything reopens when the desktop host unlocks again.
#[tokio::test]
// ENV_LOCK deliberately spans the async body (see qa001).
#[allow(clippy::await_holding_lock)]
async fn qa004_desktop_lock_refuses_cli_bridge_and_agent_then_reopens() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rig = seed_rig("qa004").await;

    // Desktop host unlocks; the agent loads keys (authenticating, holding
    // them in process memory); CLI and bridge prove the vault is open.
    let mut desktop = desktop_host(&rig).await;

    let agent_dir = rig._dir.path().join("agent");
    std::fs::create_dir_all(&agent_dir).expect("agent state dir");
    let socket_path = agent_dir.join("qa.sock");
    let state_dir = agent_dir.join("state");
    let daemon = spawn_agent_daemon(&rig, &socket_path, &state_dir);
    let mut stream = connect_with_retry(&socket_path).await;
    let resp = agent_exchange(
        &mut stream,
        &sign_request_body(&rig.ssh_pub_blob, b"qa-rig-before-lock"),
    )
    .await;
    assert_eq!(
        resp.first().copied(),
        Some(SSH_AGENT_SIGN_RESPONSE),
        "agent client: sign must work before the desktop lock on {}",
        rig.db_path.display()
    );

    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .output()
        .expect("spawn persona list");
    assert!(
        out.status.success(),
        "cli client must work before the desktop lock on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );

    // ---- desktop locks: A2 hits every client ----
    desktop.lock().await;

    // CLI: refused although the env source is still in its environment.
    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .output()
        .expect("spawn persona list");
    assert!(
        !out.status.success(),
        "cli client must refuse after the desktop lock even with its env source on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );
    assert!(
        output_text(&out).contains("The vault is locked"),
        "cli client refusal after the desktop lock must be the vault_locked verdict on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );

    // Bridge: the status face answers honestly (locked=true, no re-arm) and
    // the vault-reading face refuses.
    let mut bridge = spawn_bridge(&rig);
    let status = bridge_exchange(&mut bridge, "status", json!({}), &rig);
    assert!(
        status["ok"].as_bool() == Some(true),
        "bridge client (`status`) must answer honestly on a locked row on {}: {:?}",
        rig.db_path.display(),
        status["error"]
    );
    assert_eq!(
        status["payload"]["locked"].as_bool(),
        Some(true),
        "bridge client (`status`) must report locked=true after the desktop lock on {}",
        rig.db_path.display()
    );
    let suggestions = bridge_exchange(
        &mut bridge,
        "get_suggestions",
        json!({ "origin": "https://example.com/login" }),
        &rig,
    );
    assert!(
        suggestions["ok"].as_bool() == Some(false)
            && suggestions["error"]
                .as_str()
                .is_some_and(|e| e.contains("The vault is locked")),
        "bridge client (`get_suggestions`) must refuse after the desktop lock even with its env source on {}: {suggestions}",
        rig.db_path.display()
    );

    // Agent: the same in-memory keys now refuse on the per-sign gate.
    let resp = agent_exchange(
        &mut stream,
        &sign_request_body(&rig.ssh_pub_blob, b"qa-rig-after-lock"),
    )
    .await;
    assert_eq!(
        resp.first().copied(),
        Some(SSH_AGENT_FAILURE),
        "agent client: sign must refuse after the desktop lock on {}",
        rig.db_path.display()
    );

    // ---- recovery: the desktop host unlocks; every client reopens ----
    drop(desktop_host(&rig).await);

    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .output()
        .expect("spawn persona list");
    assert!(
        out.status.success(),
        "cli client must work again after the desktop re-unlock on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );

    let suggestions = bridge_exchange(
        &mut bridge,
        "get_suggestions",
        json!({ "origin": "https://example.com/login" }),
        &rig,
    );
    assert!(
        suggestions["ok"].as_bool() == Some(true),
        "bridge client (`get_suggestions`) must work again after the desktop re-unlock on {}: {:?}",
        rig.db_path.display(),
        suggestions["error"]
    );

    let resp = agent_exchange(
        &mut stream,
        &sign_request_body(&rig.ssh_pub_blob, b"qa-rig-after-unlock"),
    )
    .await;
    assert_eq!(
        resp.first().copied(),
        Some(SSH_AGENT_SIGN_RESPONSE),
        "agent client: the same in-memory keys must sign again after the desktop re-unlock on {}",
        rig.db_path.display()
    );

    drop(stream);
    let _ = bridge.kill();
    let _ = bridge.wait();
    daemon.abort();
}

// ------------------------------------------------------------------ V1-QA-002

/// The active identity is workspace authority plus the shared row's
/// observable snapshot (session contract ruling 3, V1-SESSION-006/007/008/009):
/// after the desktop host switches, the CLI's and the bridge's NEXT requests
/// adopt the new identity — `persona suggest --json` reports the new active
/// identity name (it reads the workspace authority), and the bridge's
/// suggestions draw from the new identity's credential pool only.
#[tokio::test]
// ENV_LOCK deliberately spans the async body (see qa001).
#[allow(clippy::await_holding_lock)]
async fn qa002_desktop_identity_switch_adopts_in_cli_and_bridge_next_requests() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rig = seed_rig("qa002").await;

    // Second identity with its own credential at a different origin; the
    // first identity stays active for now.
    let mut secondary = desktop_host(&rig).await;
    let identity_b = secondary
        .create_identity("qa-rig-secondary".to_string(), IdentityType::Personal)
        .await
        .expect("desktop host face must create the second identity");
    attach_login_credential(
        &rig.db_path,
        &mut secondary,
        identity_b.id,
        "Bank Login",
        "https://bank.example.com/login",
    )
    .await;
    drop(secondary);

    // ---- baseline: identity A is active for both clients ----
    let reported = cli_reported_active_identity(&rig);
    assert_eq!(
        reported.as_deref(),
        Some("qa-rig-qa002"),
        "cli client baseline on {} must report identity A as the active one (got {reported:?})",
        rig.db_path.display()
    );

    let mut bridge = spawn_bridge(&rig);
    let suggestions = bridge_exchange(
        &mut bridge,
        "get_suggestions",
        json!({ "origin": "https://example.com/login" }),
        &rig,
    );
    assert!(
        suggestions["ok"].as_bool() == Some(true)
            && suggestions["payload"]["items"]
                .as_array()
                .is_some_and(|items| !items.is_empty()),
        "bridge client baseline on {} must suggest identity A's credential: {suggestions}",
        rig.db_path.display()
    );

    // ---- the desktop host switches to identity B (SESSION-007 entry) ----
    {
        let desktop = desktop_host(&rig).await;
        desktop
            .set_active_identity(identity_b.id)
            .await
            .expect("desktop host face must switch the active identity");
    }

    // Both surfaces moved together (SESSION-009's double-write): the shared
    // row's observable snapshot and the workspace authority the bridge reads.
    let db = Database::from_file(&rig.db_path)
        .await
        .expect("reopen vault");
    let service = PersonaService::new(db.clone())
        .await
        .expect("reopen service");
    let row = service
        .observe_session_state()
        .await
        .expect("read session row");
    assert_eq!(
        row.identity_id.as_deref(),
        Some(identity_b.id.to_string().as_str()),
        "the shared row snapshot on {} must follow the desktop switch",
        rig.db_path.display()
    );
    drop(service);
    drop(db);

    // CLI: the NEXT request adopts B.
    let reported = cli_reported_active_identity(&rig);
    assert_eq!(
        reported.as_deref(),
        Some("qa-rig-secondary"),
        "cli client on {} must adopt the new identity after the desktop switch (got {reported:?})",
        rig.db_path.display()
    );

    // Bridge: the NEXT suggestion draws from B's pool — every suggestion
    // after the switch belongs to B ("Bank Login"); identity A's
    // "Example Login" left the pool with the switch.
    let suggestions = bridge_exchange(
        &mut bridge,
        "get_suggestions",
        json!({ "origin": "https://bank.example.com/login" }),
        &rig,
    );
    assert!(
        suggestions["ok"].as_bool() == Some(true)
            && suggestions["payload"]["items"]
                .as_array()
                .is_some_and(|items| !items.is_empty()),
        "bridge client on {} must suggest the new identity's credential after the switch: {suggestions}",
        rig.db_path.display()
    );
    let suggestions = bridge_exchange(
        &mut bridge,
        "get_suggestions",
        json!({ "origin": "https://example.com/login" }),
        &rig,
    );
    // The suggestion matcher scores by host suffix, so B's
    // bank.example.com login legitimately answers an example.com request —
    // the contract point is that the POOL moved to B: A's credential must
    // not appear anywhere in the answer.
    let items = suggestions["payload"]["items"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        suggestions["ok"].as_bool() == Some(true)
            && items.iter().all(|item| item["title"].as_str() != Some("Example Login")),
        "bridge client on {} must not suggest the old identity's credential after the switch: {suggestions}",
        rig.db_path.display()
    );
    let _ = bridge.kill();
    let _ = bridge.wait();
}
