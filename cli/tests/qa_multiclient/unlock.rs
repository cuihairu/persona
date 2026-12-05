use super::*;

// ------------------------------------------------------------------ V1-QA-001

/// The rig's own acceptance: one temp encrypted vault created by the real
/// `persona init` binary serves the real CLI, Bridge and agent clients
/// against the seeded data.
#[tokio::test]
// The std mutex deliberately spans the whole async body: the agent daemon
// reads process env vars that must stay pinned for every await below (same
// pattern as the bridge unit tests' ENV_LOCK).
#[allow(clippy::await_holding_lock)]
async fn qa001_same_vault_serves_real_cli_bridge_and_agent_clients() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rig = seed_rig("qa001").await;

    // CLI subprocess: workspace discovery + env-sourced unlock.
    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .output()
        .expect("spawn persona list");
    assert!(
        out.status.success(),
        "cli client (`persona list`) failed on workspace {}: {}",
        rig.ws.display(),
        output_text(&out)
    );
    assert!(
        output_text(&out).contains("qa-rig-qa001"),
        "cli client (`persona list`) on {} did not show the seeded identity: {}",
        rig.ws.display(),
        output_text(&out)
    );

    // Bridge subprocess: honest status face + vault-reading suggestions.
    let mut bridge = spawn_bridge(&rig);
    let status = bridge_exchange(&mut bridge, "status", json!({}), &rig);
    assert!(
        status["ok"].as_bool() == Some(true),
        "bridge client (`status`) failed on {}: {:?}",
        rig.db_path.display(),
        status["error"]
    );
    assert_eq!(
        status["payload"]["locked"].as_bool(),
        Some(false),
        "bridge client (`status`) must report the freshly seeded vault as unlocked on {}",
        rig.db_path.display()
    );
    let suggestions = bridge_exchange(
        &mut bridge,
        "get_suggestions",
        json!({ "origin": "https://example.com/login" }),
        &rig,
    );
    assert!(
        suggestions["ok"].as_bool() == Some(true),
        "bridge client (`get_suggestions`) failed on {}: {:?}",
        rig.db_path.display(),
        suggestions["error"]
    );
    assert!(
        suggestions["payload"]["items"]
            .as_array()
            .is_some_and(|items| !items.is_empty()),
        "bridge client (`get_suggestions`) on {} returned no suggestions for the seeded credential: {suggestions}",
        rig.db_path.display()
    );
    let _ = bridge.kill();
    let _ = bridge.wait();

    // Agent daemon: production load path, then a real socket signature.
    let agent_dir = rig._dir.path().join("agent");
    std::fs::create_dir_all(&agent_dir).expect("agent state dir");
    let socket_path = agent_dir.join("qa.sock");
    let state_dir = agent_dir.join("state");
    let daemon = spawn_agent_daemon(&rig, &socket_path, &state_dir);
    let mut stream = connect_with_retry(&socket_path).await;
    let resp = agent_exchange(
        &mut stream,
        &sign_request_body(&rig.ssh_pub_blob, b"qa-rig-payload"),
    )
    .await;
    assert_eq!(
        resp.first().copied(),
        Some(SSH_AGENT_SIGN_RESPONSE),
        "agent client: sign on {} did not return a signature packet: {:?}",
        rig.db_path.display(),
        &resp[..resp.len().min(4)]
    );
    assert!(
        resp.len() > 4,
        "agent client: empty signature payload on {}",
        rig.db_path.display()
    );
    drop(stream);
    daemon.abort();
}

// ------------------------------------------------------------------ V1-QA-003

/// A1: the desktop unlock coordinates other clients but grants them nothing.
/// The env-holding CLI keeps working without re-prompting; a CLI without a
/// password source stays locked (its next request goes down the prompt path,
/// not through a transferred key), and the shared row stays untouched.
#[tokio::test]
// ENV_LOCK deliberately spans the async body (see qa001).
#[allow(clippy::await_holding_lock)]
async fn qa003_desktop_unlock_coordinates_env_cli_and_leaves_sourceless_cli_locked() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rig = seed_rig("qa003").await;

    // Desktop host unlocks the shared session row.
    let _desktop = desktop_host(&rig).await;

    // A1 env branch: the CLI holding its env source just works — no re-prompt
    // (a prompt would fail on the piped stdio and fail the command).
    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .output()
        .expect("spawn persona list");
    assert!(
        out.status.success(),
        "cli client (env source) must keep working after the desktop unlock on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );
    assert!(
        !output_text(&out).contains("Enter master password"),
        "cli client (env source) must not fall back to the prompt after the desktop unlock on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );

    // A1 no-source branch: the desktop unlock transfers no key material, so a
    // source-less CLI is NOT unlocked — but the row is active, so its refusal
    // is the ordinary missing-password prompt path, not a `vault_locked`
    // gate verdict.
    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .output()
        .expect("spawn persona list");
    assert!(
        !out.status.success(),
        "cli client (no source) must not succeed on a vault it holds no key for: {}",
        output_text(&out)
    );
    assert!(
        !output_text(&out).contains("The vault is locked"),
        "cli client (no source) must hit the password prompt path (row active), not the lock gate, on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );

    // The row is still active: the env-holding CLI's own success re-armed it
    // tagged `cli` (A1's lawful source holder re-arming), and the failed
    // source-less attempt — which never got past the password prompt —
    // changed nothing.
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
    assert!(
        !row.locked,
        "a failed source-less CLI must not lock the shared row on {}",
        rig.db_path.display()
    );
    assert_eq!(
        row.armed_by.as_deref(),
        Some("cli"),
        "the env-holding CLI's success must be the last armer recorded on {}",
        rig.db_path.display()
    );
}

// ------------------------------------------------------------------ V1-QA-006

/// Restart recovery per the session contract (todo V1-QA-006): a process
/// dying mid-life is not a lock (ruling 4) — the shared row keeps its state
/// and every NEW process must authenticate with its own key material; a
/// locked row stays locked across restarts and only a fresh authentication
/// moves it.
#[tokio::test]
// ENV_LOCK deliberately spans the async body (see qa001).
#[allow(clippy::await_holding_lock)]
async fn qa006_restart_requires_reauthentication_per_the_session_contract() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rig = seed_rig("qa006").await;

    // ---- scenario B: abnormal termination while unlocked ----
    // A bridge subprocess unlocks the row (its status poll authenticates and
    // arms it tagged bridge), then it is killed mid-life with SIGKILL.
    let mut bridge = spawn_bridge(&rig);
    let status = bridge_exchange(&mut bridge, "status", json!({}), &rig);
    assert!(
        status["ok"].as_bool() == Some(true),
        "bridge client status must arm the row on {}: {:?}",
        rig.db_path.display(),
        status["error"]
    );
    let _ = bridge.kill();
    let _ = bridge.wait();

    // Ruling 4: the death is not a lock. The row survives active, still
    // tagged with its (now dead) armer.
    let db = Database::from_file(&rig.db_path)
        .await
        .expect("reopen vault");
    let service = PersonaService::new(db.clone())
        .await
        .expect("reopen service");
    let row = service
        .observe_session_state()
        .await
        .expect("read session row after the abnormal exit");
    assert!(
        !row.locked,
        "an abnormal exit must NOT lock the shared row on {}",
        rig.db_path.display()
    );
    assert_eq!(
        row.armed_by.as_deref(),
        Some("bridge"),
        "the row on {} must keep the dead armer's tag after an abnormal exit",
        rig.db_path.display()
    );
    drop(service);
    drop(db);

    // A fresh CLI process (the "restart") holds no key material: without a
    // source it stays on the prompt path — the active row does not transfer
    // keys to a new process.
    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .output()
        .expect("spawn persona list");
    assert!(
        !out.status.success(),
        "a restarted CLI without a source must not inherit the unlocked row on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );
    assert!(
        !output_text(&out).contains("The vault is locked"),
        "a restarted CLI without a source must hit the prompt path, not the lock gate, on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );

    // With its own env source the restarted CLI re-authenticates itself (A1's
    // lawful source holder), which is exactly the required re-authentication.
    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .output()
        .expect("spawn persona list");
    assert!(
        out.status.success(),
        "a restarted CLI with its own env source must re-authenticate successfully on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );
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
        row.armed_by.as_deref(),
        Some("cli"),
        "the restarted CLI's re-authentication must be the last armer on {}",
        rig.db_path.display()
    );
    drop(service);
    drop(db);

    // ---- scenario A: locked, then restart ----
    let mut desktop = desktop_host(&rig).await;
    desktop.lock().await;
    drop(desktop);

    // The lock persists across the restart. A restarted CLI is refused by
    // the gate BEFORE any password is read — so a WRONG password and the
    // CORRECT password get the identical refusal (a locked row gives no
    // password oracle). Re-unlocking is a deliberate unlock client's action
    // (the desktop unlock screen / agent key load construct the service
    // ungated), not something an ordinary protected command can do.
    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .env("PERSONA_MASTER_PASSWORD", "not-the-password")
        .output()
        .expect("spawn persona list");
    assert!(
        !out.status.success() && output_text(&out).contains("The vault is locked"),
        "a restarted CLI with a wrong password must get the lock verdict on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );
    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .output()
        .expect("spawn persona list");
    assert!(
        !out.status.success() && output_text(&out).contains("The vault is locked"),
        "a restarted CLI must stay refused after the lock even with the correct password on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );

    // The deliberate unlock client (the same ungated-construct +
    // authenticate entry the desktop unlock screen drives) re-arms the row.
    let _desktop = desktop_host(&rig).await;

    // Now the restarted CLI's protected request behaves per A1 again.
    let out = persona_cmd(&rig.ws, &rig.home)
        .arg("list")
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .output()
        .expect("spawn persona list");
    assert!(
        out.status.success(),
        "after the deliberate re-unlock the restarted CLI must work again on {}: {}",
        rig.db_path.display(),
        output_text(&out)
    );
    let db = Database::from_file(&rig.db_path)
        .await
        .expect("reopen vault");
    let service = PersonaService::new(db.clone())
        .await
        .expect("reopen service");
    let row = service
        .observe_session_state()
        .await
        .expect("read session row after the restarted unlock");
    assert!(
        !row.locked,
        "the deliberate re-unlock must have re-armed the row on {}",
        rig.db_path.display()
    );
    assert!(
        row.unlock_epoch >= 3,
        "the restart scenarios must have advanced the unlock epoch on {} (got {})",
        rig.db_path.display(),
        row.unlock_epoch
    );
}
