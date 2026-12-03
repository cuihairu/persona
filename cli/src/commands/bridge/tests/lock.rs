use super::*;

/// lock_now (bridge protocol v9): refuses unauthenticated callers
/// without touching the lock state; an authenticated call clears the
/// bridge's master-password env (the lock state every unlocked path
/// derives from) and is idempotent.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn lock_now_protocol_cases() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("bridge");
    std::fs::create_dir_all(&state_dir).unwrap();

    let lock_now = || {
        handle_request(
            Path::new(""),
            &state_dir,
            request("lock_now", serde_json::json!({})),
        )
    };

    // ---- refusal must not flip the lock state ----
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "1");
    let _keep_pw = EnvRestore::set("PERSONA_MASTER_PASSWORD", "test-master-pw");
    let err = lock_now()
        .await
        .expect_err("lock without a session must be refused");
    assert!(err.to_string().contains("pairing_required"), "got: {err}");
    assert_eq!(
        std::env::var("PERSONA_MASTER_PASSWORD").as_deref(),
        Ok("test-master-pw"),
        "refused lock must not clear the master password"
    );

    // ---- authenticated lock clears the env → vault locked ----
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    let resp = lock_now().await.unwrap();
    assert!(resp.ok, "lock_now must succeed: {:?}", resp.error);
    assert_eq!(resp.kind, "lock_now_response");
    assert_eq!(resp.payload.unwrap()["locked"].as_bool(), Some(true));
    assert!(
        std::env::var("PERSONA_MASTER_PASSWORD").is_err(),
        "lock_now must clear PERSONA_MASTER_PASSWORD"
    );

    // ---- idempotent: locking an already-locked vault still answers ----
    let resp = lock_now().await.unwrap();
    assert!(resp.ok, "lock_now on a locked vault must still succeed");
    assert_eq!(resp.payload.unwrap()["locked"].as_bool(), Some(true));

    // _keep_pw's Drop restores the caller's env when the test ends.
}

/// V1-SESSION-011: the bridge enforces the shared-session contract on its
/// faces. `status` is built ungated so a lock some other host set surfaces
/// as the honest `locked: true` face (never an error) — and a status poll
/// must not authenticate past that lock, because its converged entry would
/// arm the row and silently unlock the vault (A2: the lock applies to every
/// client, even one still holding its env password source). The vault-reading
/// faces (`get_suggestions`, `request_fill`) refuse with the contract's
/// ruling while locked and reopen once a host holding the master password
/// unlocks again. On an active row, the status poll's own authentication
/// arms it tagged `bridge` (A1's lawful source holder re-arming).
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_faces_follow_the_shared_session_contract() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _pairing = EnvRestore::set("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    let _pw = EnvRestore::set("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let cred_id = seed_password_credential(
        &db_path,
        identity_id,
        "Example",
        Some("https://example.com/login"),
        Some("alice@example.com"),
        "pw",
    )
    .await;

    // ---- active row: the status poll authenticates and arms it, tagged bridge ----
    let resp = handle_request(
        &db_path,
        &state_dir,
        request("status", serde_json::json!({})),
    )
    .await
    .expect("status on the active row must answer");
    assert!(resp.ok, "status must succeed: {:?}", resp.error);
    assert_eq!(resp.payload.unwrap()["locked"].as_bool(), Some(false));
    {
        let db = open_db(&db_path).await.unwrap();
        let service = persona_core::PersonaService::new(db).await.unwrap();
        let row = service.observe_session_state().await.unwrap();
        assert!(!row.locked);
        assert_eq!(
            row.armed_by.as_deref(),
            Some("bridge"),
            "the status poll's authentication arms the shared row"
        );
    }

    // ---- A2: a lock set by another host shows on every face ----
    {
        let db = open_db(&db_path).await.unwrap();
        let mut desktop = persona_core::PersonaService::new(db).await.unwrap();
        desktop.set_session_armer("desktop");
        assert_eq!(
            desktop.authenticate_user(PASSWORD).await.unwrap(),
            persona_core::auth::authentication::AuthResult::Success
        );
        desktop.lock().await;
        drop(desktop);
    }

    // The status face reports the lock honestly instead of being refused by
    // it, and it must NOT re-arm: the row stays locked under the desktop's tag.
    let resp = handle_request(
        &db_path,
        &state_dir,
        request("status", serde_json::json!({})),
    )
    .await
    .expect("status must answer even on a locked row (the honest locked face)");
    assert!(resp.ok, "status must succeed: {:?}", resp.error);
    assert_eq!(resp.payload.unwrap()["locked"].as_bool(), Some(true));
    {
        let db = open_db(&db_path).await.unwrap();
        let service = persona_core::PersonaService::new(db).await.unwrap();
        let row = service.observe_session_state().await.unwrap();
        assert!(row.locked, "a status poll must not re-arm a locked row");
        assert_eq!(row.armed_by.as_deref(), Some("desktop"));
    }

    // Vault reads refuse although this child still holds the env password source.
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_suggestions",
            serde_json::json!({ "origin": "https://example.com/login" }),
        ),
    )
    .await
    .expect_err("suggestions must refuse on a locked row");
    assert!(
        err.to_string().contains("The vault is locked"),
        "got: {err}"
    );

    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "request_fill",
            serde_json::json!({
                "origin": "https://example.com/login",
                "item_id": cred_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("fill must refuse on a locked row");
    assert!(
        err.to_string().contains("The vault is locked")
            && err.to_string().contains("armed by `desktop`"),
        "got: {err}"
    );

    // ---- recovery: a host holding the master password unlocks; faces reopen ----
    {
        let db = open_db(&db_path).await.unwrap();
        let mut desktop = persona_core::PersonaService::new(db).await.unwrap();
        desktop.set_session_armer("desktop");
        assert_eq!(
            desktop.authenticate_user(PASSWORD).await.unwrap(),
            persona_core::auth::authentication::AuthResult::Success
        );
        drop(desktop);
    }

    let resp = handle_request(
        &db_path,
        &state_dir,
        request("status", serde_json::json!({})),
    )
    .await
    .expect("status after re-unlock must answer");
    assert_eq!(resp.payload.unwrap()["locked"].as_bool(), Some(false));

    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_suggestions",
            serde_json::json!({ "origin": "https://example.com/login" }),
        ),
    )
    .await
    .expect("suggestions must work again after re-unlock");
    assert!(resp.ok, "suggestions must succeed: {:?}", resp.error);
    assert!(
        resp.payload.unwrap()["items"]
            .as_array()
            .is_some_and(|items| !items.is_empty()),
        "the seeded credential must be suggested again"
    );
}
