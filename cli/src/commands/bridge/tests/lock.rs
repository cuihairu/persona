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
