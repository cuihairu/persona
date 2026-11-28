use super::*;

/// get/set_autolock (bridge protocol v9): the read arm needs no session
/// and works off a missing config (default 300); the write arm refuses
/// unauthenticated callers, then persists to the config file, applies to
/// the daemon global, and round-trips (including the 0 = never preset).
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn autolock_protocol_cases() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");

    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("bridge");
    std::fs::create_dir_all(&state_dir).unwrap();

    // Isolated config file: absent at first so `get` exercises the
    // default path instead of the developer's real config.
    let cfg_path = dir.path().join("bridge-autolock-config.toml");
    let _ = std::fs::remove_file(&cfg_path);
    let _restore = EnvRestore::set("PERSONA_CONFIG_PATH", cfg_path.to_str().unwrap());

    let get = || {
        handle_request(
            Path::new(""),
            &state_dir,
            request("get_autolock", serde_json::json!({})),
        )
    };
    let set = |secs: u64| {
        handle_request(
            Path::new(""),
            &state_dir,
            request(
                "set_autolock",
                serde_json::json!({ "inactivity_timeout_secs": secs }),
            ),
        )
    };

    // ---- read on a missing config → CLI default (300) ----
    let resp = get().await.unwrap();
    assert!(resp.ok, "get_autolock must succeed: {:?}", resp.error);
    assert_eq!(resp.kind, "autolock_response");
    assert_eq!(
        resp.payload.unwrap()["inactivity_timeout_secs"].as_u64(),
        Some(300)
    );

    // ---- write refuses unauthenticated callers when pairing is enforced ----
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "1");
    let err = set(900)
        .await
        .expect_err("set without a session must be refused");
    assert!(err.to_string().contains("pairing_required"), "got: {err}");
    // ...and the refusal must not have written anything.
    assert!(!cfg_path.exists(), "refused set must not create the config");
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");

    // ---- write persists to the file and echoes the new value ----
    let resp = set(900).await.unwrap();
    assert!(resp.ok, "set_autolock must succeed: {:?}", resp.error);
    assert_eq!(resp.kind, "autolock_response");
    assert_eq!(
        resp.payload.unwrap()["inactivity_timeout_secs"].as_u64(),
        Some(900)
    );
    let on_disk: crate::config::CliConfig =
        toml::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(on_disk.security.auto_lock_timeout, 900);

    // ---- read back: the new value, not the default ----
    let resp = get().await.unwrap();
    assert_eq!(
        resp.payload.unwrap()["inactivity_timeout_secs"].as_u64(),
        Some(900)
    );

    // ---- the 0 = never preset round-trips too ----
    let resp = set(0).await.unwrap();
    assert!(resp.ok, "set_autolock(0) must succeed: {:?}", resp.error);
    let resp = get().await.unwrap();
    assert_eq!(
        resp.payload.unwrap()["inactivity_timeout_secs"].as_u64(),
        Some(0),
        "0 = never lock must round-trip"
    );

    // ---- a corrupt config must fail the write, not be replaced ----
    std::fs::write(&cfg_path, "not toml at all [[[").unwrap();
    let err = set(600)
        .await
        .expect_err("set on a corrupt config must fail");
    assert!(
        err.to_string().contains("Failed to parse config file"),
        "got: {err}"
    );
    // corrupt bytes untouched (no default-config overwrite)
    assert_eq!(
        std::fs::read_to_string(&cfg_path).unwrap(),
        "not toml at all [[["
    );
    // the read arm stays tolerant: reports the default, does not error
    let resp = get().await.unwrap();
    assert_eq!(
        resp.payload.unwrap()["inactivity_timeout_secs"].as_u64(),
        Some(300)
    );

    // Reset the daemon global so sibling tests see the config default.
    crate::commands::service::init_auto_lock_from_config(300);
}
