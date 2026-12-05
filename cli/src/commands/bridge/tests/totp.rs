use super::*;

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_get_totp_success_and_error_branches() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_GESTURE", "1");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let pw_id = seed_password_credential(
        &db_path,
        identity_id,
        "Password entry",
        Some("https://example.com/login"),
        Some("alice@example.com"),
        "hunter2",
    )
    .await;
    let totp_id = seed_totp_credential(
        &db_path,
        identity_id,
        "TOTP entry",
        Some("https://example.com/totp"),
    )
    .await;

    // Happy path: a six digit code for a 30s period.
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_totp",
            serde_json::json!({
                "origin": "https://example.com",
                "item_id": totp_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .unwrap();
    assert!(resp.ok, "totp must succeed: {:?}", resp.error);
    assert_eq!(resp.kind, "totp_response");
    assert_eq!(resp.request_id.as_deref(), Some("req-1"));
    let payload = resp.payload.unwrap();
    let code = payload["code"].as_str().unwrap();
    assert_eq!(code.len(), 6, "code must be six digits");
    assert!(code.chars().all(|c| c.is_ascii_digit()));
    assert_eq!(payload["period"], 30);
    let remaining = payload["remaining_seconds"].as_u64().unwrap();
    assert!((1..=30).contains(&remaining));

    // HOTP entry: the page-side fill path has no counter concept, so the
    // bridge refuses instead of generating a time-based code.
    let hotp_id = seed_hotp_credential(
        &db_path,
        identity_id,
        "HOTP entry",
        Some("https://example.com/hotp"),
        0,
    )
    .await;
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_totp",
            serde_json::json!({
                "origin": "https://example.com",
                "item_id": hotp_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("HOTP must be refused on the bridge");
    assert!(err.to_string().contains("hotp_not_supported"), "got: {err}");

    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "copy",
            serde_json::json!({
                "origin": "https://example.com",
                "item_id": hotp_id.to_string(),
                "field": "totp",
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("HOTP must be refused before writing to the clipboard");
    assert!(err.to_string().contains("hotp_not_supported"), "got: {err}");

    // Bad payload -> context error.
    let err = handle_request(
        &db_path,
        &state_dir,
        request("get_totp", serde_json::json!({})),
    )
    .await
    .expect_err("get_totp without payload fields must fail");
    assert!(
        err.to_string().contains("invalid payload for get_totp"),
        "got: {err}"
    );

    // Non-UUID item id.
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_totp",
            serde_json::json!({
                "origin": "https://example.com",
                "item_id": "nope",
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("get_totp with a non-uuid item must fail");
    assert!(
        err.to_string().starts_with("invalid item_id uuid"),
        "got: {err}"
    );

    // Ghost item.
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_totp",
            serde_json::json!({
                "origin": "https://example.com",
                "item_id": uuid::Uuid::new_v4().to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("get_totp of a ghost item must fail");
    assert!(err.to_string().contains("not_found"), "got: {err}");

    // TOTP on a password credential is unsupported.
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_totp",
            serde_json::json!({
                "origin": "https://example.com",
                "item_id": pw_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("totp of a password credential must fail");
    assert!(
        err.to_string().contains("unsupported_credential_type"),
        "got: {err}"
    );

    // Type/data mismatch: row says TwoFactor but the sealed data is a
    // password. Hit through a direct store rewrite.
    let db = open_db(&db_path).await.unwrap();
    sqlx::query("UPDATE credentials SET credential_type = 'TwoFactor' WHERE id = ?")
        .bind(pw_id.to_string())
        .execute(db.pool())
        .await
        .unwrap();
    drop(db);
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_totp",
            serde_json::json!({
                "origin": "https://example.com",
                "item_id": pw_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("totp with mismatched data must fail");
    assert!(
        err.to_string().contains("unsupported_credential_type"),
        "got: {err}"
    );
    let db = open_db(&db_path).await.unwrap();
    sqlx::query("UPDATE credentials SET credential_type = 'Password' WHERE id = ?")
        .bind(pw_id.to_string())
        .execute(db.pool())
        .await
        .unwrap();
    drop(db);

    // A TOTP entry without a URL has no origin binding.
    let db = open_db(&db_path).await.unwrap();
    sqlx::query("UPDATE credentials SET url = NULL WHERE id = ?")
        .bind(totp_id.to_string())
        .execute(db.pool())
        .await
        .unwrap();
    drop(db);
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_totp",
            serde_json::json!({
                "origin": "https://example.com",
                "item_id": totp_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("totp without a bound URL must fail");
    assert!(
        err.to_string().starts_with("origin_binding_required"),
        "got: {err}"
    );
    let db = open_db(&db_path).await.unwrap();
    sqlx::query("UPDATE credentials SET url = 'https://example.com/totp' WHERE id = ?")
        .bind(totp_id.to_string())
        .execute(db.pool())
        .await
        .unwrap();
    drop(db);

    // Origin mismatch.
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_totp",
            serde_json::json!({
                "origin": "https://evil.com",
                "item_id": totp_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("totp from a mismatched origin must fail");
    assert!(err.to_string().starts_with("origin_mismatch"), "got: {err}");

    // Credential owned by another identity.
    let db = open_db(&db_path).await.unwrap();
    sqlx::query("UPDATE workspaces SET active_identity_id = ?")
        .bind(uuid::Uuid::new_v4().to_string())
        .execute(db.pool())
        .await
        .unwrap();
    drop(db);
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_totp",
            serde_json::json!({
                "origin": "https://example.com",
                "item_id": totp_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("totp for a foreign identity must fail");
    assert!(err.to_string().starts_with("wrong_identity"), "got: {err}");
    let db = open_db(&db_path).await.unwrap();
    sqlx::query("UPDATE workspaces SET active_identity_id = ?")
        .bind(identity_id.to_string())
        .execute(db.pool())
        .await
        .unwrap();
    drop(db);

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_GESTURE");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

/// GameToken credentials take the get_totp/copy scheduler arm: Steam Guard produces a
/// 5-character code, while vendor-bound providers (e.g. a future Tencent Security Center)
/// must error out rather than fabricate a code.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_get_totp_supports_game_token_provider() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_GESTURE", "1");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let steam_id = seed_game_token_credential(
        &db_path,
        identity_id,
        "Steam Guard",
        Some("https://store.steampowered.com"),
        "steam_guard",
    )
    .await;
    let bound_id = seed_game_token_credential(
        &db_path,
        identity_id,
        "Vendor bound token",
        Some("https://example.com/bound"),
        "tencent_security",
    )
    .await;

    // Happy path: a five character code from the Steam alphabet, 30s period.
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_totp",
            serde_json::json!({
                "origin": "https://store.steampowered.com",
                "item_id": steam_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .unwrap();
    assert!(resp.ok, "steam guard must succeed: {:?}", resp.error);
    assert_eq!(resp.kind, "totp_response");
    let payload = resp.payload.unwrap();
    let code = payload["code"].as_str().unwrap();
    assert_eq!(code.len(), 5, "steam guard code is five chars");
    assert!(
        code.bytes()
            .all(|c| b"23456789BCDFGHJKMNPQRTVWXY".contains(&c)),
        "code {code} outside the Steam alphabet"
    );
    assert_eq!(payload["period"], 30);
    let remaining = payload["remaining_seconds"].as_u64().unwrap();
    assert!((1..=30).contains(&remaining));

    // copy field "totp" resolves GameToken data through the same arm.
    let clip_ok = clipboard_available();
    let result = handle_request(
        &db_path,
        &state_dir,
        request(
            "copy",
            serde_json::json!({
                "origin": "https://store.steampowered.com",
                "item_id": steam_id.to_string(),
                "field": "totp",
                "user_gesture": true
            }),
        ),
    )
    .await;
    assert_copy_outcome(result, clip_ok);

    // A binding-based provider must error out, never fabricate a code.
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_totp",
            serde_json::json!({
                "origin": "https://example.com",
                "item_id": bound_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("binding-based provider must not generate offline codes");
    assert!(
        err.to_string().contains("Unsupported game token provider"),
        "got: {err}"
    );

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_GESTURE");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

#[test]
fn bridge_otp_preserves_period_and_rejects_hotp_without_counter() {
    let mut data = TwoFactorData {
        secret_key: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string(),
        issuer: "Issuer".to_string(),
        account_name: "a@b.c".to_string(),
        algorithm: "SHA1".to_string(),
        digits: 10,
        hotp: None,
        initial_counter: None,
        period: 0,
    };
    let result = generate_bridge_otp(&CredentialData::TwoFactor(data.clone())).unwrap();
    assert_eq!(result.code.len(), 10);
    assert_eq!(result.period, 1);
    assert_eq!(result.remaining_seconds, 1);

    data.hotp = Some(true);
    data.initial_counter = Some(5);
    let error = generate_bridge_otp(&CredentialData::TwoFactor(data)).unwrap_err();
    assert!(error.to_string().starts_with("hotp_not_supported:"));
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_get_totp_rejects_password_credential() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_GESTURE", "1");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let pw_id = seed_password_credential(
        &db_path,
        identity_id,
        "Password entry",
        Some("https://example.com/login"),
        Some("alice@example.com"),
        "hunter2",
    )
    .await;

    // get_totp only serves two-factor credentials.
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_totp",
            serde_json::json!({
                "origin": "https://example.com",
                "item_id": pw_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("get_totp of a password credential must fail");
    assert!(
        err.to_string().contains("unsupported_credential_type"),
        "got: {err}"
    );

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_GESTURE");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}
