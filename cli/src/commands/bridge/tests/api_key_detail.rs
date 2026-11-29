use super::*;

/// get_item_detail (protocol v9, EXT-1P-028): the ApiKey face. Key/
/// secret/token ride the copy whitelist; permissions/expiry are
/// display-only; blank optionals and empty permission lists are omitted;
/// non-key items carry no api_key block.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_item_detail_api_key_face_and_omissions() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let item_id = seed_rich_api_key_credential(&db_path, identity_id, "CI deploy key", false).await;

    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_item_detail",
            serde_json::json!({ "item_id": item_id.to_string() }),
        ),
    )
    .await
    .expect("item detail must succeed for a seeded api key");
    assert!(resp.ok, "item detail must succeed: {:?}", resp.error);
    let payload = resp.payload.expect("payload present");
    assert_eq!(payload["credential_type"], "api_key");
    assert!(
        payload.get("card").is_none()
            && payload.get("identity").is_none()
            && payload.get("secure_note").is_none(),
        "api key item must carry no other kind blocks"
    );
    let key = &payload["api_key"];
    assert_eq!(key["api_key"], "ak_live_9f8e7d6c");
    assert_eq!(key["api_secret"], "sk_shadow_42");
    assert_eq!(key["token"], "tok_cli_7");
    assert_eq!(
        key["permissions"],
        serde_json::json!(["read:vault", "write:items"])
    );
    assert!(key["expires_at"]
        .as_str()
        .unwrap()
        .starts_with("2027-01-15"));

    // ---- blank key: optionals and the permission list are omitted ----
    let blank_id = seed_rich_api_key_credential(&db_path, identity_id, "Bare key", true).await;
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_item_detail",
            serde_json::json!({ "item_id": blank_id.to_string() }),
        ),
    )
    .await
    .unwrap();
    assert!(resp.ok, "blank key detail must succeed: {:?}", resp.error);
    let payload = resp.payload.expect("payload present");
    let key = payload["api_key"].as_object().expect("api_key block");
    for k in ["api_secret", "token", "permissions", "expires_at"] {
        assert!(!key.contains_key(k), "blank '{k}' must be omitted: {key:?}");
    }
    assert_eq!(key["api_key"], "ak_bare");

    // ---- a password item carries no api_key block ----
    let pw_id =
        seed_password_credential(&db_path, identity_id, "Plain login", None, None, "pw").await;
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_item_detail",
            serde_json::json!({ "item_id": pw_id.to_string() }),
        ),
    )
    .await
    .unwrap();
    let payload = resp.payload.expect("payload present");
    assert!(
        payload.get("api_key").is_none(),
        "password item must carry no api_key block"
    );

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

/// copy (protocol v9, EXT-1P-028): api_key/api_secret/token are
/// copy-only machine secrets. Empty optionals refuse with not_found
/// (never a silent empty clipboard); non-key items refuse with
/// unsupported_credential_type.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_copy_api_key_fields_and_rejections() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_GESTURE", "1");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);
    let clip_ok = clipboard_available();

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let key_id = seed_rich_api_key_credential(&db_path, identity_id, "CI deploy key", false).await;
    let blank_id = seed_rich_api_key_credential(&db_path, identity_id, "Bare key", true).await;
    let pw_id =
        seed_password_credential(&db_path, identity_id, "Plain login", None, None, "pw").await;

    // key items have no URL, so any origin passes origin binding
    for field in ["api_key", "api_secret", "token"] {
        let result = handle_request(
            &db_path,
            &state_dir,
            request(
                "copy",
                serde_json::json!({
                    "origin": "https://console.anywhere.example",
                    "item_id": key_id.to_string(),
                    "field": field,
                    "user_gesture": true
                }),
            ),
        )
        .await;
        assert_copy_outcome(result, clip_ok);
    }

    // Blank optional -> not_found, not a silent empty clipboard.
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "copy",
            serde_json::json!({
                "origin": "https://console.anywhere.example",
                "item_id": blank_id.to_string(),
                "field": "api_secret",
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("copying an absent secret must fail");
    assert!(err.to_string().contains("is empty"), "got: {err}");

    // Key fields on a password credential -> unsupported type.
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "copy",
            serde_json::json!({
                "origin": "https://console.anywhere.example",
                "item_id": pw_id.to_string(),
                "field": "api_key",
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("api_key copy on a non-key must fail");
    assert!(
        err.to_string().contains("unsupported_credential_type"),
        "got: {err}"
    );

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_GESTURE");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}
