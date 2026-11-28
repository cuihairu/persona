use super::*;
use persona_core::models::{CustomField, CustomFieldType};

/// get_item_detail (protocol v9) — the popup detail face. Contract under
/// test: per-kind display fields, the CVV never leaves the copy path,
/// non-card items carry no card block, and the auth/identity gates match
/// the copy command's.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_item_detail_card_shape_and_cvv_secrecy() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let card_id = seed_bank_card_credential(&db_path, identity_id, "Personal card", "123").await;

    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_item_detail",
            serde_json::json!({ "item_id": card_id.to_string() }),
        ),
    )
    .await
    .expect("item detail must succeed for a seeded card");
    assert!(resp.ok, "item detail must succeed: {:?}", resp.error);
    assert_eq!(resp.kind, "item_detail_response");

    let payload = resp.payload.expect("payload present");
    assert_eq!(payload["item_id"], card_id.to_string());
    assert_eq!(payload["name"], "Personal card");
    assert_eq!(payload["credential_type"], "bank_card");
    assert_eq!(payload["is_favorite"], false);
    assert_eq!(payload["has_totp"], false);
    assert_eq!(payload["card"]["card_number"], "4111 1111 1111 1111");
    assert_eq!(payload["card"]["cardholder_name"], "ALICE SMITH");
    assert_eq!(payload["card"]["expiry_date"], "12/29");
    assert_eq!(payload["card"]["bank_name"], "Example Bank");
    assert_eq!(payload["card"]["card_type"], "visa");
    // CVV is copy-only by design: the field must be absent from the whole
    // detail payload, not merely empty.
    assert!(
        payload.get("cvv").is_none() && payload["card"].get("cvv").is_none(),
        "cvv must never appear in the detail payload: {payload}"
    );

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_item_detail_login_totp_and_rejections() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let pw_id = seed_password_credential(
        &db_path,
        identity_id,
        "Shop login",
        Some("https://shop.example.com"),
        Some("alice@example.com"),
        "hunter2",
    )
    .await;
    let totp_id = seed_totp_credential(
        &db_path,
        identity_id,
        "TOTP entry",
        Some("https://t.example"),
    )
    .await;

    // Login item: username/url surfaced, no card block, no totp flag.
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_item_detail",
            serde_json::json!({ "item_id": pw_id.to_string() }),
        ),
    )
    .await
    .expect("item detail must succeed for a password credential");
    let payload = resp.payload.expect("payload present");
    assert_eq!(payload["credential_type"], "password");
    assert_eq!(payload["username"], "alice@example.com");
    assert_eq!(payload["url"], "https://shop.example.com");
    assert_eq!(payload["has_totp"], false);
    assert!(
        payload.get("card").is_none(),
        "login items carry no card block"
    );
    // Metadata footer: creation/update timestamps as RFC3339; a freshly
    // seeded item was never read, so last_used_at is absent (not null).
    for key in ["created_at", "updated_at"] {
        let ts = payload[key]
            .as_str()
            .unwrap_or_else(|| panic!("{key} must be an RFC3339 string"));
        assert!(
            chrono::DateTime::parse_from_rfc3339(ts).is_ok(),
            "{key}={ts} must parse as RFC3339"
        );
    }
    assert!(
        payload.get("last_used_at").is_none(),
        "never-read items omit last_used_at"
    );
    // No secret material anywhere in the payload.
    assert!(
        !serde_json::to_string(&payload).unwrap().contains("hunter2"),
        "the password must never appear in the detail payload"
    );

    // TOTP item: flagged, code still only via get_totp/copy.
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_item_detail",
            serde_json::json!({ "item_id": totp_id.to_string() }),
        ),
    )
    .await
    .expect("item detail must succeed for a totp credential");
    let payload = resp.payload.expect("payload present");
    assert_eq!(payload["credential_type"], "totp");
    assert_eq!(payload["has_totp"], true);

    // Unknown item -> not_found.
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_item_detail",
            serde_json::json!({ "item_id": uuid::Uuid::new_v4().to_string() }),
        ),
    )
    .await
    .expect_err("unknown item must fail");
    assert!(err.to_string().contains("not_found"), "got: {err}");

    // Malformed uuid -> invalid item_id.
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_item_detail",
            serde_json::json!({ "item_id": "not-a-uuid" }),
        ),
    )
    .await
    .expect_err("malformed uuid must fail");
    assert!(
        err.to_string().contains("invalid item_id uuid"),
        "got: {err}"
    );

    // Credential owned by another identity -> wrong_identity.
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
            "get_item_detail",
            serde_json::json!({ "item_id": pw_id.to_string() }),
        ),
    )
    .await
    .expect_err("detail for a foreign identity must fail");
    assert!(err.to_string().starts_with("wrong_identity"), "got: {err}");

    // Missing payload key -> invalid payload.
    let err = handle_request(
        &db_path,
        &state_dir,
        request("get_item_detail", serde_json::json!({})),
    )
    .await
    .expect_err("missing item_id must fail");
    assert!(err.to_string().contains("invalid payload"), "got: {err}");

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

/// Custom fields (protocol v9 fields[]): plain/date values surface for
/// display, concealed values are omitted from the payload entirely, and
/// `copy` with `field = "custom:<id>"` reaches the secret under the same
/// gesture/origin gates as every other field.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_item_detail_custom_fields_and_custom_copy() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_GESTURE", "1");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);
    let clip_ok = clipboard_available();

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let pw_id = seed_password_credential(
        &db_path,
        identity_id,
        "Fields login",
        Some("https://fields.example.com"),
        Some("alice@example.com"),
        "hunter2",
    )
    .await;

    // Seed three custom fields (text / concealed / date, one sectioned)
    // through the public service API — the same path desktop uses.
    let (service, _) = open_unlocked_service(&db_path).await.unwrap();
    service
        .set_custom_fields(
            &pw_id,
            vec![
                CustomField {
                    id: "f-text".to_string(),
                    label: "Recovery email".to_string(),
                    value: "rec@example.com".to_string(),
                    field_type: CustomFieldType::Text,
                    section: None,
                },
                CustomField {
                    id: "f-secret".to_string(),
                    label: "Backup code".to_string(),
                    value: "SUPER-SECRET-BACKUP".to_string(),
                    field_type: CustomFieldType::Concealed,
                    section: Some("Recovery".to_string()),
                },
                CustomField {
                    id: "f-date".to_string(),
                    label: "Rotated".to_string(),
                    value: "2026-11-01".to_string(),
                    field_type: CustomFieldType::Date,
                    section: Some("Recovery".to_string()),
                },
            ],
        )
        .await
        .expect("seed custom fields");
    drop(service);

    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_item_detail",
            serde_json::json!({ "item_id": pw_id.to_string() }),
        ),
    )
    .await
    .expect("item detail must succeed for a credential with custom fields");
    let payload = resp.payload.expect("payload present");
    let fields = payload["fields"].as_array().expect("fields array");
    assert_eq!(fields.len(), 3, "got: {fields:?}");
    assert_eq!(fields[0]["id"], "f-text");
    assert_eq!(fields[0]["label"], "Recovery email");
    assert_eq!(fields[0]["value"], "rec@example.com");
    assert_eq!(fields[0]["field_type"], "text");
    assert_eq!(fields[1]["field_type"], "concealed");
    assert_eq!(fields[1]["section"], "Recovery");
    // Concealed: the value key is omitted, and the secret string appears
    // nowhere in the serialized payload.
    assert!(
        fields[1].get("value").is_none(),
        "concealed value must be absent from the payload: {}",
        fields[1]
    );
    assert!(
        !serde_json::to_string(&payload)
            .unwrap()
            .contains("SUPER-SECRET-BACKUP"),
        "the concealed secret must never appear in the detail payload"
    );
    assert_eq!(fields[2]["field_type"], "date");
    assert_eq!(fields[2]["value"], "2026-11-01");

    // Copy the concealed value via custom:<id> — gesture provided, origin
    // matches the credential URL.
    let result = handle_request(
        &db_path,
        &state_dir,
        request(
            "copy",
            serde_json::json!({
                "origin": "https://fields.example.com",
                "item_id": pw_id.to_string(),
                "field": "custom:f-secret",
                "user_gesture": true
            }),
        ),
    )
    .await;
    assert_copy_outcome(result, clip_ok);

    // Unknown custom id -> not_found.
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "copy",
            serde_json::json!({
                "origin": "https://fields.example.com",
                "item_id": pw_id.to_string(),
                "field": "custom:nope",
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("copying an unknown custom field must fail");
    assert!(err.to_string().contains("not_found"), "got: {err}");

    // Custom copies still require a user gesture.
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "copy",
            serde_json::json!({
                "origin": "https://fields.example.com",
                "item_id": pw_id.to_string(),
                "field": "custom:f-secret"
            }),
        ),
    )
    .await
    .expect_err("custom copy without a gesture must fail");
    assert!(
        err.to_string().starts_with("user_gesture_required"),
        "got: {err}"
    );

    // Custom copies still honor origin binding.
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "copy",
            serde_json::json!({
                "origin": "https://evil.com",
                "item_id": pw_id.to_string(),
                "field": "custom:f-secret",
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("custom copy from a mismatched origin must fail");
    assert!(err.to_string().starts_with("origin_mismatch"), "got: {err}");

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_GESTURE");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

/// set_favorite (protocol v9): the write path behind the popup star.
/// Explicit target value (idempotent), gesture-gated like save_credential,
/// identity-checked like every other vault access.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_set_favorite_toggles_with_gates() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_GESTURE", "1");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let pw_id = seed_password_credential(
        &db_path,
        identity_id,
        "Star me",
        Some("https://star.example.com"),
        Some("alice@example.com"),
        "hunter2",
    )
    .await;

    // Favorite it.
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "set_favorite",
            serde_json::json!({
                "item_id": pw_id.to_string(),
                "favorite": true,
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect("set_favorite must succeed");
    assert!(resp.ok, "set_favorite must succeed: {:?}", resp.error);
    assert_eq!(resp.kind, "set_favorite_response");
    let payload = resp.payload.expect("payload present");
    assert_eq!(payload["item_id"], pw_id.to_string());
    assert_eq!(payload["favorite"], true);

    // The write is visible through get_item_detail.
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_item_detail",
            serde_json::json!({ "item_id": pw_id.to_string() }),
        ),
    )
    .await
    .expect("item detail must succeed");
    assert_eq!(resp.payload.expect("payload present")["is_favorite"], true);

    // Setting the same value again is idempotent, and clearing works.
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "set_favorite",
            serde_json::json!({
                "item_id": pw_id.to_string(),
                "favorite": true,
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect("re-setting favorite must succeed");
    assert_eq!(resp.payload.expect("payload present")["favorite"], true);
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "set_favorite",
            serde_json::json!({
                "item_id": pw_id.to_string(),
                "favorite": false,
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect("clearing favorite must succeed");
    assert_eq!(resp.payload.expect("payload present")["favorite"], false);

    // Missing gesture -> rejected before anything else (vault write).
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "set_favorite",
            serde_json::json!({
                "item_id": pw_id.to_string(),
                "favorite": true
            }),
        ),
    )
    .await
    .expect_err("set_favorite without a gesture must fail");
    assert!(
        err.to_string().starts_with("user_gesture_required"),
        "got: {err}"
    );

    // Unknown item -> not_found.
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "set_favorite",
            serde_json::json!({
                "item_id": uuid::Uuid::new_v4().to_string(),
                "favorite": true,
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("favoriting an unknown item must fail");
    assert!(err.to_string().contains("not_found"), "got: {err}");

    // Missing payload key -> invalid payload.
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "set_favorite",
            serde_json::json!({ "item_id": pw_id.to_string() }),
        ),
    )
    .await
    .expect_err("set_favorite without favorite must fail");
    assert!(err.to_string().contains("invalid payload"), "got: {err}");

    // Foreign identity -> wrong_identity.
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
            "set_favorite",
            serde_json::json!({
                "item_id": pw_id.to_string(),
                "favorite": true,
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("favoriting a foreign identity's item must fail");
    assert!(err.to_string().starts_with("wrong_identity"), "got: {err}");

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_GESTURE");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}
