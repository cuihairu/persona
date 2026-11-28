use super::*;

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
