use super::*;

/// get_item_detail (protocol v9, EXT-1P-028): the Identity face. Contract:
/// the full structured block renders for Identity items (ID documents
/// included — session-gated read, same trust line as the card number),
/// blank/whitespace optionals are omitted from the payload, non-identity
/// items carry no identity block.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_item_detail_identity_face_and_omissions() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let item_id = seed_identity_credential(&db_path, identity_id, "Passport profile", false).await;

    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_item_detail",
            serde_json::json!({ "item_id": item_id.to_string() }),
        ),
    )
    .await
    .expect("item detail must succeed for a seeded identity");
    assert!(resp.ok, "item detail must succeed: {:?}", resp.error);
    assert_eq!(resp.kind, "item_detail_response");
    let payload = resp.payload.expect("payload present");
    assert_eq!(payload["credential_type"], "identity");
    assert!(
        payload.get("card").is_none(),
        "identity item must carry no card block"
    );

    let id = &payload["identity"];
    assert_eq!(id["first_name"], "Alice");
    assert_eq!(id["last_name"], "Smith");
    assert_eq!(id["username"], "asmith");
    assert_eq!(id["email"], "alice@example.com");
    assert_eq!(id["phone"], "+1 555 0100");
    assert_eq!(id["birthday"], "1990-01-31");
    assert_eq!(id["address"], "1 Main St\nSpringfield");
    // ID documents render (the pane is a deliberate, session-gated read).
    assert_eq!(id["id_number"], "ID-000-111-222");
    assert_eq!(id["passport_number"], "P1234567");
    assert_eq!(id["driver_license"], "D-98765");
    assert_eq!(id["tax_id"], "TX-555");
    assert_eq!(id["organization"], "Example Corp");
    assert_eq!(id["job_title"], "Engineer");

    // ---- blank identity: every optional key is omitted, not empty ----
    let blank_id = seed_identity_credential(&db_path, identity_id, "Bare identity", true).await;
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
    assert!(
        resp.ok,
        "blank identity detail must succeed: {:?}",
        resp.error
    );
    let payload = resp.payload.expect("payload present");
    let id = payload["identity"].as_object().expect("identity block");
    for key in [
        "username",
        "email",
        "phone",
        "birthday",
        "address",
        "id_number",
        "passport_number",
        "driver_license",
        "tax_id",
        "organization",
        "job_title",
    ] {
        assert!(
            !id.contains_key(key),
            "blank '{key}' must be omitted: {id:?}"
        );
    }
    assert_eq!(id["first_name"], "Just");
    assert_eq!(id["last_name"], "Aname");

    // ---- a password item carries no identity block ----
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
        payload.get("identity").is_none(),
        "password item must carry no identity block"
    );

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}
