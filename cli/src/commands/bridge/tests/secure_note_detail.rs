use super::*;

/// get_item_detail (protocol v9, EXT-1P-028): the SecureNote face. The
/// body is the per-item-key encrypted payload; blank bodies omit the
/// whole block; non-note items carry no secure_note block.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_item_detail_secure_note_face_and_omissions() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let item_id = seed_secure_note_credential(
        &db_path,
        identity_id,
        "Recovery codes",
        "Bank: 4321\nSafe: Xy-99\nKeep offline",
    )
    .await;

    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_item_detail",
            serde_json::json!({ "item_id": item_id.to_string() }),
        ),
    )
    .await
    .expect("item detail must succeed for a seeded secure note");
    assert!(resp.ok, "item detail must succeed: {:?}", resp.error);
    assert_eq!(resp.kind, "item_detail_response");
    let payload = resp.payload.expect("payload present");
    assert_eq!(payload["credential_type"], "secure_note");
    assert!(
        payload.get("card").is_none() && payload.get("identity").is_none(),
        "note item must carry no card/identity blocks"
    );
    assert_eq!(
        payload["secure_note"]["note"],
        "Bank: 4321\nSafe: Xy-99\nKeep offline"
    );

    // ---- whitespace-only body: the whole block is omitted ----
    let blank_id =
        seed_secure_note_credential(&db_path, identity_id, "Empty note", "   \n\t").await;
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
    assert!(resp.ok, "blank note detail must succeed: {:?}", resp.error);
    let payload = resp.payload.expect("payload present");
    assert!(
        payload.get("secure_note").is_none(),
        "blank body must omit the block: {:?}",
        payload.get("secure_note")
    );

    // ---- a password item carries no secure_note block ----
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
        payload.get("secure_note").is_none(),
        "password item must carry no secure_note block"
    );

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}
