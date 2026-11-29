use super::*;

use persona_core::models::change_history::EntityType;

/// create_item (EXT-1P-052, parity 5.4): the popup's "+" pane creates one
/// item of any structured kind — the data variant IS the kind, the title
/// trims, and username/url/tags patch on like save_credential's create
/// branch. History records the create.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_create_item_note_roundtrip() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_GESTURE", "1");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, _identity_id) = seeded_bridge().await;

    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "create_item",
            serde_json::json!({
                "user_gesture": true,
                "title": "  Trip notes  ",
                "username": " ",
                "url": "https://example.com/notes",
                "tags": ["travel"],
                "data": { "SecureNote": { "note": "passport scans live in the safe" } }
            }),
        ),
    )
    .await
    .expect("create_item must succeed for a note");
    assert!(resp.ok, "create note: {:?}", resp.error);
    assert_eq!(resp.kind, "create_item_response");
    let payload = resp.payload.expect("payload present");
    let item_id = payload["item_id"].as_str().expect("item_id").to_string();
    assert_eq!(payload["name"], serde_json::json!("Trip notes"));

    let db = open_db(&db_path).await.unwrap();
    let mut service = crate::commands::service::new_service(db).await.unwrap();
    assert_eq!(
        service.authenticate_user(PASSWORD).await.unwrap(),
        persona_core::auth::authentication::AuthResult::Success
    );
    let cred = service
        .get_credential(&uuid::Uuid::parse_str(&item_id).unwrap())
        .await
        .unwrap()
        .expect("created item exists");
    assert_eq!(cred.credential_type, CredentialType::SecureNote);
    assert_eq!(cred.name, "Trip notes");
    // blank username clears to None; url and tags land as given
    assert_eq!(cred.username, None);
    assert_eq!(cred.url.as_deref(), Some("https://example.com/notes"));
    assert_eq!(cred.tags, vec!["travel".to_string()]);
    let data = service
        .get_credential_data(&uuid::Uuid::parse_str(&item_id).unwrap())
        .await
        .unwrap()
        .expect("payload present");
    match data {
        persona_core::models::credential::CredentialData::SecureNote(note) => {
            assert_eq!(note.note, "passport scans live in the safe");
        }
        other => panic!("expected SecureNote payload, got: {other:?}"),
    }
    // the create is recorded in the item's history
    let history = service
        .get_entity_history(
            EntityType::Credential,
            &uuid::Uuid::parse_str(&item_id).unwrap(),
        )
        .await
        .unwrap();
    assert!(!history.is_empty(), "create must record history");

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_GESTURE");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

/// Gates and refusals: silent create refused, blank title refused,
/// no-create-face kinds (Raw) refused, non-web url refused.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_create_item_gates_and_rejections() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_GESTURE", "1");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, _identity_id) = seeded_bridge().await;

    // ---- no gesture -> refused outright ----
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "create_item",
            serde_json::json!({
                "title": "Silent create",
                "data": { "SecureNote": { "note": "x" } }
            }),
        ),
    )
    .await
    .expect_err("silent create must fail");
    assert!(
        err.to_string().contains("user_gesture_required"),
        "got: {err}"
    );

    // ---- blank title ----
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "create_item",
            serde_json::json!({
                "user_gesture": true,
                "title": "   ",
                "data": { "SecureNote": { "note": "x" } }
            }),
        ),
    )
    .await
    .expect_err("blank title must fail");
    assert!(
        err.to_string().contains("title must not be empty"),
        "got: {err}"
    );

    // ---- no create face: Raw payload refused ----
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "create_item",
            serde_json::json!({
                "user_gesture": true,
                "title": "Raw attempt",
                "data": { "Raw": [104, 105] }
            }),
        ),
    )
    .await
    .expect_err("raw payload must fail");
    assert!(
        err.to_string().contains("unsupported_credential_type"),
        "got: {err}"
    );

    // ---- non-web url refused at the payload gate ----
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "create_item",
            serde_json::json!({
                "user_gesture": true,
                "title": "Bad url",
                "url": "javascript:alert(1)",
                "data": { "SecureNote": { "note": "x" } }
            }),
        ),
    )
    .await
    .expect_err("non-web url must fail");
    assert!(
        err.to_string().contains("url must be an http(s)"),
        "got: {err}"
    );

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_GESTURE");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}
