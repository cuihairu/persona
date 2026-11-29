use super::*;

use persona_core::models::credential::{SecureNoteData, SecurityLevel};

/// Seed a password-free note item and attach one small file (encrypt=true
/// — the per-item-key path the download arm must undo). Returns the
/// attachment id.
async fn seed_item_with_attachment(
    db_path: &Path,
    identity_id: uuid::Uuid,
    filename: &str,
    content: &[u8],
) -> (uuid::Uuid, uuid::Uuid) {
    let db = open_db(db_path).await.unwrap();
    let mut service = crate::commands::service::new_service(db.clone())
        .await
        .unwrap();
    // attachment storage under the same <db dir>/attachments convention
    // the bridge's open_unlocked_service uses
    let attachments_dir = db_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("attachments");
    service
        .init_attachment_storage(&attachments_dir, db)
        .await
        .expect("attachment storage must init");
    assert_eq!(
        service.authenticate_user(PASSWORD).await.unwrap(),
        persona_core::auth::authentication::AuthResult::Success
    );
    let cred = service
        .create_credential(
            identity_id,
            "Note with file".to_string(),
            CredentialType::SecureNote,
            SecurityLevel::High,
            &CredentialData::SecureNote(SecureNoteData {
                note: "carrier item".to_string(),
            }),
        )
        .await
        .unwrap();

    // attach_file records the source file's name — keep it honest by
    // staging the bytes in a unique scratch dir under the real filename
    let scratch =
        std::env::temp_dir().join(format!("bridge-attach-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&scratch).unwrap();
    let file_path = scratch.join(filename);
    std::fs::write(&file_path, content).unwrap();
    let attachment_id = service
        .attach_file(cred.id, &file_path, true)
        .await
        .expect("attach must succeed");
    let _ = std::fs::remove_dir_all(&scratch);
    (cred.id, attachment_id)
}

/// list_attachments (EXT-1P-048): metadata rows only, no bytes; unknown
/// item refuses with not_found.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_list_attachments_metadata_only() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let content = b"vault contract pdf bytes \xf0\x9f\x94\x92";
    let (item_id, attachment_id) =
        seed_item_with_attachment(&db_path, identity_id, "contract.pdf", content).await;

    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "list_attachments",
            serde_json::json!({ "item_id": item_id.to_string() }),
        ),
    )
    .await
    .expect("list_attachments must succeed");
    assert!(resp.ok, "list_attachments: {:?}", resp.error);
    assert_eq!(resp.kind, "list_attachments_response");
    let payload = resp.payload.expect("payload present");
    let rows = payload["attachments"].as_array().expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], attachment_id.to_string());
    assert_eq!(rows[0]["filename"], "contract.pdf");
    assert_eq!(rows[0]["mime_type"], "application/pdf");
    assert_eq!(rows[0]["size"], content.len() as u64);
    assert_eq!(rows[0]["is_encrypted"], true);
    assert!(rows[0]["created_at"].is_string());
    // metadata arm: no byte payload anywhere in the row
    assert!(
        rows[0].get("data_b64").is_none() && rows[0].get("content").is_none(),
        "list must not carry bytes: {rows:?}"
    );

    // unknown item -> not_found
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "list_attachments",
            serde_json::json!({ "item_id": uuid::Uuid::new_v4().to_string() }),
        ),
    )
    .await
    .expect_err("listing a missing item must fail");
    assert!(err.to_string().contains("not_found"), "got: {err}");

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

/// download_attachment (EXT-1P-048): gesture-gated copy-class read; the
/// decrypted bytes round-trip; the size cap refuses instead of stalling.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_download_attachment_roundtrip_and_gates() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_GESTURE", "1");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let content = b"secret attachment payload";
    let (_item_id, attachment_id) =
        seed_item_with_attachment(&db_path, identity_id, "notes.txt", content).await;

    // missing gesture -> refused
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "download_attachment",
            serde_json::json!({ "attachment_id": attachment_id.to_string() }),
        ),
    )
    .await
    .expect_err("download without gesture must fail");
    assert!(
        err.to_string().contains("user_gesture_required"),
        "got: {err}"
    );

    // with gesture: encrypted-at-rest bytes decrypt to the original
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "download_attachment",
            serde_json::json!({
                "attachment_id": attachment_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect("download must succeed");
    assert!(resp.ok, "download: {:?}", resp.error);
    let payload = resp.payload.expect("payload present");
    assert_eq!(payload["filename"], "notes.txt");
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(payload["data_b64"].as_str().expect("data_b64"))
        .expect("valid base64");
    assert_eq!(decoded, content, "decrypted bytes must round-trip");
    assert_eq!(payload["size"], content.len() as u64);

    // unknown attachment -> not_found (with gesture)
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "download_attachment",
            serde_json::json!({
                "attachment_id": uuid::Uuid::new_v4().to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("unknown attachment must fail");
    assert!(err.to_string().contains("not_found"), "got: {err}");

    // size cap: 0 MB cap refuses any attachment instead of stalling
    std::env::set_var("PERSONA_BRIDGE_MAX_ATTACHMENT_MB", "0");
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "download_attachment",
            serde_json::json!({
                "attachment_id": attachment_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("over-cap download must fail");
    assert!(err.to_string().contains("too_large"), "got: {err}");
    std::env::remove_var("PERSONA_BRIDGE_MAX_ATTACHMENT_MB");

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_GESTURE");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

/// delete_attachment (EXT-1P-048): gesture-gated write; after a delete
/// the list comes back empty.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_delete_attachment_gated_and_effective() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_GESTURE", "1");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let (item_id, attachment_id) =
        seed_item_with_attachment(&db_path, identity_id, "gone.txt", b"doomed").await;

    // missing gesture -> refused
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "delete_attachment",
            serde_json::json!({ "attachment_id": attachment_id.to_string() }),
        ),
    )
    .await
    .expect_err("delete without gesture must fail");
    assert!(
        err.to_string().contains("user_gesture_required"),
        "got: {err}"
    );

    // with gesture: deleted, and the list is empty afterwards
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "delete_attachment",
            serde_json::json!({
                "attachment_id": attachment_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect("delete must succeed");
    assert!(resp.ok, "delete: {:?}", resp.error);
    let payload = resp.payload.expect("payload present");
    assert_eq!(payload["deleted"], true);

    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "list_attachments",
            serde_json::json!({ "item_id": item_id.to_string() }),
        ),
    )
    .await
    .unwrap();
    let rows = resp.payload.unwrap()["attachments"]
        .as_array()
        .unwrap()
        .clone();
    assert!(rows.is_empty(), "list after delete must be empty: {rows:?}");

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_GESTURE");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

/// list_attachment_items (EXT-1P-048 step 2): the Documents bucket set —
/// empty until an attachment lands, holds the carrier id, shrinks back
/// after the attachment is deleted (is_active filter).
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_list_attachment_items_tracks_active_attachments() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_GESTURE", "1");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    // empty vault: no item carries an attachment
    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_attachment_items", serde_json::json!({})),
    )
    .await
    .expect("list_attachment_items must succeed");
    assert!(resp.ok, "empty list: {:?}", resp.error);
    assert_eq!(resp.kind, "list_attachment_items_response");
    let ids = resp.payload.expect("payload present")["item_ids"]
        .as_array()
        .expect("item_ids array")
        .clone();
    assert!(ids.is_empty(), "fresh vault must list nothing: {ids:?}");

    // an attachment lands: exactly the carrier is listed
    let (item_id, attachment_id) =
        seed_item_with_attachment(&db_path, identity_id, "bucket.txt", b"doc").await;
    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_attachment_items", serde_json::json!({})),
    )
    .await
    .unwrap();
    let ids = resp.payload.unwrap()["item_ids"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(
        ids,
        vec![serde_json::json!(item_id.to_string())],
        "carrier item must be listed: {ids:?}"
    );

    // the attachment is deleted: the carrier drops out again
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "delete_attachment",
            serde_json::json!({
                "attachment_id": attachment_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect("delete must succeed");
    assert!(resp.ok, "delete: {:?}", resp.error);
    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_attachment_items", serde_json::json!({})),
    )
    .await
    .unwrap();
    let ids = resp.payload.unwrap()["item_ids"]
        .as_array()
        .unwrap()
        .clone();
    assert!(ids.is_empty(), "deleted attachment must drop out: {ids:?}");

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_GESTURE");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

/// list_attachment_items is identity-scoped: attachments living on another
/// identity's items never appear in the active identity's Documents set
/// (matching the wrong_identity gate on the other attachment commands).
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_list_attachment_items_scoped_to_active_identity() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_GESTURE", "1");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;

    // a second identity carries the attachment
    let db = open_db(&db_path).await.unwrap();
    let mut service = crate::commands::service::new_service(db.clone())
        .await
        .unwrap();
    assert_eq!(
        service.authenticate_user(PASSWORD).await.unwrap(),
        persona_core::auth::authentication::AuthResult::Success
    );
    let other = service
        .create_identity("Other".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    drop(service);
    drop(db);
    let (other_item_id, _other_attachment) =
        seed_item_with_attachment(&db_path, other.id, "other.pdf", b"secret doc").await;

    // active identity's view: the other identity's carrier is invisible
    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_attachment_items", serde_json::json!({})),
    )
    .await
    .expect("list must succeed");
    assert!(resp.ok, "list: {:?}", resp.error);
    let ids = resp.payload.unwrap()["item_ids"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        !ids.contains(&serde_json::json!(other_item_id.to_string())),
        "cross-identity carrier must not leak: {ids:?}"
    );
    assert!(
        ids.is_empty(),
        "active identity has no attachments: {ids:?}"
    );

    // one lands on the active identity: exactly that one lists
    let (own_item_id, _own_attachment) =
        seed_item_with_attachment(&db_path, identity_id, "own.pdf", b"own doc").await;
    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_attachment_items", serde_json::json!({})),
    )
    .await
    .unwrap();
    let ids = resp.payload.unwrap()["item_ids"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(
        ids,
        vec![serde_json::json!(own_item_id.to_string())],
        "only the active identity's carrier lists: {ids:?}"
    );

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_GESTURE");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}
