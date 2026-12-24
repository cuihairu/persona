use super::*;

use persona_core::models::IdentityType;

fn trash_password_data() -> CredentialData {
    CredentialData::Password(PasswordCredentialData {
        password: "特征口令-trash-s3cret-π".to_string(),
        email: None,
        security_questions: Vec::new(),
    })
}

/// Seed one password credential through the service (unlocked by
/// `PERSONA_MASTER_PASSWORD`) and return its id.
async fn seed_one(db_path: &Path, identity_id: uuid::Uuid, name: &str) -> uuid::Uuid {
    let (service, _) = open_unlocked_service(db_path).await.unwrap();
    let cred = service
        .create_credential(
            identity_id,
            name.to_string(),
            CredentialType::Password,
            persona_core::models::SecurityLevel::High,
            &trash_password_data(),
        )
        .await
        .unwrap();
    cred.id
}

/// Seed one credential directly in the trash (soft delete).
async fn seed_trashed(db_path: &Path, identity_id: uuid::Uuid, name: &str) -> uuid::Uuid {
    let id = seed_one(db_path, identity_id, name).await;
    let (service, _) = open_unlocked_service(db_path).await.unwrap();
    assert!(
        service.trash_credential(&id).await.unwrap(),
        "seeded trash must land"
    );
    id
}

/// Protocol v12 `list_deleted` + `restore_trashed` + `purge_trashed`: the
/// Trash rail's wire contract — metadata-only rows, active-identity scoping,
/// the locked gate, the gesture gate, idempotent restore, and the
/// no-secrets-on-the-wire guarantee.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn trash_protocol_cases() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_GESTURE", "1");

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;

    // ---- fresh vault: empty trash ----
    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_deleted", serde_json::json!({})),
    )
    .await
    .unwrap();
    assert!(resp.ok, "list_deleted must succeed: {:?}", resp.error);
    assert_eq!(resp.kind, "list_deleted_response");
    assert_eq!(resp.payload.as_ref().unwrap()["total"], 0);

    // ---- happy path: seed one active + one trashed item ----
    let active_id = seed_one(&db_path, identity_id, "Active Login").await;
    let trashed_id = seed_trashed(&db_path, identity_id, "Trashed Login").await;

    // The trashed item leaves the normal list...
    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_items", serde_json::json!({})),
    )
    .await
    .unwrap();
    let rows = resp.payload.unwrap()["items"].as_array().unwrap().clone();
    assert!(
        rows.iter()
            .all(|r| r["item_id"] != serde_json::json!(trashed_id.to_string())),
        "trashed item must leave list_items: {rows:?}"
    );
    assert!(
        rows.iter()
            .any(|r| r["item_id"] == serde_json::json!(active_id.to_string())),
        "active item must stay: {rows:?}"
    );

    // ...and the Trash rail shows it with metadata only.
    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_deleted", serde_json::json!({})),
    )
    .await
    .unwrap();
    let payload = resp.payload.unwrap();
    assert_eq!(payload["total"], 1);
    assert_eq!(payload["truncated"], serde_json::json!(false));
    let row = payload["items"][0].clone();
    assert_eq!(row["item_id"], trashed_id.to_string());
    assert_eq!(row["name"], "Trashed Login");
    assert_eq!(row["credential_type"], "password");
    assert!(row["deleted_at"].is_string(), "missing deleted_at: {row}");
    assert!(row["updated_at"].is_string(), "missing updated_at: {row}");
    // No secrets on the wire: no password / payload / key material, and the
    // seeded password string never appears anywhere in the payload JSON.
    for field in [
        "password",
        "data",
        "totp",
        "encrypted_data",
        "wrapped_item_key",
        "username_hint",
        "url",
        "is_favorite",
        "has_totp",
        "tags",
    ] {
        assert!(
            row.get(field).is_none(),
            "list_deleted row must not carry {field}: {row}"
        );
    }
    let payload_json = serde_json::to_string(&payload).unwrap();
    assert!(
        !payload_json.contains("特征口令-trash-s3cret-π"),
        "secret material leaked into list_deleted: {payload_json}"
    );

    // ---- restore is gesture-gated ----
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "restore_trashed",
            serde_json::json!({ "item_id": trashed_id.to_string() }),
        ),
    )
    .await
    .expect_err("restore without user_gesture must be refused");
    assert!(
        resp.to_string().starts_with("user_gesture_required"),
        "got: {resp}"
    );

    // ---- restore: happy path ----
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "restore_trashed",
            serde_json::json!({
                "item_id": trashed_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .unwrap();
    assert!(resp.ok, "restore must succeed: {:?}", resp.error);
    assert_eq!(resp.kind, "restore_trashed_response");
    assert_eq!(resp.payload.as_ref().unwrap()["restored"], true);

    // The item is back in the normal list and gone from the Trash.
    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_items", serde_json::json!({})),
    )
    .await
    .unwrap();
    let rows = resp.payload.unwrap()["items"].as_array().unwrap().clone();
    assert!(
        rows.iter()
            .any(|r| r["item_id"] == serde_json::json!(trashed_id.to_string())),
        "restored item must return to list_items: {rows:?}"
    );
    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_deleted", serde_json::json!({})),
    )
    .await
    .unwrap();
    assert_eq!(resp.payload.unwrap()["total"], 0);

    // ---- idempotent restore: a second restore is a clean refusal ----
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "restore_trashed",
            serde_json::json!({
                "item_id": trashed_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("second restore must be refused");
    assert!(resp.to_string().starts_with("not_in_trash"), "got: {resp}");

    // ---- unknown id ----
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "restore_trashed",
            serde_json::json!({
                "item_id": uuid::Uuid::new_v4().to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("unknown id must be refused");
    assert!(resp.to_string().starts_with("not_in_trash"), "got: {resp}");

    // ---- wrong identity: a foreign-identity item is out of scope ----
    let (service, _) = open_unlocked_service(&db_path).await.unwrap();
    let identity_b = service
        .create_identity("Second Identity".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    drop(service);
    let foreign_id = seed_trashed(&db_path, identity_b.id, "Foreign Login").await;
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "restore_trashed",
            serde_json::json!({
                "item_id": foreign_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("foreign-identity restore must be refused");
    assert!(
        resp.to_string().starts_with("wrong_identity"),
        "got: {resp}"
    );
    // ...and it never leaks into the Trash listing either.
    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_deleted", serde_json::json!({})),
    )
    .await
    .unwrap();
    let rows = resp.payload.unwrap()["items"].as_array().unwrap().clone();
    assert!(
        rows.iter()
            .all(|r| r["item_id"] != serde_json::json!(foreign_id.to_string())),
        "foreign-identity item leaked into list_deleted: {rows:?}"
    );

    // ---- purge: the row is physically gone and the tombstone is kept ----
    let purge_id = seed_trashed(&db_path, identity_id, "Purge Login").await;
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "purge_trashed",
            serde_json::json!({
                "item_id": purge_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .unwrap();
    assert!(resp.ok, "purge must succeed: {:?}", resp.error);
    assert_eq!(resp.kind, "purge_trashed_response");
    assert_eq!(resp.payload.as_ref().unwrap()["purged"], true);
    // The row is physically gone (no existence oracle leaks).
    let (service, _) = open_unlocked_service(&db_path).await.unwrap();
    assert!(
        service.get_credential(&purge_id).await.unwrap().is_none(),
        "purged credential must be physically removed"
    );
    drop(service);
    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_deleted", serde_json::json!({})),
    )
    .await
    .unwrap();
    let rows = resp.payload.unwrap()["items"].as_array().unwrap().clone();
    assert!(
        rows.iter()
            .all(|r| r["item_id"] != serde_json::json!(purge_id.to_string())),
        "purged item must leave the Trash: {rows:?}"
    );
    // A second purge is a clean refusal (no double-delete).
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "purge_trashed",
            serde_json::json!({
                "item_id": purge_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("second purge must be refused");
    assert!(resp.to_string().starts_with("not_in_trash"), "got: {resp}");

    // ---- locked vault (no PERSONA_MASTER_PASSWORD) ----
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
    let err = handle_request(
        &db_path,
        &state_dir,
        request("list_deleted", serde_json::json!({})),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().starts_with("locked"), "got: {err}");
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "restore_trashed",
            serde_json::json!({
                "item_id": active_id.to_string(),
                "user_gesture": true
            }),
        ),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().starts_with("locked"), "got: {err}");

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_GESTURE");
}

/// The Trash listing is the *only* listing that includes soft-deleted rows;
/// the detail and suggestion faces keep them out (read exclusion).
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn trashed_items_stay_out_of_normal_faces() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let trashed_id = seed_trashed(&db_path, identity_id, "Invisible Login").await;

    // Suggestions for a matching origin never include the trashed row.
    let (service, _) = open_unlocked_service(&db_path).await.unwrap();
    let mut cred = service.get_credential(&trashed_id).await.unwrap().unwrap();
    cred.url = Some("https://invisible.example".to_string());
    drop(service);
    let db = open_db(&db_path).await.unwrap();
    CredentialRepository::new(db.clone())
        .update(&cred)
        .await
        .unwrap();
    drop(db);

    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_suggestions",
            serde_json::json!({ "origin": "https://invisible.example" }),
        ),
    )
    .await
    .unwrap();
    assert!(resp.ok, "suggestions must succeed: {:?}", resp.error);
    let items = resp.payload.unwrap()["items"].as_array().unwrap().clone();
    assert!(
        items
            .iter()
            .all(|i| i["item_id"] != serde_json::json!(trashed_id.to_string())),
        "trashed item must not be suggested: {items:?}"
    );

    // Search (the bridge list's query filter) never matches it either.
    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_items", serde_json::json!({ "query": "Invisible" })),
    )
    .await
    .unwrap();
    assert_eq!(resp.payload.unwrap()["total"], 0);

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
}
