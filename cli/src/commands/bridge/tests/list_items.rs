use super::*;

use persona_core::models::IdentityType;

fn password_data() -> CredentialData {
    CredentialData::Password(PasswordCredentialData {
        password: "x".to_string(),
        email: None,
        security_questions: Vec::new(),
    })
}

/// Bridge protocol v11 `list_items`: the popup's local vault face —
/// metadata-only rows, query filter, active-identity scoping, the locked
/// gate, and the metadata-only wire guarantee (no secret fields ever).
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn list_items_protocol_cases() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;

    // ---- empty query on a fresh vault: seeded passkey row only ----
    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_items", serde_json::json!({})),
    )
    .await
    .unwrap();
    assert!(resp.ok, "list_items must succeed: {:?}", resp.error);
    assert_eq!(resp.kind, "list_items_response");
    let rows = resp.payload.as_ref().unwrap()["items"]
        .as_array()
        .unwrap()
        .clone();
    let total = resp.payload.as_ref().unwrap()["total"].as_u64().unwrap();
    assert_eq!(rows.len() as u64, total);
    assert_eq!(
        resp.payload.as_ref().unwrap()["truncated"],
        serde_json::json!(false)
    );
    // Metadata-only guarantee: no secret material rides any row.
    for row in &rows {
        assert!(row.get("password").is_none(), "secret field leaked: {row}");
        assert!(row.get("data").is_none(), "payload leaked: {row}");
        assert!(row.get("totp").is_none(), "secret field leaked: {row}");
        assert!(row.get("updated_at").is_some(), "missing stamp: {row}");
    }

    // ---- happy path: two password items, newest first, full shape ----
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "save_credential",
            serde_json::json!({
                "origin": "https://example.com",
                "username": "bob@example.com",
                "password": "s3cret",
                "name_hint": "Example Login",
                "user_gesture": true
            }),
        ),
    )
    .await
    .unwrap();
    assert!(resp.ok, "seed save must succeed: {:?}", resp.error);
    let first_id = resp.payload.as_ref().unwrap()["item_id"]
        .as_str()
        .unwrap()
        .to_string();
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "save_credential",
            serde_json::json!({
                "origin": "https://needle.dev",
                "password": "s3cret-2",
                "name_hint": "Needle Haystack",
                "user_gesture": true
            }),
        ),
    )
    .await
    .unwrap();
    assert!(resp.ok, "second seed save must succeed: {:?}", resp.error);

    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_items", serde_json::json!({})),
    )
    .await
    .unwrap();
    let payload = resp.payload.unwrap();
    let rows = payload["items"].as_array().unwrap();
    assert!(
        rows.iter()
            .any(|r| r["item_id"] == serde_json::json!(first_id)
                && r["name"] == "Example Login"
                && r["username_hint"] == "bob@example.com"
                && r["url"] == "https://example.com"
                && r["credential_type"] == "password"
                && r["is_favorite"] == false
                && r["has_totp"] == false),
        "full-shape row missing: {rows:?}"
    );
    assert!(
        rows.iter()
            .any(|r| r["name"] == "Needle Haystack" && r.get("username_hint").is_none()),
        "username-less row must omit the hint: {rows:?}"
    );
    // Newest first: the second save sorts before the first.
    let idx = |name: &str| {
        rows.iter()
            .position(|r| r["name"] == name)
            .expect("row must exist")
    };
    assert!(
        idx("Needle Haystack") < idx("Example Login"),
        "sort must be newest-first"
    );

    // ---- query filter: name hit, username hit, no hit ----
    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_items", serde_json::json!({ "query": "needle" })),
    )
    .await
    .unwrap();
    let payload = resp.payload.unwrap();
    assert_eq!(payload["total"], 1);
    assert_eq!(payload["items"][0]["name"], "Needle Haystack");

    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "list_items",
            serde_json::json!({ "query": "bob@example.com" }),
        ),
    )
    .await
    .unwrap();
    assert_eq!(resp.payload.unwrap()["total"], 1);

    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_items", serde_json::json!({ "query": "zzz-nothing" })),
    )
    .await
    .unwrap();
    let payload = resp.payload.unwrap();
    assert_eq!(payload["total"], 0);
    assert!(payload["items"].as_array().unwrap().is_empty());

    // ---- identity scoping: a second identity's items stay invisible ----
    let (service, _) = open_unlocked_service(&db_path).await.unwrap();
    let identity_b = service
        .create_identity("Second Identity".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    drop(service);
    let db = open_db(&db_path).await.unwrap();
    sqlx::query("UPDATE workspaces SET active_identity_id = ?")
        .bind(identity_b.id.to_string())
        .execute(db.pool())
        .await
        .unwrap();
    drop(db);
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "save_credential",
            serde_json::json!({
                "origin": "https://other.org",
                "password": "s3cret-b",
                "name_hint": "Other Identity Item",
                "user_gesture": true
            }),
        ),
    )
    .await
    .unwrap();
    assert!(
        resp.ok,
        "identity-B seed save must succeed: {:?}",
        resp.error
    );

    // Back on identity A: identity B's item must not appear.
    let db = open_db(&db_path).await.unwrap();
    sqlx::query("UPDATE workspaces SET active_identity_id = ?")
        .bind(identity_id.to_string())
        .execute(db.pool())
        .await
        .unwrap();
    drop(db);
    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_items", serde_json::json!({})),
    )
    .await
    .unwrap();
    let rows = resp.payload.unwrap()["items"].as_array().unwrap().clone();
    assert!(
        !rows.iter().any(|r| r["name"] == "Other Identity Item"),
        "foreign-identity item leaked into the list: {rows:?}"
    );
    assert!(rows.iter().any(|r| r["name"] == "Example Login"));

    // ---- locked vault (no PERSONA_MASTER_PASSWORD) ----
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
    let err = handle_request(
        &db_path,
        &state_dir,
        request("list_items", serde_json::json!({})),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().starts_with("locked"), "got: {err}");

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
}

/// Real vault tags ride the local rows (EXT-1P-059): a tagged item
/// carries its tags, a tag-less row omits the field entirely (additive v11
/// field — the original wire shape for untouched rows), and tags combine
/// with the `query` filter without interfering with it.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn list_items_rows_carry_real_tags() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;

    let (service, _) = open_unlocked_service(&db_path).await.unwrap();
    let mut tagged = service
        .create_credential(
            identity_id,
            "Tagged Login".to_string(),
            CredentialType::Password,
            persona_core::models::SecurityLevel::High,
            &password_data(),
        )
        .await
        .unwrap();
    tagged.tags = vec!["work".to_string(), "sre".to_string()];
    service.update_credential(&tagged).await.unwrap();
    service
        .create_credential(
            identity_id,
            "Plain Login".to_string(),
            CredentialType::Password,
            persona_core::models::SecurityLevel::High,
            &password_data(),
        )
        .await
        .unwrap();
    drop(service);

    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_items", serde_json::json!({})),
    )
    .await
    .unwrap();
    let rows = resp.payload.unwrap()["items"].as_array().unwrap().clone();
    let tagged_row = rows
        .iter()
        .find(|r| r["name"] == "Tagged Login")
        .expect("tagged row present");
    assert_eq!(
        tagged_row["tags"],
        serde_json::json!(["work", "sre"]),
        "real vault tags must ride the row"
    );
    let plain_row = rows
        .iter()
        .find(|r| r["name"] == "Plain Login")
        .expect("tag-less row present");
    assert!(
        plain_row.get("tags").is_none(),
        "tag-less rows keep the original wire shape (field omitted): {plain_row}"
    );

    // Tags and the text query are independent axes: the query still matches
    // the tagged row by name, and a query that misses it excludes the row
    // regardless of its tags.
    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_items", serde_json::json!({ "query": "tagged" })),
    )
    .await
    .unwrap();
    let payload = resp.payload.unwrap();
    assert_eq!(payload["total"], 1);
    assert_eq!(payload["items"][0]["name"], "Tagged Login");
    assert_eq!(
        payload["items"][0]["tags"],
        serde_json::json!(["work", "sre"])
    );

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
}

/// The 500-row defensive cap: with more rows than the cap the reply stops
/// at 500, reports the real total and flags truncation; a `query` that
/// narrows below the cap returns everything it matches.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn list_items_truncation_cap() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;

    // Bulk-seed through the service directly — one unlock instead of 501.
    let (service, _) = open_unlocked_service(&db_path).await.unwrap();
    for i in 0..501 {
        service
            .create_credential(
                identity_id,
                format!("item-{i:04}"),
                CredentialType::Password,
                persona_core::models::SecurityLevel::High,
                &password_data(),
            )
            .await
            .unwrap();
    }
    drop(service);

    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_items", serde_json::json!({})),
    )
    .await
    .unwrap();
    let payload = resp.payload.unwrap();
    let total = payload["total"].as_u64().unwrap();
    assert!(total >= 501, "all rows must count toward total: {total}");
    assert_eq!(payload["truncated"], serde_json::json!(true));
    assert_eq!(payload["items"].as_array().unwrap().len(), 500);

    // A narrow query below the cap is not truncated.
    let resp = handle_request(
        &db_path,
        &state_dir,
        request("list_items", serde_json::json!({ "query": "item-0500" })),
    )
    .await
    .unwrap();
    let payload = resp.payload.unwrap();
    assert_eq!(payload["total"], 1);
    assert_eq!(payload["truncated"], serde_json::json!(false));

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
}
