use super::*;

use persona_core::models::change_history::EntityType;

/// update_item (EXT-1P-051): metadata blocks ride update_credential, the
/// data block rides update_credential_data. The response lists what was
/// applied; the detail face reflects the new metadata; the payload really
/// changed under the item key; and both writes land in the item history
/// (core records it — that is the 1Password item-history parity for free).
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_update_item_metadata_and_data() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let item_id = seed_password_credential(
        &db_path,
        identity_id,
        "Old title",
        Some("https://github.com/login"),
        Some("octo@example.com"),
        "old-pw",
    )
    .await;

    // ---- history baseline before the edit ----
    let db = open_db(&db_path).await.unwrap();
    let mut service = crate::commands::service::new_service(db.clone())
        .await
        .unwrap();
    assert_eq!(
        service.authenticate_user(PASSWORD).await.unwrap(),
        persona_core::auth::authentication::AuthResult::Success
    );
    let history_before = service
        .get_entity_history(EntityType::Credential, &item_id)
        .await
        .unwrap();

    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "update_item",
            serde_json::json!({
                "item_id": item_id.to_string(),
                "user_gesture": true,
                "title": "New title",
                "username": "typed@example.com",
                "url": "https://gitlab.com/login",
                "tags": ["work", "ci"],
                "data": { "Password": { "password": "new-pw", "email": "typed@example.com", "security_questions": [] } }
            }),
        ),
    )
    .await
    .expect("update_item must succeed for a seeded item");
    assert!(resp.ok, "update_item must succeed: {:?}", resp.error);
    let payload = resp.payload.expect("payload present");
    assert_eq!(
        payload["updated"],
        serde_json::json!(["title", "username", "url", "tags", "data"])
    );

    // ---- detail face reflects the metadata edit ----
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_item_detail",
            serde_json::json!({ "item_id": item_id.to_string() }),
        ),
    )
    .await
    .unwrap();
    let detail = resp.payload.expect("payload present");
    assert_eq!(detail["name"], "New title");
    assert_eq!(detail["username"], "typed@example.com");
    assert_eq!(detail["url"], "https://gitlab.com/login");

    // ---- the payload really changed (and kept the sibling fields) ----
    let data = service
        .get_credential_data(&item_id)
        .await
        .unwrap()
        .expect("data present");
    match data {
        CredentialData::Password(p) => {
            assert_eq!(p.password, "new-pw");
            assert_eq!(p.email, Some("typed@example.com".to_string()));
        }
        other => panic!("unexpected data kind: {other:?}"),
    }
    let cred = service.get_credential(&item_id).await.unwrap().unwrap();
    assert_eq!(cred.tags, vec!["work".to_string(), "ci".to_string()]);

    // ---- both writes are in the item history ----
    let history_after = service
        .get_entity_history(EntityType::Credential, &item_id)
        .await
        .unwrap();
    assert!(
        history_after.len() >= history_before.len() + 2,
        "metadata + data edits must each record history: {} -> {}",
        history_before.len(),
        history_after.len()
    );

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

/// update_item rejections: silence (no gesture) never writes; a no-op
/// payload, an empty title, a bad uuid and a kind-mismatched data block
/// all refuse; a present-and-blank username clears the field.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_update_item_gates_and_rejections() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_GESTURE", "1");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let item_id = seed_password_credential(
        &db_path,
        identity_id,
        "Old title",
        Some("https://github.com/login"),
        Some("octo@example.com"),
        "pw",
    )
    .await;
    let key_id = seed_rich_api_key_credential(&db_path, identity_id, "CI deploy key", false).await;

    // ---- no gesture -> refused outright ----
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "update_item",
            serde_json::json!({ "item_id": item_id.to_string(), "title": "Silent edit" }),
        ),
    )
    .await
    .expect_err("silent edit must fail");
    assert!(
        err.to_string().contains("user_gesture_required"),
        "got: {err}"
    );

    // ---- nothing to update ----
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "update_item",
            serde_json::json!({ "item_id": item_id.to_string(), "user_gesture": true }),
        ),
    )
    .await
    .expect_err("empty edit must fail");
    assert!(err.to_string().contains("nothing to update"), "got: {err}");

    // ---- empty title ----
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "update_item",
            serde_json::json!({ "item_id": item_id.to_string(), "user_gesture": true, "title": "   " }),
        ),
    )
    .await
    .expect_err("blank title must fail");
    assert!(
        err.to_string().contains("title must not be empty"),
        "got: {err}"
    );

    // ---- bad uuid ----
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "update_item",
            serde_json::json!({ "item_id": "not-a-uuid", "user_gesture": true, "title": "X" }),
        ),
    )
    .await
    .expect_err("bad uuid must fail");
    assert!(err.to_string().contains("invalid_payload"), "got: {err}");

    // ---- kind mismatch: ssh payload onto an api-key item ----
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "update_item",
            serde_json::json!({
                "item_id": key_id.to_string(),
                "user_gesture": true,
                "data": { "SshKey": { "private_key": "priv", "public_key": "pub", "key_type": "ed25519", "passphrase": null } }
            }),
        ),
    )
    .await
    .expect_err("kind-mismatched data must fail");
    assert!(
        err.to_string().contains("unsupported_credential_type"),
        "got: {err}"
    );

    // ---- present-and-blank username clears the field ----
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "update_item",
            serde_json::json!({
                "item_id": item_id.to_string(),
                "user_gesture": true,
                "username": "  ",
                "data": { "Password": { "password": "pw2", "email": null, "security_questions": [] } }
            }),
        ),
    )
    .await
    .unwrap();
    assert!(resp.ok, "clearing edit must succeed: {:?}", resp.error);
    let payload = resp.payload.expect("payload present");
    assert_eq!(payload["updated"], serde_json::json!(["username", "data"]));
    let db = open_db(&db_path).await.unwrap();
    let mut service = crate::commands::service::new_service(db).await.unwrap();
    assert_eq!(
        service.authenticate_user(PASSWORD).await.unwrap(),
        persona_core::auth::authentication::AuthResult::Success
    );
    let cred = service.get_credential(&item_id).await.unwrap().unwrap();
    assert_eq!(cred.username, None, "blank username must clear the field");
    let data = service
        .get_credential_data(&item_id)
        .await
        .unwrap()
        .expect("data present");
    match data {
        CredentialData::Password(p) => assert_eq!(p.password, "pw2"),
        other => panic!("unexpected data kind: {other:?}"),
    }

    // ---- the untouched api-key item still carries its original data ----
    let data = service
        .get_credential_data(&key_id)
        .await
        .unwrap()
        .expect("data present");
    match data {
        CredentialData::ApiKey(k) => assert_eq!(k.api_key, "ak_live_9f8e7d6c"),
        other => panic!("unexpected data kind: {other:?}"),
    }

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_GESTURE");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

/// update_item password merge (EXT-1P-051): the `password` block changes
/// only the password — the payload's sibling fields survive untouched,
/// same semantics as the save_credential update branch. A password on a
/// non-Password item refuses.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_update_item_password_merge_preserves_siblings() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let item_id = seed_password_credential(
        &db_path,
        identity_id,
        "Merge target",
        Some("https://github.com/login"),
        Some("octo@example.com"),
        "before-pw",
    )
    .await;
    let key_id = seed_rich_api_key_credential(&db_path, identity_id, "CI deploy key", false).await;

    // Give the payload a non-empty sibling to prove the merge keeps it.
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "update_item",
            serde_json::json!({
                "item_id": item_id.to_string(),
                "user_gesture": true,
                "data": { "Password": { "password": "seed-pw", "email": "kept@example.com", "security_questions": [{ "question": "sq1", "answer": "a1" }] } }
            }),
        ),
    )
    .await
    .unwrap();
    assert!(resp.ok, "seed replace must succeed: {:?}", resp.error);

    // ---- password-only merge ----
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "update_item",
            serde_json::json!({
                "item_id": item_id.to_string(),
                "user_gesture": true,
                "password": "rotated-pw"
            }),
        ),
    )
    .await
    .expect("password merge must succeed");
    assert!(resp.ok, "password merge must succeed: {:?}", resp.error);
    let payload = resp.payload.expect("payload present");
    assert_eq!(payload["updated"], serde_json::json!(["password"]));

    let db = open_db(&db_path).await.unwrap();
    let mut service = crate::commands::service::new_service(db).await.unwrap();
    assert_eq!(
        service.authenticate_user(PASSWORD).await.unwrap(),
        persona_core::auth::authentication::AuthResult::Success
    );
    let data = service
        .get_credential_data(&item_id)
        .await
        .unwrap()
        .expect("data present");
    match data {
        CredentialData::Password(p) => {
            assert_eq!(p.password, "rotated-pw");
            assert_eq!(p.email, Some("kept@example.com".to_string()));
            assert_eq!(p.security_questions.len(), 1);
            assert_eq!(p.security_questions[0].question, "sq1");
            assert_eq!(p.security_questions[0].answer, "a1");
        }
        other => panic!("unexpected data kind: {other:?}"),
    }

    // ---- password on a non-Password item refuses ----
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "update_item",
            serde_json::json!({
                "item_id": key_id.to_string(),
                "user_gesture": true,
                "password": "nope"
            }),
        ),
    )
    .await
    .expect_err("password on a non-password item must fail");
    assert!(
        err.to_string().contains("unsupported_credential_type"),
        "got: {err}"
    );

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

/// A rejected block must never leave an earlier block applied: validation
/// of every block happens before the first write, so a mixed request with
/// one invalid block leaves no history and no changed field behind.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_update_item_rejects_before_any_write() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_GESTURE", "1");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let item_id = seed_password_credential(
        &db_path,
        identity_id,
        "Old title",
        Some("https://github.com/login"),
        Some("octo@example.com"),
        "pw",
    )
    .await;

    let db = open_db(&db_path).await.unwrap();
    let mut service = crate::commands::service::new_service(db).await.unwrap();
    assert_eq!(
        service.authenticate_user(PASSWORD).await.unwrap(),
        persona_core::auth::authentication::AuthResult::Success
    );
    let before = service
        .get_entity_history(EntityType::Credential, &item_id)
        .await
        .unwrap()
        .len();

    // ---- valid metadata + kind-mismatched data: rejected whole ----
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "update_item",
            serde_json::json!({
                "item_id": item_id.to_string(),
                "user_gesture": true,
                "title": "Half-written title",
                "data": { "SshKey": { "private_key": "priv", "public_key": "pub", "key_type": "ed25519", "passphrase": null } }
            }),
        ),
    )
    .await
    .expect_err("mixed valid+invalid blocks must fail");
    assert!(
        err.to_string().contains("unsupported_credential_type"),
        "got: {err}"
    );
    let cred = service.get_credential(&item_id).await.unwrap().unwrap();
    assert_eq!(
        cred.name, "Old title",
        "metadata must not be applied when a later block is rejected"
    );
    let after = service
        .get_entity_history(EntityType::Credential, &item_id)
        .await
        .unwrap()
        .len();
    assert_eq!(after, before, "rejected edit must not record history");

    // ---- non-http(s) url refused at the payload gate ----
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "update_item",
            serde_json::json!({
                "item_id": item_id.to_string(),
                "user_gesture": true,
                "url": "javascript:alert(1)"
            }),
        ),
    )
    .await
    .expect_err("non-web url must fail");
    assert!(
        err.to_string().contains("url must be an http(s)"),
        "got: {err}"
    );
    let cred = service.get_credential(&item_id).await.unwrap().unwrap();
    assert_eq!(
        cred.url.as_deref(),
        Some("https://github.com/login"),
        "stored url must survive a rejected url block"
    );

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

/// Card edit (EXT-1P-052, parity 5.4 card slice): the popup never holds the
/// CVV (detail/copy doctrine), so a data block with a blank cvv keeps the
/// stored one while every other field replaces; a typed cvv replaces it.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_update_item_card_blank_cvv_keeps_stored() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let item_id = seed_bank_card_credential(&db_path, identity_id, "Travel card", "321").await;

    let db = open_db(&db_path).await.unwrap();
    let mut service = crate::commands::service::new_service(db).await.unwrap();
    assert_eq!(
        service.authenticate_user(PASSWORD).await.unwrap(),
        persona_core::auth::authentication::AuthResult::Success
    );

    // ---- blank cvv: keep the stored one, replace the rest ----
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "update_item",
            serde_json::json!({
                "item_id": item_id.to_string(),
                "user_gesture": true,
                "data": {
                    "BankCard": {
                        "card_number": "4242 4242 4242 4242",
                        "cardholder_name": "CUI HAIRU",
                        "expiry_date": "11/30",
                        "cvv": "",
                        "bank_name": "Other Bank",
                        "card_type": "mastercard"
                    }
                }
            }),
        ),
    )
    .await
    .expect("card data update must succeed");
    assert!(resp.ok, "blank-cvv update: {:?}", resp.error);
    let applied = resp.payload.expect("payload")["updated"]
        .as_array()
        .expect("updated array")
        .clone();
    assert_eq!(applied, vec![serde_json::json!("data")]);

    match service.get_credential_data(&item_id).await.unwrap() {
        Some(persona_core::models::credential::CredentialData::BankCard(c)) => {
            assert_eq!(c.cvv, "321", "blank cvv must keep the stored value");
            assert_eq!(c.card_number, "4242 4242 4242 4242");
            assert_eq!(c.bank_name, "Other Bank");
        }
        other => panic!("expected BankCard payload, got: {other:?}"),
    }

    // ---- typed cvv replaces ----
    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "update_item",
            serde_json::json!({
                "item_id": item_id.to_string(),
                "user_gesture": true,
                "data": {
                    "BankCard": {
                        "card_number": "4242 4242 4242 4242",
                        "cardholder_name": "CUI HAIRU",
                        "expiry_date": "11/30",
                        "cvv": "999",
                        "bank_name": "Other Bank",
                        "card_type": "mastercard"
                    }
                }
            }),
        ),
    )
    .await
    .expect("typed-cvv update must succeed");
    assert!(resp.ok, "typed-cvv update: {:?}", resp.error);
    match service.get_credential_data(&item_id).await.unwrap() {
        Some(persona_core::models::credential::CredentialData::BankCard(c)) => {
            assert_eq!(c.cvv, "999");
        }
        other => panic!("expected BankCard payload, got: {other:?}"),
    }

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

/// SSH edit (EXT-1P-052, 049 doctrine): the popup edits public material
/// only — a data block with a blank private_key and absent passphrase
/// keeps both stored values; the key_type/public_key replace.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_update_item_ssh_public_edit_keeps_private() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let item_id = seed_ssh_key_credential(&db_path, identity_id, "Build server").await;

    let db = open_db(&db_path).await.unwrap();
    let mut service = crate::commands::service::new_service(db).await.unwrap();
    assert_eq!(
        service.authenticate_user(PASSWORD).await.unwrap(),
        persona_core::auth::authentication::AuthResult::Success
    );

    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "update_item",
            serde_json::json!({
                "item_id": item_id.to_string(),
                "user_gesture": true,
                "data": {
                    "SshKey": {
                        "private_key": "",
                        "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAInew public blob",
                        "key_type": "ed25519",
                        "passphrase": null
                    }
                }
            }),
        ),
    )
    .await
    .expect("ssh public edit must succeed");
    assert!(resp.ok, "ssh edit: {:?}", resp.error);

    match service.get_credential_data(&item_id).await.unwrap() {
        Some(persona_core::models::credential::CredentialData::SshKey(k)) => {
            assert!(
                k.private_key.contains("secret material"),
                "blank private_key must keep the stored material, got: {}",
                k.private_key
            );
            assert_eq!(k.passphrase.as_deref(), Some("vault-pass"));
            assert_eq!(
                k.public_key,
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAInew public blob"
            );
        }
        other => panic!("expected SshKey payload, got: {other:?}"),
    }

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}
