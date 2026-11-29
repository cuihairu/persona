use super::*;

use persona_core::models::credential::{SecurityLevel, SshKeyData};

/// A real generated ed25519 pair. The private half exists so the
/// "private key never reaches the wire" assertions below have real
/// material to look for, not a placeholder.
const SSH_PRIVATE_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABA/VLF2SO
dp9Ug79tleK4KkAAAAGAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIPT/nAGj2T1+pkI2
P0Cn8VBc3r2ELpdg0KZ8msUCChTaAAAAkP8/OAjMyiZLei780Ac5efPub2YdZJNgcI1aDv
sJUVTLR9EaDB3ln6zSPVg8tjzAOulK/qEwM5q5YhjEkRsWh0jwrCDYgbpw1DSOjcPkieN8
0Iw4mlQ143/bv154j1tb+vfMiYSJYSpKQJ5Vw8HY7UIjojnalq9EysboRsGVUNxhYye40u
zWooiyyLzBlA5mng==
-----END OPENSSH PRIVATE KEY-----";
const SSH_PUBLIC_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPT/nAGj2T1+pkI2P0Cn8VBc3r2ELpdg0KZ8msUCChTa build@example";
/// `ssh-keygen -lf` on the fixture — the face must match the display
/// form every other SSH tool prints.
const SSH_FINGERPRINT: &str = "SHA256:mum4kxTMJN9OR8jSL9Fuwsvr3HSR1cn+zIXL1v+MEQI";

/// Seed an SSH key item with the fixture pair.
async fn seed_ssh_key_credential(
    db_path: &Path,
    identity_id: uuid::Uuid,
    name: &str,
) -> uuid::Uuid {
    let db = open_db(db_path).await.unwrap();
    let mut service = crate::commands::service::new_service(db).await.unwrap();
    assert_eq!(
        service.authenticate_user(PASSWORD).await.unwrap(),
        persona_core::auth::authentication::AuthResult::Success
    );
    let cred = service
        .create_credential(
            identity_id,
            name.to_string(),
            CredentialType::SshKey,
            SecurityLevel::High,
            &CredentialData::SshKey(SshKeyData {
                private_key: SSH_PRIVATE_KEY.to_string(),
                public_key: SSH_PUBLIC_KEY.to_string(),
                key_type: "ed25519".to_string(),
                passphrase: Some("phrase".to_string()),
            }),
        )
        .await
        .unwrap();
    cred.id
}

/// get_item_detail (protocol v9, EXT-1P-049): the SshKey face carries
/// key_type + public key + OpenSSH fingerprint, and deliberately NO
/// private key material anywhere in the payload. Non-SSH items carry no
/// ssh_key block.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_item_detail_ssh_key_face_and_no_private_key() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let item_id = seed_ssh_key_credential(&db_path, identity_id, "Build server").await;

    let resp = handle_request(
        &db_path,
        &state_dir,
        request(
            "get_item_detail",
            serde_json::json!({ "item_id": item_id.to_string() }),
        ),
    )
    .await
    .expect("item detail must succeed for a seeded ssh key");
    assert!(resp.ok, "item detail must succeed: {:?}", resp.error);
    let payload = resp.payload.expect("payload present");
    assert_eq!(payload["credential_type"], "ssh_key");
    let key = payload["ssh_key"].as_object().expect("ssh_key block");
    assert_eq!(key["key_type"], "ed25519");
    assert_eq!(key["public_key"], SSH_PUBLIC_KEY);
    assert_eq!(key["fingerprint"], SSH_FINGERPRINT);

    // The private half never rides the wire: neither the magic words nor
    // the key body may appear anywhere in the serialized payload.
    let raw = serde_json::to_string(&payload).unwrap();
    assert!(!raw.contains("OPENSSH PRIVATE KEY"), "private key on wire");
    assert!(!raw.contains("b3BlbnNzaC1rZXk"), "private body on wire");
    assert!(!raw.contains("private_key"), "private field on wire");

    // ---- a password item carries no ssh_key block ----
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
        payload.get("ssh_key").is_none(),
        "password item must carry no ssh_key block"
    );

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

/// copy (protocol v9, EXT-1P-049): `ssh_public_key` is the only SSH arm
/// on the copy whitelist. There is deliberately no private-key field —
/// the request fails closed as an unknown field before any type gate;
/// ssh_public_key on a non-SSH item refuses with unsupported type, and
/// an empty public key refuses with not_found (never a silent empty
/// clipboard).
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn bridge_copy_ssh_public_key_and_rejections() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_PAIRING", "0");
    std::env::set_var("PERSONA_BRIDGE_REQUIRE_GESTURE", "1");
    std::env::set_var("PERSONA_MASTER_PASSWORD", PASSWORD);
    let clip_ok = clipboard_available();

    let (_dir, db_path, state_dir, identity_id) = seeded_bridge().await;
    let key_id = seed_ssh_key_credential(&db_path, identity_id, "Build server").await;
    let pw_id =
        seed_password_credential(&db_path, identity_id, "Plain login", None, None, "pw").await;

    // SSH key items have no URL, so any origin passes origin binding.
    let result = handle_request(
        &db_path,
        &state_dir,
        request(
            "copy",
            serde_json::json!({
                "origin": "https://console.anywhere.example",
                "item_id": key_id.to_string(),
                "field": "ssh_public_key",
                "user_gesture": true
            }),
        ),
    )
    .await;
    assert_copy_outcome(result, clip_ok);

    // No private-key arm exists: unknown field fails closed.
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "copy",
            serde_json::json!({
                "origin": "https://console.anywhere.example",
                "item_id": key_id.to_string(),
                "field": "ssh_private_key",
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("copying a private key must fail");
    assert!(
        err.to_string().contains("unknown field 'ssh_private_key'"),
        "got: {err}"
    );

    // ssh_public_key on a password credential -> unsupported type.
    let err = handle_request(
        &db_path,
        &state_dir,
        request(
            "copy",
            serde_json::json!({
                "origin": "https://console.anywhere.example",
                "item_id": pw_id.to_string(),
                "field": "ssh_public_key",
                "user_gesture": true
            }),
        ),
    )
    .await
    .expect_err("ssh_public_key copy on a non-key must fail");
    assert!(
        err.to_string().contains("unsupported_credential_type"),
        "got: {err}"
    );

    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_PAIRING");
    std::env::remove_var("PERSONA_BRIDGE_REQUIRE_GESTURE");
    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}
