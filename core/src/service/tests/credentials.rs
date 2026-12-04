use super::*;

#[tokio::test]
async fn custom_fields_set_read_roundtrip_seals_values() {
    let (_db, service) = unlocked_service().await;
    let identity = service
        .create_identity("CF Identity".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = seed_credential(
        &service,
        identity.id,
        "WithFields",
        CredentialType::Password,
    )
    .await;

    let fields = vec![
        crate::custom_fields::new_custom_field(
            "Server",
            "db.internal:5432",
            crate::models::credential::CustomFieldType::Text,
        ),
        crate::custom_fields::new_custom_field(
            "Recovery code",
            "abcd-efgh",
            crate::models::credential::CustomFieldType::Concealed,
        ),
    ];
    service
        .set_custom_fields(&cred.id, fields.clone())
        .await
        .unwrap();

    let read_back = service.custom_fields(&cred.id).await.unwrap();
    assert_eq!(read_back, fields);

    // The stored form is ciphertext: the metadata blob holds no plaintext label or value
    let stored = service.get_credential(&cred.id).await.unwrap().unwrap();
    let blob = stored
        .metadata
        .get(crate::custom_fields::CUSTOM_FIELDS_METADATA_KEY)
        .unwrap();
    assert!(!blob.contains("Recovery code"));
    assert!(!blob.contains("abcd-efgh"));
}

#[tokio::test]
async fn custom_fields_empty_list_removes_blob() {
    let (_db, service) = unlocked_service().await;
    let identity = service
        .create_identity("CF Identity".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = seed_credential(&service, identity.id, "CF", CredentialType::Password).await;

    let fields = vec![crate::custom_fields::new_custom_field(
        "K",
        "V",
        crate::models::credential::CustomFieldType::Text,
    )];
    service.set_custom_fields(&cred.id, fields).await.unwrap();
    service
        .set_custom_fields(&cred.id, Vec::new())
        .await
        .unwrap();

    assert!(service.custom_fields(&cred.id).await.unwrap().is_empty());
    let stored = service.get_credential(&cred.id).await.unwrap().unwrap();
    assert!(!stored
        .metadata
        .contains_key(crate::custom_fields::CUSTOM_FIELDS_METADATA_KEY));
}

#[tokio::test]
async fn custom_fields_locked_vault_fails_closed() {
    let (_db, mut service) = unlocked_service().await;
    let identity = service
        .create_identity("CF Identity".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = seed_credential(&service, identity.id, "CF", CredentialType::Password).await;
    let fields = vec![crate::custom_fields::new_custom_field(
        "K",
        "V",
        crate::models::credential::CustomFieldType::Text,
    )];
    service.set_custom_fields(&cred.id, fields).await.unwrap();

    service.lock().await;
    assert!(service.custom_fields(&cred.id).await.is_err());
    assert!(service
        .set_custom_fields(&cred.id, Vec::new())
        .await
        .is_err());
}

#[tokio::test]
async fn custom_fields_duplicate_ids_rejected() {
    let (_db, service) = unlocked_service().await;
    let identity = service
        .create_identity("CF Identity".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = seed_credential(&service, identity.id, "CF", CredentialType::Password).await;

    let mut a = crate::custom_fields::new_custom_field(
        "K",
        "V",
        crate::models::credential::CustomFieldType::Text,
    );
    let b = a.clone();
    a.label = "K2".to_string();
    assert!(service
        .set_custom_fields(&cred.id, vec![a, b])
        .await
        .is_err());
}

#[tokio::test]
async fn credential_history_records_created_updated_deleted() {
    let (_db, service) = unlocked_service().await;
    let identity = service
        .create_identity("History Identity".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let mut cred = seed_credential(&service, identity.id, "Gmail", CredentialType::Password).await;

    // Create -> created row v1 (new state present, no previous state)
    let history = service
        .get_entity_history(EntityType::Credential, &cred.id)
        .await
        .unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].change_type, ChangeType::Created);
    assert_eq!(history[0].version, 1);
    assert!(history[0].new_state.is_some());
    assert!(history[0].previous_state.is_none());

    // Metadata change -> updated row v2, with field-level diffs for username and url
    cred.username = Some("alice".to_string());
    cred.url = Some("https://mail.example.com".to_string());
    service.update_credential(&cred).await.unwrap();

    let history = service
        .get_entity_history(EntityType::Credential, &cred.id)
        .await
        .unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].change_type, ChangeType::Updated);
    assert_eq!(history[0].version, 2);
    assert_eq!(history[0].changes_summary.len(), 2);
    let username_change = history[0].changes_summary.get("username").unwrap();
    assert_eq!(username_change.old_value, "");
    assert_eq!(username_change.new_value, "alice");

    // A repeat update with no real change -> no new history row
    service.update_credential(&cred).await.unwrap();
    let history = service
        .get_entity_history(EntityType::Credential, &cred.id)
        .await
        .unwrap();
    assert_eq!(history.len(), 2, "no-op update must not add history");

    // Ciphertext change (password rotation) -> only a placeholder diff; content never reaches history
    cred.encrypted_data = vec![9u8; 8];
    service.update_credential(&cred).await.unwrap();
    let history = service
        .get_entity_history(EntityType::Credential, &cred.id)
        .await
        .unwrap();
    assert_eq!(history.len(), 3);
    let enc_change = history[0].changes_summary.get("encrypted_data").unwrap();
    assert_eq!(enc_change.old_value, "<encrypted>");
    assert_eq!(enc_change.new_value, "<encrypted>");
    let states = serde_json::to_string(&history[0].new_state).unwrap();
    assert!(!states.contains("encrypted_data"));

    // Delete -> deleted row v4 (the credential row is gone, the history stays)
    service.delete_credential(&cred.id).await.unwrap();
    let history = service
        .get_entity_history(EntityType::Credential, &cred.id)
        .await
        .unwrap();
    assert_eq!(history.len(), 4);
    assert_eq!(history[0].change_type, ChangeType::Deleted);
    assert_eq!(history[0].version, 4);
}

#[tokio::test]
async fn restore_credential_version_reverts_metadata_and_keeps_secrets() {
    let (_db, service) = unlocked_service().await;
    let identity = service
        .create_identity("Restore Identity".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let mut cred = seed_credential(&service, identity.id, "Gmail", CredentialType::Password).await;
    let original_ciphertext = cred.encrypted_data.clone();

    // v2：username/url
    cred.username = Some("alice".to_string());
    cred.url = Some("https://mail.example.com".to_string());
    service.update_credential(&cred).await.unwrap();

    // v3：rename
    cred.name = "Gmail Work".to_string();
    service.update_credential(&cred).await.unwrap();

    // Restore to v1 (creation state): metadata rolls back, ciphertext stays as-is
    let restored = service
        .restore_credential_version(&cred.id, 1)
        .await
        .unwrap();
    assert_eq!(restored.name, "Gmail");
    assert_eq!(restored.username, None);
    assert_eq!(restored.url, None);
    assert_eq!(restored.tags, Vec::<String>::new());
    assert!(!restored.is_favorite);
    assert!(restored.is_active);
    assert_eq!(
        restored.encrypted_data, original_ciphertext,
        "metadata restore must never touch the secret payload"
    );

    // History gains a restored row, with the reason naming the target version
    let history = service
        .get_entity_history(EntityType::Credential, &cred.id)
        .await
        .unwrap();
    assert_eq!(history.len(), 4);
    assert_eq!(history[0].change_type, ChangeType::Restored);
    assert_eq!(history[0].version, 4);
    assert_eq!(history[0].reason.as_deref(), Some("restore to version 1"));
    let name_change = history[0].changes_summary.get("name").unwrap();
    assert_eq!(name_change.old_value, "Gmail Work");
    assert_eq!(name_change.new_value, "Gmail");
    let username_change = history[0].changes_summary.get("username").unwrap();
    assert_eq!(username_change.old_value, "alice");
    assert_eq!(username_change.new_value, "");

    // An intermediate version is also restorable: back to v2 (username=alice, name=Gmail)
    let restored = service
        .restore_credential_version(&cred.id, 2)
        .await
        .unwrap();
    assert_eq!(restored.name, "Gmail");
    assert_eq!(restored.username.as_deref(), Some("alice"));
    assert_eq!(restored.url.as_deref(), Some("https://mail.example.com"));

    // Restoring to the current state = no real change -> no noisy history row
    let history = service
        .get_entity_history(EntityType::Credential, &cred.id)
        .await
        .unwrap();
    assert_eq!(history.len(), 5);
    service
        .restore_credential_version(&cred.id, 2)
        .await
        .unwrap();
    let history = service
        .get_entity_history(EntityType::Credential, &cred.id)
        .await
        .unwrap();
    assert_eq!(history.len(), 5, "no-op restore must not add history");
}

#[tokio::test]
async fn restore_credential_version_rejects_bad_targets() {
    let (_db, service) = unlocked_service().await;
    let identity = service
        .create_identity("Restore Errors".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = seed_credential(&service, identity.id, "Temp", CredentialType::Password).await;

    let err = service
        .restore_credential_version(&cred.id, 99)
        .await
        .expect_err("unknown version must fail");
    assert!(err.to_string().contains("no history version 99"));

    let missing = Uuid::new_v4();
    let err = service
        .restore_credential_version(&missing, 1)
        .await
        .expect_err("unknown credential must fail");
    assert!(err.to_string().contains("not found"));

    // A deleted item cannot be restored (the row is gone; history remains queryable but the secret envelope is not rebuilt)
    service.delete_credential(&cred.id).await.unwrap();
    let err = service
        .restore_credential_version(&cred.id, 1)
        .await
        .expect_err("deleted credential must not restore");
    assert!(err.to_string().contains("not found"));
}

/// Core invariant of editing a payload: wrapped_item_key bytes stay untouched, the new
/// payload is re-sealed with the same item key, attached attachments remain decryptable,
/// and item history records an Updated row.
#[tokio::test]
async fn update_credential_data_reuses_item_key_and_keeps_attachments() {
    let (db, mut service) = unlocked_service().await;

    let identity = service
        .create_identity("Edit Owner".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let credential = seed_credential(
        &service,
        identity.id,
        "edit target",
        CredentialType::Password,
    )
    .await;
    let wrapped_before = credential.wrapped_item_key.clone().unwrap();

    // Attach one encrypted attachment first (sealed with the current item key)
    let dir = tempfile::tempdir().unwrap();
    service
        .init_attachment_storage(dir.path(), db.clone())
        .await
        .unwrap();
    let file_path = dir.path().join("edit-attach.bin");
    std::fs::write(&file_path, b"attachment-before-edit").unwrap();
    let attachment_id = service
        .attach_file(credential.id, &file_path, true)
        .await
        .unwrap();

    // Edit the payload
    let edited = CredentialData::Password(PasswordCredentialData {
        password: "rotated-secret".to_string(),
        email: Some("edited@example.com".to_string()),
        security_questions: vec![],
    });
    let updated = service
        .update_credential_data(&credential.id, &edited)
        .await
        .unwrap();

    // wrapped key bytes unchanged (hard guarantee of the attachment invariant)
    assert_eq!(
        updated.wrapped_item_key.as_deref(),
        Some(&wrapped_before[..])
    );

    // The new payload reads back verbatim
    let data = service
        .get_credential_data(&credential.id)
        .await
        .unwrap()
        .unwrap();
    match data {
        CredentialData::Password(p) => {
            assert_eq!(p.password, "rotated-secret");
            assert_eq!(p.email.as_deref(), Some("edited@example.com"));
        }
        other => panic!("unexpected credential data: {other:?}"),
    }

    // The attachment is still decryptable (same item key)
    let plain = service
        .retrieve_attachment(&attachment_id, true)
        .await
        .unwrap();
    assert_eq!(plain, b"attachment-before-edit".to_vec());

    // item history records an Updated row (created + updated, at least two rows)
    let history = service
        .get_entity_history(EntityType::Credential, &credential.id)
        .await
        .unwrap();
    assert!(history.iter().any(|e| e.change_type == ChangeType::Updated));
}

/// Editing a legacy row (wrapped_item_key NULL) upgrades it to a per-item key:
/// after the upgrade the new ciphertext decrypts via the item key and the row gains a wrapped key.
#[tokio::test]
async fn update_credential_data_upgrades_legacy_row_to_item_key() {
    let (db, service) = unlocked_service().await;

    let identity = service
        .create_identity("Legacy Edit Owner".to_string(), IdentityType::Personal)
        .await
        .unwrap();

    // Build the legacy row by hand (same pattern as the attach upgrade test)
    let master = service.get_master_encryption_service().unwrap();
    let plaintext = CredentialData::Password(PasswordCredentialData {
        password: "legacy-pw".to_string(),
        email: None,
        security_questions: vec![],
    })
    .to_bytes()
    .unwrap();
    let sealed = master.encrypt(&plaintext).unwrap();
    let credential = Credential::new(
        identity.id,
        "legacy edit row".to_string(),
        CredentialType::Password,
        SecurityLevel::Medium,
        sealed,
        None,
    );
    let credentials = crate::storage::CredentialRepository::new(db.clone());
    credentials.create(&credential).await.unwrap();

    let edited = CredentialData::Password(PasswordCredentialData {
        password: "edited-pw".to_string(),
        email: None,
        security_questions: vec![],
    });
    let updated = service
        .update_credential_data(&credential.id, &edited)
        .await
        .unwrap();
    assert!(updated.wrapped_item_key.is_some());

    // The new ciphertext decrypts via the item key path (legacy branch no longer hit)
    let data = service
        .get_credential_data(&credential.id)
        .await
        .unwrap()
        .unwrap();
    match data {
        CredentialData::Password(p) => assert_eq!(p.password, "edited-pw"),
        other => panic!("unexpected credential data: {other:?}"),
    }
}

/// Editing a nonexistent credential returns InvalidInput (instead of silently succeeding).
#[tokio::test]
async fn update_credential_data_rejects_unknown_id() {
    let (_db, service) = unlocked_service().await;
    let err = service
        .update_credential_data(
            &Uuid::new_v4(),
            &CredentialData::Password(PasswordCredentialData {
                password: "x".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("not found"), "unexpected error: {err}");
}

/// Deleting a credential cascades to attachments: blob metadata disappears with the row, leaving no undecryptable orphans.
#[tokio::test]
async fn delete_credential_cascades_attachments() {
    let (db, mut service) = unlocked_service().await;

    let identity = service
        .create_identity("Cascade Attach".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let credential = seed_credential(
        &service,
        identity.id,
        "cascade attach",
        CredentialType::Password,
    )
    .await;

    let dir = tempfile::tempdir().unwrap();
    service
        .init_attachment_storage(dir.path(), db)
        .await
        .unwrap();

    let file_path = dir.path().join("cascade.bin");
    std::fs::write(&file_path, b"cascade-bytes").unwrap();
    let attachment_id = service
        .attach_file(credential.id, &file_path, true)
        .await
        .unwrap();
    assert_eq!(
        service.get_attachments(&credential.id).await.unwrap().len(),
        1
    );

    assert!(service.delete_credential(&credential.id).await.unwrap());

    assert!(service
        .get_attachments(&credential.id)
        .await
        .unwrap()
        .is_empty());
    assert!(service
        .retrieve_attachment(&attachment_id, true)
        .await
        .is_err());
}

/// Both branches of delete_credential: an existing credential returns true and writes a
/// CredentialDeleted audit; deleting again (now nonexistent) returns false without a duplicate audit.
#[tokio::test]
async fn delete_credential_true_then_false_with_audit() {
    let (_db, service) = unlocked_service().await;
    let identity = service
        .create_identity("Delete Audit".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = seed_credential(&service, identity.id, "Doomed", CredentialType::Password).await;

    assert!(service.delete_credential(&cred.id).await.unwrap());
    assert!(!service.delete_credential(&cred.id).await.unwrap());

    let logs = service
        .query_audit_logs(AuditLogQuery::default())
        .await
        .unwrap();
    let deleted = logs
        .iter()
        .filter(|l| l.action == AuditAction::CredentialDeleted)
        .collect::<Vec<_>>();
    assert_eq!(deleted.len(), 1, "audit written once, not for the miss");
    assert_eq!(
        deleted[0].resource_id.as_deref(),
        Some(cred.id.to_string()).as_deref()
    );
    assert!(deleted[0].success);
}

/// Sync capture seam: after attach(Some), credential writes hand a Put to the capture impl; after
/// attach(None) the write path silently skips. Capture failures or missing capture never block the
/// main operation — that is guaranteed by the type. What is verified here is the wiring between
/// attach and capture itself.
#[tokio::test]
async fn attach_sync_capture_feeds_credential_puts_only_while_attached() {
    use std::sync::Mutex;

    struct RecordingCapture(std::sync::Arc<Mutex<Vec<String>>>);

    #[async_trait::async_trait]
    impl crate::sync::capture::SyncCapture for RecordingCapture {
        async fn capture(
            &self,
            _item_id: Uuid,
            kind: crate::sync::oplog::ItemKind,
            op: crate::sync::oplog::OpType,
            _ciphertext: Option<Vec<u8>>,
            _item_key: Option<zeroize::Zeroizing<[u8; 32]>>,
        ) {
            self.0.lock().unwrap().push(format!("{kind:?}:{op:?}"));
        }
    }

    let (_db, service) = unlocked_service().await;
    let identity = service
        .create_identity("Capture Seam".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    service
        .attach_sync_capture(Some(Arc::new(RecordingCapture(log.clone()))))
        .await;

    seed_credential(&service, identity.id, "Synced", CredentialType::Password).await;
    assert_eq!(*log.lock().unwrap(), vec!["Credential:Put".to_string()]);

    service.attach_sync_capture(None).await;
    seed_credential(&service, identity.id, "Unsynced", CredentialType::Password).await;
    assert_eq!(
        *log.lock().unwrap(),
        vec!["Credential:Put".to_string()],
        "detached capture must not observe further writes"
    );
}

/// Whole-snapshot validation semantics of apply_meta_snapshot: a bad snapshot reports InvalidInput
/// field by field, and on failure no credential metadata field is applied (no half-updates).
#[test]
fn apply_meta_snapshot_validates_before_mutating() {
    let mut cred = Credential::new(
        Uuid::new_v4(),
        "Original".to_string(),
        CredentialType::Password,
        SecurityLevel::High,
        b"ciphertext".to_vec(),
        None,
    );

    fn apply(cred: &mut Credential, snapshot: &serde_json::Value) -> Result<()> {
        PersonaService::apply_meta_snapshot(cred, snapshot)
    }

    // not an object / missing name / missing tags / tags not an array of strings / missing boolean fields
    assert!(apply(&mut cred, &serde_json::json!("nope"))
        .unwrap_err()
        .to_string()
        .contains("not an object"));
    assert!(apply(&mut cred, &serde_json::json!({}))
        .unwrap_err()
        .to_string()
        .contains("missing field name"));
    assert!(apply(
        &mut cred,
        &serde_json::json!({
            "name": "Broken", "credential_type": "Password", "security_level": "High"
        })
    )
    .unwrap_err()
    .to_string()
    .contains("missing field tags"));
    assert!(apply(
        &mut cred,
        &serde_json::json!({
            "name": "Broken", "credential_type": "Password", "security_level": "High",
            "tags": [7]
        })
    )
    .unwrap_err()
    .to_string()
    .contains("tag is not a string"));
    assert!(apply(
        &mut cred,
        &serde_json::json!({
            "name": "Broken", "credential_type": "Password", "security_level": "High",
            "tags": []
        })
    )
    .unwrap_err()
    .to_string()
    .contains("missing field is_favorite"));
    assert!(apply(
        &mut cred,
        &serde_json::json!({
            "name": "Broken", "credential_type": "Password", "security_level": "High",
            "tags": [], "is_favorite": true
        })
    )
    .unwrap_err()
    .to_string()
    .contains("missing field is_active"));
    assert!(apply(
        &mut cred,
        &serde_json::json!({
            "name": "Broken", "credential_type": "Password", "security_level": "extreme",
            "tags": [], "is_favorite": true, "is_active": true
        })
    )
    .unwrap_err()
    .to_string()
    .contains("Unknown security level"));

    // After all the failures the credential has not been half-applied
    assert_eq!(cred.name, "Original");

    // A valid snapshot: all metadata is applied, secret envelope fields left as-is
    apply(
        &mut cred,
        &serde_json::json!({
            "name": "Restored", "credential_type": "ApiKey", "security_level": "Medium",
            "username": "u", "url": "https://x", "notes": "n", "tags": ["a", "b"],
            "is_favorite": true, "is_active": false
        }),
    )
    .unwrap();
    assert_eq!(cred.name, "Restored");
    assert_eq!(cred.credential_type.to_string(), "ApiKey");
    assert_eq!(cred.security_level.to_string(), "Medium");
    assert_eq!(cred.username.as_deref(), Some("u"));
    assert_eq!(cred.tags, vec!["a".to_string(), "b".to_string()]);
    assert!(cred.is_favorite);
    assert!(!cred.is_active);
    assert_eq!(cred.encrypted_data, b"ciphertext".to_vec());
}

/// restore hitting a Deleted history row with "version exists but no new_state" -> reports
/// no restorable state and leaves the credential itself untouched.
#[tokio::test]
async fn restore_credential_version_rejects_tombstone_history() {
    let (_db, service) = unlocked_service().await;
    let identity = service
        .create_identity("Tombstone Restore".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = seed_credential(&service, identity.id, "Target", CredentialType::Password).await;

    // Record a Deleted history row (new_state=None); the credential body is still in the database
    service
        .record_credential_history(ChangeType::Deleted, Some(&cred), None, None)
        .await;
    let history = service
        .get_entity_history(EntityType::Credential, &cred.id)
        .await
        .unwrap();
    let deleted_version = history
        .iter()
        .find(|h| h.change_type.to_string() == "deleted")
        .expect("Deleted history row was recorded")
        .version;

    let err = service
        .restore_credential_version(&cred.id, deleted_version)
        .await
        .expect_err("tombstone history has nothing to restore");
    assert!(err.to_string().contains("no restorable state"));

    let after = service
        .credential_repo
        .find_by_id(&cred.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.name, "Target", "failed restore must not mutate");
}

/// Best-effort semantics of history recording: (None, None) returns immediately; when the
/// underlying table is unavailable only a warning is emitted and the main write is not blocked
/// (the business fact is already committed, history is derived data).
#[tokio::test]
async fn credential_history_is_best_effort() {
    let (db, service) = unlocked_service().await;
    let identity = service
        .create_identity("Hist".into(), IdentityType::Personal)
        .await
        .unwrap();

    // (None, None) pass-through: no entity to record
    service
        .record_credential_history(ChangeType::Created, None, None, None)
        .await;

    // Table unavailable -> recording failure only warns, credential creation still succeeds
    sqlx::query("DROP TABLE change_history")
        .execute(db.pool())
        .await
        .unwrap();
    let credential = seed_credential(
        &service,
        identity.id,
        "after drop",
        CredentialType::Password,
    )
    .await;
    assert!(service
        .get_credential(&credential.id)
        .await
        .unwrap()
        .is_some());
}

// ----- V1-AUTHZ-003: secret reads/edits match the real resource -----

/// The resource-level gate on secret disclosure is built from the actual
/// row (identity + type): a token scoped to another identity is refused
/// before any decryption or access-time side effect, a token in scope gets
/// the secret, an agent principal (sign-only) cannot read at all, and a
/// locked shared row refuses the local session's disclosure with no new
/// `credential_decrypted` audit row.
#[tokio::test]
async fn secret_disclosure_matches_the_real_resource_and_refuses_out_of_scope() {
    use crate::authz::{AuthzContext, AuthzPrincipal};

    let (mut service, db) = connect_fixture().await;
    let identity_a = service
        .create_identity("Scope A".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let identity_b = service
        .create_identity("Scope B".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = service
        .create_credential(
            identity_a.id,
            "Scoped Secret".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &CredentialData::Password(PasswordCredentialData {
                password: "the-secret".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap();

    let token_scoped_to = |ids: Vec<Uuid>| AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: ids,
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read],
        },
    };

    // In-scope token reads the secret through the same gate.
    let data = service
        .get_credential_data_as(
            &token_scoped_to(vec![identity_a.id]),
            AuthzContext::CONNECT,
            &cred.id,
        )
        .await
        .unwrap_or_else(|e| panic!("in-scope token read must pass: {e}"))
        .expect("the credential must exist");
    match data {
        CredentialData::Password(p) => assert_eq!(p.password, "the-secret"),
        other => panic!("unexpected payload: {other:?}"),
    }

    // Out-of-scope token: Forbidden before decryption — no access stamp.
    let err = service
        .get_credential_data_as(
            &token_scoped_to(vec![identity_b.id]),
            AuthzContext::CONNECT,
            &cred.id,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("outside token scope")),
        "{err}"
    );
    let (stamps,) = sqlx::query_as::<_, (i64,)>(
        "SELECT COUNT(*) FROM credentials WHERE id = ? AND last_accessed IS NOT NULL",
    )
    .bind(cred.id.to_string())
    .fetch_one(db.pool())
    .await
    .unwrap();
    assert_eq!(
        stamps, 1,
        "only the in-scope read may stamp last_accessed_at"
    );

    // Agent principals are sign-only: reading a credential payload is
    // refused even though the row exists and the vault is unlocked.
    let agent = AuthzPrincipal::AgentKey {
        credential_id: Uuid::new_v4(),
        identity_id: identity_a.id,
    };
    let err = service
        .get_credential_data_as(&agent, AuthzContext::AGENT, &cred.id)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::Forbidden(_))
        ),
        "{err}"
    );

    // Local session secret edits run through the same row-matched gate.
    let new_data = CredentialData::Password(PasswordCredentialData {
        password: "edited".to_string(),
        email: None,
        security_questions: vec![],
    });
    service
        .update_credential_data_as(
            &token_scoped_to(vec![identity_b.id]),
            AuthzContext::CONNECT,
            &cred.id,
            &new_data,
        )
        .await
        .unwrap_err();
    let unchanged = service
        .get_credential_data(&cred.id)
        .await
        .unwrap()
        .unwrap();
    match unchanged {
        CredentialData::Password(p) => assert_eq!(
            p.password, "the-secret",
            "a refused edit must not touch the payload"
        ),
        other => panic!("unexpected payload: {other:?}"),
    }

    // Locked shared row: the local session's disclosure is refused before
    // decryption and leaves no new `credential_decrypted` audit row.
    let (decrypted_before,) = sqlx::query_as::<_, (i64,)>(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'credential_decrypted'",
    )
    .fetch_one(db.pool())
    .await
    .unwrap();
    service.lock().await;
    let err = service.get_credential_data(&cred.id).await.unwrap_err();
    // The process-local lock reports before the shared row's VaultLocked;
    // either shape is a locked refusal before disclosure.
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::VaultLocked(_)) | Some(PersonaError::AuthenticationFailed(_))
        ),
        "{err}"
    );
    let (decrypted_after,) = sqlx::query_as::<_, (i64,)>(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'credential_decrypted'",
    )
    .fetch_one(db.pool())
    .await
    .unwrap();
    assert_eq!(
        decrypted_before, decrypted_after,
        "a refused disclosure must not audit as decrypted"
    );
}

#[tokio::test]
async fn write_rulings_judge_the_concrete_target_and_refusals_change_nothing() {
    use crate::authz::{AuthzContext, AuthzPrincipal};

    let (service, db) = connect_fixture().await;
    let identity_a = service
        .create_identity("Write A".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let identity_b = service
        .create_identity("Write B".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = service
        .create_credential(
            identity_a.id,
            "Write Target".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &CredentialData::Password(PasswordCredentialData {
                password: "write-secret".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap();

    // Generous read+use verbs across ALL identities and types: writes are
    // still not grantable, so even an in-scope token cannot create or edit.
    let token_all = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![],
            item_types: vec![],
            verbs: vec![ConnectVerb::Read, ConnectVerb::Use],
        },
    };
    // Strictly out-of-scope token (different identity): resource-matched
    // refusals, one row per probe.
    let token_b = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity_b.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read, ConnectVerb::Use],
        },
    };

    let count_rows = |label: &'static str| {
        let db = &db;
        async move {
            let (rows,) = sqlx::query_as::<_, (i64,)>(
                "SELECT COUNT(*) FROM credentials WHERE identity_id = ?",
            )
            .bind(identity_a.id.to_string())
            .fetch_one(db.pool())
            .await
            .unwrap();
            let (created,) = sqlx::query_as::<_, (i64,)>(
                "SELECT COUNT(*) FROM audit_logs WHERE action = 'credential_created'",
            )
            .fetch_one(db.pool())
            .await
            .unwrap();
            (label, rows, created)
        }
    };

    // 1. Create is not grantable to any token, even fully in scope.
    let err = service
        .create_credential_as(
            &token_all,
            AuthzContext::CONNECT,
            identity_a.id,
            "Injected".to_string(),
            CredentialType::Password,
            SecurityLevel::Low,
            &CredentialData::Password(PasswordCredentialData {
                password: "nope".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("not grantable")),
        "{err}"
    );
    let (label, rows, created) = count_rows("after refused create").await;
    assert_eq!(rows, 1, "{label}: no row may appear");
    assert_eq!(created, 1, "{label}: no extra created audit");

    // 2. Out-of-scope token cannot edit metadata: the row-matched ruling
    // judges the credential's real identity before any write or history.
    let mut hijacked = service.get_credential(&cred.id).await.unwrap().unwrap();
    hijacked.name = "Hijacked".to_string();
    let (history_before,) = sqlx::query_as::<_, (i64,)>(
        "SELECT COUNT(*) FROM change_history WHERE entity_type = 'credential' AND entity_id = ?",
    )
    .bind(cred.id.to_string())
    .fetch_one(db.pool())
    .await
    .unwrap();
    let err = service
        .update_credential_as(&token_b, AuthzContext::CONNECT, &hijacked)
        .await
        .unwrap_err();
    // Token writes die at the verb ruling (writes are not grantable to
    // connect tokens at all) — the row write never starts.
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("not grantable")),
        "{err}"
    );
    let still = service.get_credential(&cred.id).await.unwrap().unwrap();
    assert_eq!(still.name, "Write Target", "refused edit must not rename");
    let (history_after,) = sqlx::query_as::<_, (i64,)>(
        "SELECT COUNT(*) FROM change_history WHERE entity_type = 'credential' AND entity_id = ?",
    )
    .bind(cred.id.to_string())
    .fetch_one(db.pool())
    .await
    .unwrap();
    assert_eq!(
        history_before, history_after,
        "no history row for a refusal"
    );

    // 3. Out-of-scope token cannot delete: the cascade (audit detach,
    // attachments, history, tombstone) must not even start.
    let (audit_refs_before,) =
        sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM audit_logs WHERE credential_id = ?")
            .bind(cred.id.to_string())
            .fetch_one(db.pool())
            .await
            .unwrap();
    assert!(audit_refs_before > 0, "the create audit references the row");
    let err = service
        .delete_credential_as(&token_b, AuthzContext::CONNECT, &cred.id)
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("not grantable")),
        "{err}"
    );
    let (audit_refs_after,) =
        sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM audit_logs WHERE credential_id = ?")
            .bind(cred.id.to_string())
            .fetch_one(db.pool())
            .await
            .unwrap();
    assert_eq!(
        audit_refs_before, audit_refs_after,
        "refused delete must not detach audit references"
    );
    assert!(
        service.get_credential(&cred.id).await.unwrap().is_some(),
        "refused delete must not remove the row"
    );

    // 4. The agent key bound to this very credential is sign-only: even a
    // perfectly row-matched principal cannot delete its own key's row.
    let agent = AuthzPrincipal::AgentKey {
        credential_id: cred.id,
        identity_id: identity_a.id,
    };
    let err = service
        .delete_credential_as(&agent, AuthzContext::AGENT, &cred.id)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::Forbidden(_))
        ),
        "{err}"
    );
    assert!(service.get_credential(&cred.id).await.unwrap().is_some());

    // 5. The local session still creates, edits and deletes through the same
    // principal-aware paths (delegation wiring, full success path).
    let scratch = service
        .create_credential_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            identity_b.id,
            "Local Scratch".to_string(),
            CredentialType::Password,
            SecurityLevel::Low,
            &CredentialData::Password(PasswordCredentialData {
                password: "local-secret".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap_or_else(|e| panic!("local create must pass: {e}"));
    let mut renamed = service.get_credential(&scratch.id).await.unwrap().unwrap();
    renamed.name = "Local Renamed".to_string();
    let updated = service
        .update_credential_as(&AuthzPrincipal::LocalSession, AuthzContext::LOCAL, &renamed)
        .await
        .unwrap_or_else(|e| panic!("local edit must pass: {e}"));
    assert_eq!(updated.name, "Local Renamed");
    assert!(
        service
            .delete_credential_as(
                &AuthzPrincipal::LocalSession,
                AuthzContext::LOCAL,
                &scratch.id
            )
            .await
            .unwrap_or_else(|e| panic!("local delete must pass: {e}")),
        "local delete must report the row removed"
    );
    let (label, rows, created) = count_rows("after local paths").await;
    assert_eq!(rows, 1, "{label}: identity_a keeps exactly its own row");
    assert_eq!(created, 2, "{label}: only the local create audited");
}

#[tokio::test]
async fn copy_is_a_distinct_ruling_from_reveal_and_both_faces_gate_through_it() {
    use crate::authz::{authorize, AuthzAction, AuthzContext, AuthzPrincipal, AuthzResource};

    // Ruling level: copy is decidable and separable from read — local
    // allowed (v1 parity), tokens never (copy is not a remote verb), agent
    // keys sign-only.
    let resource = AuthzResource::Credential {
        identity_id: Uuid::new_v4(),
        credential_type: CredentialType::Password,
    };
    for ctx in [AuthzContext::LOCAL, AuthzContext::CONNECT] {
        let d = authorize(
            &AuthzPrincipal::LocalSession,
            &resource,
            AuthzAction::Copy,
            &ctx,
        );
        assert!(matches!(d, crate::authz::AuthzDecision::Allowed), "{d:?}");
    }
    let token = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![],
            item_types: vec![],
            verbs: vec![ConnectVerb::Read, ConnectVerb::Use],
        },
    };
    let d = authorize(&token, &resource, AuthzAction::Copy, &AuthzContext::CONNECT);
    assert!(
        matches!(&d, crate::authz::AuthzDecision::Denied { reason } if reason.contains("not grantable")),
        "{d:?}"
    );
    let agent = AuthzPrincipal::AgentKey {
        credential_id: Uuid::new_v4(),
        identity_id: Uuid::new_v4(),
    };
    let d = authorize(&agent, &resource, AuthzAction::Copy, &AuthzContext::AGENT);
    assert!(
        matches!(d, crate::authz::AuthzDecision::Denied { .. }),
        "{d:?}"
    );
    // The separability pin: identical inputs, only the action differs —
    // read allowed where copy is denied. A "reveal but do not copy" policy
    // is expressible because these are two different decisions.
    let d_read = authorize(&token, &resource, AuthzAction::Read, &AuthzContext::CONNECT);
    assert!(matches!(d_read, crate::authz::AuthzDecision::Allowed));

    // Service level: the shared copy gate judges the row-matched target and
    // copies through it decrypt (and audit) like any disclosure.
    let (mut service, db) = connect_fixture().await;
    let identity_a = service
        .create_identity("Copy A".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let identity_b = service
        .create_identity("Copy B".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = service
        .create_credential(
            identity_a.id,
            "Copy Target".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &CredentialData::Password(PasswordCredentialData {
                password: "copy-secret".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap();

    // Unknown id: clean NotFound, no existence oracle via a lock bypass.
    let err = service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &Uuid::new_v4(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::NotFound(_))
        ),
        "{err}"
    );

    // Local session copies: the gate passes and disclosure works. The
    // target is a High (Sensitive-tier) credential, so the V1-SEC-003
    // window applies — the caller presents a fresh copy verification first.
    service
        .record_operation_verification(crate::authz::AuthzAction::Copy)
        .await;
    let data = service
        .copy_credential_data_as(&AuthzPrincipal::LocalSession, AuthzContext::LOCAL, &cred.id)
        .await
        .unwrap_or_else(|e| panic!("local copy must pass: {e}"))
        .expect("the credential must exist");
    match data {
        CredentialData::Password(p) => assert_eq!(p.password, "copy-secret"),
        other => panic!("unexpected payload: {other:?}"),
    }

    // Tokens can never take the copy path, even fully in scope.
    let token_all = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity_b.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read],
        },
    };
    let err = service
        .copy_credential_data_as(&token_all, AuthzContext::CONNECT, &cred.id)
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("not grantable")),
        "{err}"
    );

    // Locked vault: the local copy is refused at the stateful gate and no
    // extra `credential_decrypted` audit row appears.
    let (decrypted_before,) = sqlx::query_as::<_, (i64,)>(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'credential_decrypted'",
    )
    .fetch_one(db.pool())
    .await
    .unwrap();
    service.lock().await;
    let err = service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &cred.id,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::VaultLocked(_)) | Some(PersonaError::AuthenticationFailed(_))
        ),
        "{err}"
    );
    let (decrypted_after,) = sqlx::query_as::<_, (i64,)>(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'credential_decrypted'",
    )
    .fetch_one(db.pool())
    .await
    .unwrap();
    assert_eq!(
        decrypted_before, decrypted_after,
        "no decrypt behind a refusal"
    );
}

#[tokio::test]
async fn fill_gate_judges_use_on_the_row_matched_target_for_both_faces() {
    use crate::authz::{AuthzContext, AuthzPrincipal};

    let (mut service, _db) = connect_fixture().await;
    let identity_a = service
        .create_identity("Fill A".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let identity_b = service
        .create_identity("Fill B".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = service
        .create_credential(
            identity_a.id,
            "Fill Target".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &CredentialData::Password(PasswordCredentialData {
                password: "fill-secret".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap();

    // Local session (both the bridge and the desktop fill adjudicate as
    // local): the gate passes on an unlocked vault. The target is High
    // (Sensitive tier) — the V1-SEC-003 window applies, so the caller
    // presents a fresh fill verification first.
    service
        .record_operation_verification(crate::authz::AuthzAction::Use)
        .await;
    service
        .ensure_credential_fill_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &cred.id,
        )
        .await
        .unwrap_or_else(|e| panic!("local fill gate must pass: {e}"));

    // Unknown id: clean NotFound, no side channel.
    let err = service
        .ensure_credential_fill_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &Uuid::new_v4(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::NotFound(_))
        ),
        "{err}"
    );

    // A Use-granted token in scope passes — unlike copy, fill IS a connect
    // verb, so the ruling judges the resource scope, not the verb.
    let token_a = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity_a.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Use],
        },
    };
    service
        .ensure_credential_fill_allowed_as(&token_a, AuthzContext::CONNECT, &cred.id)
        .await
        .unwrap_or_else(|e| panic!("in-scope use-granted token fill must pass: {e}"));

    // Out-of-scope token: resource-level refusal naming the scope.
    let token_b = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity_b.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Use],
        },
    };
    let err = service
        .ensure_credential_fill_allowed_as(&token_b, AuthzContext::CONNECT, &cred.id)
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("outside token scope")),
        "{err}"
    );

    // Agent keys are sign-only: no fill.
    let agent = AuthzPrincipal::AgentKey {
        credential_id: cred.id,
        identity_id: identity_a.id,
    };
    let err = service
        .ensure_credential_fill_allowed_as(&agent, AuthzContext::AGENT, &cred.id)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::Forbidden(_))
        ),
        "{err}"
    );

    // Locked vault: the local fill is refused at the stateful gate.
    service.lock().await;
    let err = service
        .ensure_credential_fill_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &cred.id,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::VaultLocked(_)) | Some(PersonaError::AuthenticationFailed(_))
        ),
        "{err}"
    );
}

#[tokio::test]
async fn normal_tier_protection_config_bites_at_the_gates_while_the_ruling_stays_sovereign() {
    use crate::authz::{ProtectionTier, TierProtectionPolicy};

    // Mapping: the SEC-001 documented tiers, executable.
    assert_eq!(
        ProtectionTier::for_level(&SecurityLevel::Low),
        ProtectionTier::Normal
    );
    assert_eq!(
        ProtectionTier::for_level(&SecurityLevel::Medium),
        ProtectionTier::Normal
    );
    assert_eq!(
        ProtectionTier::for_level(&SecurityLevel::High),
        ProtectionTier::Sensitive
    );
    assert_eq!(
        ProtectionTier::for_level(&SecurityLevel::Critical),
        ProtectionTier::RootSecret
    );
    assert_eq!(ProtectionTier::Normal.label(), "normal");

    let (service, _db) = connect_fixture().await;
    let identity = service
        .create_identity("Sec Normal".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let normal_cred = service
        .create_credential(
            identity.id,
            "Normal Cred".to_string(),
            CredentialType::Password,
            SecurityLevel::Medium,
            &CredentialData::Password(PasswordCredentialData {
                password: "normal-secret".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap();

    // v1 default: uniform — copy and fill pass for a normal-tier credential.
    service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &normal_cred.id,
        )
        .await
        .unwrap_or_else(|e| panic!("default policy must grant copy: {e}"));
    service
        .ensure_credential_fill_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &normal_cred.id,
        )
        .await
        .unwrap_or_else(|e| panic!("default policy must grant fill: {e}"));

    // The protection config bites: denying copy for the Normal tier refuses
    // the clipboard surface while the ruling stays untouched — a token
    // in-scope for read still cannot copy (it never could), and a local
    // reveal still works (the policy denies COPY, not the credential).
    service.configure_tier_protection(
        ProtectionTier::Normal,
        TierProtectionPolicy {
            allow_copy: false,
            allow_fill: true,
            allow_export: true,
            reauth_window_secs: None,
        },
    );
    let err = service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &normal_cred.id,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("copy is not granted for normal credentials")),
        "{err}"
    );
    // Fill unaffected by the copy denial.
    service
        .ensure_credential_fill_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &normal_cred.id,
        )
        .await
        .unwrap_or_else(|e| panic!("fill must stay granted: {e}"));
    // Reveal (Read) unaffected: the disclosure path carries no tier knob.
    let data = service
        .get_credential_data(&normal_cred.id)
        .await
        .unwrap_or_else(|e| panic!("reveal must stay granted: {e}"))
        .expect("the credential must exist");
    match data {
        CredentialData::Password(p) => assert_eq!(p.password, "normal-secret"),
        other => panic!("unexpected payload: {other:?}"),
    }

    // Reset restores the uniform baseline.
    service.reset_tier_protection(ProtectionTier::Normal);
    service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &normal_cred.id,
        )
        .await
        .unwrap_or_else(|e| panic!("reset must restore copy: {e}"));

    // Ungranted operations stay refused for the normal tier regardless of
    // its policy: the ruling is sovereign over the principal dimension.
    let token = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read],
        },
    };
    let err = service
        .copy_credential_data_as(&token, AuthzContext::CONNECT, &normal_cred.id)
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("not grantable")),
        "{err}"
    );
    let agent = AuthzPrincipal::AgentKey {
        credential_id: normal_cred.id,
        identity_id: identity.id,
    };
    let err = service
        .ensure_credential_fill_allowed_as(&agent, AuthzContext::AGENT, &normal_cred.id)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::Forbidden(_))
        ),
        "{err}"
    );
}

#[tokio::test]
async fn sensitive_tier_operations_demand_a_fresh_operation_scoped_verification() {
    use crate::authz::TierProtectionPolicy;

    // The shipped default: only the Sensitive tier carries a window, and it
    // matches the auto-lock sensitive timeout posture (five minutes).
    let (mut service, _db) = connect_fixture().await;
    assert_eq!(
        TierProtectionPolicy::for_tier(ProtectionTier::Normal).reauth_window_secs,
        None
    );
    assert_eq!(
        TierProtectionPolicy::for_tier(ProtectionTier::Sensitive).reauth_window_secs,
        Some(crate::authz::DEFAULT_SENSITIVE_REAUTH_WINDOW_SECS)
    );
    assert_eq!(
        service.tier_protection_policy(ProtectionTier::Sensitive),
        TierProtectionPolicy::for_tier(ProtectionTier::Sensitive)
    );

    let identity = service
        .create_identity("Sec Sensitive".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let sensitive = service
        .create_credential(
            identity.id,
            "Sensitive Cred".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &CredentialData::Password(PasswordCredentialData {
                password: "sensitive-secret".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap();

    // Expired (never granted) verification: both gated operations return
    // the re-auth requirement, not a denial — the caller can fulfill it.
    for (action, err) in [
        (
            "copy",
            service
                .ensure_credential_copy_allowed_as(
                    &AuthzPrincipal::LocalSession,
                    AuthzContext::LOCAL,
                    &sensitive.id,
                )
                .await
                .expect_err("copy without a verification must demand re-auth"),
        ),
        // The message carries the ruling label ("use"), not the surface name.
        (
            "use",
            service
                .ensure_credential_fill_allowed_as(
                    &AuthzPrincipal::LocalSession,
                    AuthzContext::LOCAL,
                    &sensitive.id,
                )
                .await
                .expect_err("fill without a verification must demand re-auth"),
        ),
    ] {
        assert!(
            matches!(
                err.downcast_ref::<PersonaError>(),
                Some(PersonaError::ReauthRequired(msg))
                    if msg.contains(action) && msg.contains("sensitive credentials")
            ),
            "{action}: {err}"
        );
    }

    // A fresh verification satisfies exactly the agreed operation: copy
    // passes (value leaves the vault), fill still demands its own grant.
    service
        .record_operation_verification(crate::authz::AuthzAction::Copy)
        .await;
    let data = service
        .copy_credential_data_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &sensitive.id,
        )
        .await
        .unwrap_or_else(|e| panic!("fresh copy verification must pass: {e}"))
        .expect("the credential must exist");
    match data {
        CredentialData::Password(p) => assert_eq!(p.password, "sensitive-secret"),
        other => panic!("unexpected payload: {other:?}"),
    }
    let err = service
        .ensure_credential_fill_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &sensitive.id,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::ReauthRequired(_))
        ),
        "{err}"
    );

    // Remote faces keep their plain rulings — the window never bites there:
    // an in-scope Use token fills without any verification.
    let token = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Use],
        },
    };
    service
        .ensure_credential_fill_allowed_as(&token, AuthzContext::CONNECT, &sensitive.id)
        .await
        .unwrap_or_else(|e| panic!("token fill keeps its plain ruling: {e}"));

    // Time window: a fresh grant passes inside the window, expires out of
    // it, and only for the agreed action. One second keeps the test honest
    // without slowing the suite meaningfully.
    service.configure_tier_protection(
        ProtectionTier::Sensitive,
        TierProtectionPolicy {
            allow_copy: true,
            allow_fill: true,
            allow_export: true,
            reauth_window_secs: Some(1),
        },
    );
    service
        .record_operation_verification(crate::authz::AuthzAction::Copy)
        .await;
    service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &sensitive.id,
        )
        .await
        .unwrap_or_else(|e| panic!("inside the window must pass: {e}"));
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let err = service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &sensitive.id,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::ReauthRequired(_))
        ),
        "{err}"
    );

    // A lock sweeps the ledger: record a fresh verification, lock, then
    // re-unlock — no verification survives the sweep.
    service.lock().await;
    let salt = service.generate_salt();
    service.unlock("test_password", &salt).unwrap();
    service
        .record_operation_verification(crate::authz::AuthzAction::Copy)
        .await;
    service.lock().await;
    let salt = service.generate_salt();
    service.unlock("test_password", &salt).unwrap();
    let err = service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &sensitive.id,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::ReauthRequired(_))
        ),
        "lock must sweep verifications: {err}"
    );
}

/// The plaintext-export tier knob (`V1-SEC-004`): denying export for the
/// Sensitive tier refuses the plaintext export face of a High credential
/// with the policy reason, while the same credential's legitimate use
/// (reveal, copy) stays open and the ruling layer stays untouched. The
/// default baseline keeps the face open, and unattended principals keep
/// failing closed on the Export ruling itself.
#[tokio::test]
async fn export_tier_knob_refuses_the_plaintext_face_while_legit_use_stays_open() {
    use crate::authz::{ProtectionTier, TierProtectionPolicy};

    let (service, _db) = connect_fixture().await;
    let identity = service
        .create_identity("Sec Export".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = service
        .create_credential(
            identity.id,
            "High Cred".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &CredentialData::Password(PasswordCredentialData {
                password: "export-secret".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap();

    // v1 default: the plaintext export face stays open for Sensitive — the
    // local gate passes (the Export ruling lands as InteractionRequired
    // under the local context and is fulfilled at the calling edge).
    service
        .ensure_credential_export_allowed(&cred.id)
        .await
        .unwrap_or_else(|e| panic!("default policy must grant export: {e}"));

    // Unattended faces keep failing closed on the Export ruling: a
    // read-scope token cannot take the plaintext face even with the knob
    // granted (the verb is not grantable to connect tokens).
    let token = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read],
        },
    };
    let err = service
        .ensure_credential_export_allowed_as(&token, AuthzContext::CONNECT, &cred.id)
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("not grantable")),
        "{err}"
    );

    // The config bites: denying export for the Sensitive tier refuses the
    // face with the policy reason, before any decryption.
    service.configure_tier_protection(
        ProtectionTier::Sensitive,
        TierProtectionPolicy {
            allow_copy: true,
            allow_fill: true,
            allow_export: false,
            reauth_window_secs: Some(crate::authz::DEFAULT_SENSITIVE_REAUTH_WINDOW_SECS),
        },
    );
    let err = service
        .ensure_credential_export_allowed(&cred.id)
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("export is not granted for sensitive credentials")),
        "{err}"
    );

    // The policy denies EXPORT, not the credential: the same row's
    // legitimate use keeps working.
    let data = service
        .get_credential_data(&cred.id)
        .await
        .unwrap_or_else(|e| panic!("reveal must stay granted: {e}"))
        .expect("the credential must exist");
    match data {
        CredentialData::Password(p) => assert_eq!(p.password, "export-secret"),
        other => panic!("unexpected payload: {other:?}"),
    }
    service
        .record_operation_verification(crate::authz::AuthzAction::Copy)
        .await;
    service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &cred.id,
        )
        .await
        .unwrap_or_else(|e| panic!("copy must stay granted: {e}"));

    // Reset restores the uniform baseline.
    service.reset_tier_protection(ProtectionTier::Sensitive);
    service
        .ensure_credential_export_allowed(&cred.id)
        .await
        .unwrap_or_else(|e| panic!("reset must restore export: {e}"));
}

/// The root-secret independent unlock (`V1-SEC-005`): Critical-tier
/// material stays sealed in an open session — reveal/copy/fill/export all
/// refuse for every principal until the independent verification, the
/// main login path never lifts the layer, and a full vault lock sweeps it.
#[tokio::test]
async fn root_secret_tier_stays_sealed_until_the_independent_verification() {
    let (_db, mut service) = unlocked_service().await;
    let identity = service
        .create_identity("Root Secret".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let critical = service
        .create_credential(
            identity.id,
            "Critical Cred".to_string(),
            CredentialType::Password,
            SecurityLevel::Critical,
            &CredentialData::Password(PasswordCredentialData {
                password: "root-of-all".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap();
    let high = service
        .create_credential(
            identity.id,
            "High Cred".to_string(),
            CredentialType::Password,
            SecurityLevel::High,
            &CredentialData::Password(PasswordCredentialData {
                password: "high-secret".to_string(),
                email: None,
                security_questions: vec![],
            }),
        )
        .await
        .unwrap();

    // An open vault session alone cannot reach the material: every
    // plaintext face refuses with the independent-verification reason.
    for (face, err) in [
        (
            "reveal",
            service.get_credential_data(&critical.id).await.unwrap_err(),
        ),
        (
            "copy",
            service
                .ensure_credential_copy_allowed_as(
                    &AuthzPrincipal::LocalSession,
                    AuthzContext::LOCAL,
                    &critical.id,
                )
                .await
                .unwrap_err(),
        ),
        (
            "fill",
            service
                .ensure_credential_fill_allowed_as(
                    &AuthzPrincipal::LocalSession,
                    AuthzContext::LOCAL,
                    &critical.id,
                )
                .await
                .unwrap_err(),
        ),
        (
            "export",
            service
                .ensure_credential_export_allowed(&critical.id)
                .await
                .unwrap_err(),
        ),
    ] {
        assert!(
            matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::RootSecretLocked(msg)) if msg.contains("independent root-secret verification")),
            "{face} must refuse on the sealed root-secret layer: {err}"
        );
    }

    // Fail-closed for every principal: a read-scope token cannot bypass
    // through the automation face either.
    let token = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read],
        },
    };
    let err = service
        .get_credential_data_as(&token, AuthzContext::CONNECT, &critical.id)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::RootSecretLocked(_))
        ),
        "{err}"
    );

    // The sensitive tier is untouched by the root layer.
    let data = service
        .get_credential_data(&high.id)
        .await
        .unwrap_or_else(|e| panic!("sensitive tier must stay open: {e}"))
        .expect("the credential must exist");
    match data {
        CredentialData::Password(p) => assert_eq!(p.password, "high-secret"),
        other => panic!("unexpected payload: {other:?}"),
    }

    // A wrong password verifies nothing: the layer stays sealed.
    service.unlock_root_secrets("wrong-pin").await.unwrap_err();
    assert!(
        service.get_credential_data(&critical.id).await.is_err(),
        "a failed verification must not lift the layer"
    );

    // The independent verification lifts the layer and the faces open.
    service
        .unlock_root_secrets("master-pin")
        .await
        .unwrap_or_else(|e| panic!("independent verification must lift the layer: {e}"));
    let data = service
        .get_credential_data(&critical.id)
        .await
        .unwrap_or_else(|e| panic!("reveal must open after the verification: {e}"))
        .expect("the credential must exist");
    match data {
        CredentialData::Password(p) => assert_eq!(p.password, "root-of-all"),
        other => panic!("unexpected payload: {other:?}"),
    }
    service
        .ensure_credential_copy_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &critical.id,
        )
        .await
        .unwrap_or_else(|e| panic!("copy must open after the verification: {e}"));
    service
        .ensure_credential_export_allowed(&critical.id)
        .await
        .unwrap_or_else(|e| panic!("export must open after the verification: {e}"));

    // The explicit re-lock edge re-seals.
    service.lock_root_secrets();
    assert!(
        service.get_credential_data(&critical.id).await.is_err(),
        "the re-lock edge must re-seal the material"
    );

    // The MAIN login path never lifts the layer: a fresh authentication
    // re-arms the session but the material stays sealed.
    service
        .authenticate_user("master-pin")
        .await
        .unwrap_or_else(|e| panic!("re-login must succeed: {e}"));
    assert!(!service.root_secrets_unlocked());
    assert!(
        matches!(
            service
                .get_credential_data(&critical.id)
                .await
                .unwrap_err()
                .downcast_ref::<PersonaError>(),
            Some(PersonaError::RootSecretLocked(_))
        ),
        "an ordinary vault session cannot unlock root-secret material"
    );

    // A full lock sweeps the layer: after re-unlock the material stays
    // sealed until the independent verification happens again.
    service
        .unlock_root_secrets("master-pin")
        .await
        .unwrap_or_else(|e| panic!("verification must lift the layer: {e}"));
    assert!(service.root_secrets_unlocked());
    service.lock().await;
    service
        .authenticate_user("master-pin")
        .await
        .unwrap_or_else(|e| panic!("re-unlock must succeed: {e}"));
    assert!(!service.root_secrets_unlocked());
    assert!(
        service.get_credential_data(&critical.id).await.is_err(),
        "after re-lock the material stays refused until the next verification"
    );
}
