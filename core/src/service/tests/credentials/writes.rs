use super::*;

#[tokio::test]
async fn create_with_metadata_persists_one_complete_item_and_snapshot() {
    #[derive(Default)]
    struct RecordingCapture(Mutex<Vec<SyncItemSnapshot>>);

    #[async_trait::async_trait]
    impl SyncCapture for RecordingCapture {
        async fn capture(
            &self,
            _: Uuid,
            kind: ItemKind,
            operation: OpType,
            ciphertext: Option<Vec<u8>>,
            key: Option<Zeroizing<[u8; 32]>>,
        ) {
            assert_eq!(kind, ItemKind::Credential);
            assert_eq!(operation, OpType::Put);
            let snapshot = SyncItemSnapshot::open(&ciphertext.unwrap(), &key.unwrap()).unwrap();
            self.0.lock().unwrap().push(snapshot);
        }
    }

    let (db, service) = unlocked_service().await;
    let identity = service
        .create_identity("Owner".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let capture = Arc::new(RecordingCapture::default());
    service.attach_sync_capture(Some(capture.clone())).await;
    let data = CredentialData::Password(PasswordCredentialData {
        password: "example-password".to_string(),
        email: None,
        security_questions: vec![],
    });
    let metadata = || NewCredentialMetadata {
        url: Some("https://example.com".to_string()),
        username: Some("alice".to_string()),
        notes: Some("Example".to_string()),
        tags: vec!["work".to_string()],
        metadata: HashMap::from([("source".to_string(), "import".to_string())]),
        is_favorite: true,
    };

    sqlx::query(
        "CREATE TRIGGER reject_create BEFORE INSERT ON credentials
         WHEN NEW.name = 'rejected' BEGIN SELECT RAISE(ABORT, 'test rejection'); END",
    )
    .execute(db.pool())
    .await
    .unwrap();
    let result = service
        .create_credential_with_metadata(
            identity.id,
            "rejected".to_string(),
            CredentialType::Password,
            SecurityLevel::Medium,
            &data,
            metadata(),
        )
        .await;
    assert!(result.unwrap_err().to_string().contains("test rejection"));
    assert!(service
        .get_credentials_for_identity(&identity.id)
        .await
        .unwrap()
        .is_empty());
    assert!(capture.0.lock().unwrap().is_empty());

    let created = service
        .create_credential_with_metadata(
            identity.id,
            "created".to_string(),
            CredentialType::Password,
            SecurityLevel::Medium,
            &data,
            metadata(),
        )
        .await
        .unwrap();
    let stored = service.get_credential(&created.id).await.unwrap().unwrap();
    assert_eq!(stored.url.as_deref(), Some("https://example.com"));
    assert_eq!(stored.username.as_deref(), Some("alice"));
    assert_eq!(stored.notes.as_deref(), Some("Example"));
    assert_eq!(stored.tags, ["work"]);
    assert_eq!(stored.metadata["source"], "import");
    assert!(stored.is_favorite);
    let history = service
        .get_entity_history(EntityType::Credential, &created.id)
        .await
        .unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].change_type, ChangeType::Created);
    let new_state = history[0].new_state.as_ref().unwrap();
    assert_eq!(new_state["url"], "https://example.com");
    assert_eq!(new_state["tags"], serde_json::json!(["work"]));
    let captures = capture.0.lock().unwrap();
    assert_eq!(captures.len(), 1);
    assert_eq!(captures[0].url, stored.url);
    assert_eq!(captures[0].metadata, stored.metadata);
    assert!(captures[0].is_favorite);
}

#[tokio::test]
async fn create_normalizes_username_like_edit_clear() {
    let (db, service) = unlocked_service().await;
    let identity = service
        .create_identity("Owner".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let data = CredentialData::Password(PasswordCredentialData {
        password: "example-password".to_string(),
        email: None,
        security_questions: vec![],
    });
    let metadata = |username: Option<&str>| NewCredentialMetadata {
        username: username.map(str::to_string),
        ..Default::default()
    };

    // Create and update must land in the same stored state: trimmed, and an
    // all-whitespace username is "no username" (edit-clear parity).
    let trimmed = service
        .create_credential_with_metadata(
            identity.id,
            "trimmed".to_string(),
            CredentialType::Password,
            SecurityLevel::Medium,
            &data,
            metadata(Some("  bob  ")),
        )
        .await
        .unwrap();
    let stored = service.get_credential(&trimmed.id).await.unwrap().unwrap();
    assert_eq!(stored.username.as_deref(), Some("bob"));

    let blank = service
        .create_credential_with_metadata(
            identity.id,
            "blank".to_string(),
            CredentialType::Password,
            SecurityLevel::Medium,
            &data,
            metadata(Some("   ")),
        )
        .await
        .unwrap();
    let stored = service.get_credential(&blank.id).await.unwrap().unwrap();
    assert_eq!(stored.username, None);

    let absent = service
        .create_credential_with_metadata(
            identity.id,
            "absent".to_string(),
            CredentialType::Password,
            SecurityLevel::Medium,
            &data,
            metadata(None),
        )
        .await
        .unwrap();
    let stored = service.get_credential(&absent.id).await.unwrap().unwrap();
    assert_eq!(stored.username, None);
    let _ = db;
}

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

#[tokio::test]
async fn update_credential_data_if_version_rejects_stale_provider_rotation() {
    let (_db, service) = unlocked_service().await;
    let identity = service
        .create_identity("OAuth rotation owner".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let credential = seed_credential(
        &service,
        identity.id,
        "provider credential",
        CredentialType::Password,
    )
    .await;
    let observed_version = credential.updated_at;
    let first = CredentialData::Password(PasswordCredentialData {
        password: "first rotated value".to_string(),
        email: None,
        security_questions: vec![],
    });
    let stale = CredentialData::Password(PasswordCredentialData {
        password: "stale rotated value".to_string(),
        email: None,
        security_questions: vec![],
    });

    service
        .update_credential_data(&credential.id, &first)
        .await
        .unwrap();
    let conflict = service
        .update_credential_data_if_version(&credential.id, &observed_version, &stale)
        .await
        .unwrap_err();
    assert!(
        conflict
            .to_string()
            .contains("Concurrent operation conflict"),
        "unexpected error: {conflict}"
    );
    let stored = service
        .get_credential_data(&credential.id)
        .await
        .unwrap()
        .unwrap();
    match stored {
        CredentialData::Password(data) => assert_eq!(data.password, "first rotated value"),
        other => panic!("unexpected credential data: {other:?}"),
    }
}

#[tokio::test]
async fn update_credential_data_if_version_rejects_second_device_stale_write() {
    let directory = tempfile::tempdir().unwrap();
    let db_path = directory.path().join("two-device-stale-write.vault");
    let db_a = Database::from_file(&db_path).await.unwrap();
    db_a.migrate().await.unwrap();
    let mut device_a = PersonaService::new(db_a.clone()).await.unwrap();
    device_a.initialize_user("master-pin").await.unwrap();
    let identity = device_a
        .create_identity("Concurrent device owner".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let credential = seed_credential(
        &device_a,
        identity.id,
        "shared credential",
        CredentialType::Password,
    )
    .await;

    // A second service instance represents another unlocked device. Both
    // sessions observe the same row version before either attempts its write.
    let observed_by_device_b = credential.updated_at;
    let db_b = Database::from_file(&db_path).await.unwrap();
    db_b.migrate().await.unwrap();
    let mut device_b = PersonaService::new(db_b).await.unwrap();
    device_b.authenticate_user("master-pin").await.unwrap();

    let device_a_value = CredentialData::Password(PasswordCredentialData {
        password: "device A update".to_string(),
        email: None,
        security_questions: vec![],
    });
    let device_b_value = CredentialData::Password(PasswordCredentialData {
        password: "stale device B update".to_string(),
        email: None,
        security_questions: vec![],
    });

    device_a
        .update_credential_data(&credential.id, &device_a_value)
        .await
        .unwrap();
    let conflict = device_b
        .update_credential_data_if_version(
            &credential.id,
            &observed_by_device_b,
            &device_b_value,
        )
        .await
        .unwrap_err();
    assert!(
        conflict
            .to_string()
            .contains("Concurrent operation conflict"),
        "stale second-device write must conflict: {conflict}"
    );

    let stored = device_a
        .get_credential_data(&credential.id)
        .await
        .unwrap()
        .unwrap();
    match stored {
        CredentialData::Password(data) => assert_eq!(data.password, "device A update"),
        other => panic!("unexpected credential data: {other:?}"),
    }
}

/// Soft deletion hides attachments from normal access while retaining their encrypted blobs for restore.
#[tokio::test]
async fn soft_delete_hides_but_retains_attachments() {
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

    assert!(service.get_attachments(&credential.id).await.is_err());
    let retained = service
        .attachment_manager
        .as_ref()
        .unwrap()
        .list_for_credential(&credential.id)
        .await
        .unwrap();
    assert_eq!(retained.len(), 1);
    assert!(service
        .retrieve_attachment(&attachment_id, true)
        .await
        .is_err());

    let mut expired = service
        .credential_repo
        .find_by_id(&credential.id)
        .await
        .unwrap()
        .unwrap();
    expired.deleted_at = Some(chrono::Utc::now() - chrono::Duration::days(31));
    service.credential_repo.update(&expired).await.unwrap();
    assert_eq!(service.purge_expired_credential_trash().await.unwrap(), 1);
    assert!(service
        .credential_repo
        .find_by_id(&credential.id)
        .await
        .unwrap()
        .is_none());
    assert!(service
        .attachment_manager
        .as_ref()
        .unwrap()
        .list_all_for_credential(&credential.id)
        .await
        .unwrap()
        .is_empty());
    assert!(service
        .get_entity_history(crate::models::EntityType::Credential, &credential.id)
        .await
        .unwrap()
        .is_empty());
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

#[tokio::test]
async fn soft_deleted_credential_is_hidden_but_retains_ciphertext() {
    let (_db, service) = unlocked_service().await;
    let identity = service
        .create_identity("Trash visibility".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let credential = seed_credential(
        &service,
        identity.id,
        "Hidden Login",
        CredentialType::Password,
    )
    .await;

    assert!(service.delete_credential(&credential.id).await.unwrap());
    assert!(service.get_credential(&credential.id).await.unwrap().is_none());
    assert!(service
        .get_credentials_for_identity(&identity.id)
        .await
        .unwrap()
        .is_empty());
    assert!(service.search_credentials("Hidden Login").await.unwrap().is_empty());
    assert!(service.get_credential_data(&credential.id).await.unwrap().is_none());
    assert!(service
        .ensure_credential_fill_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &credential.id,
        )
        .await
        .is_err());

    let stored = service.credential_repo.find_by_id(&credential.id).await.unwrap().unwrap();
    assert!(stored.deleted_at.is_some());
    assert_eq!(stored.encrypted_data, credential.encrypted_data);
    assert_eq!(stored.wrapped_item_key, credential.wrapped_item_key);
}

#[tokio::test]
async fn soft_delete_upgrades_legacy_ciphertext_for_reversible_sync() {
    let (_db, service) = unlocked_service().await;
    let identity = service
        .create_identity("Legacy trash".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let credential = seed_credential(
        &service,
        identity.id,
        "Legacy login",
        CredentialType::Password,
    )
    .await;
    let expected = CredentialData::Password(PasswordCredentialData {
        password: "legacy-secret".to_string(),
        email: None,
        security_questions: vec![],
    });
    let mut legacy = credential;
    legacy.encrypted_data = service
        .get_master_encryption_service()
        .unwrap()
        .encrypt(&expected.to_bytes().unwrap())
        .unwrap();
    legacy.wrapped_item_key = None;
    service.credential_repo.update(&legacy).await.unwrap();

    assert!(service.delete_credential(&legacy.id).await.unwrap());
    let stored = service
        .credential_repo
        .find_by_id(&legacy.id)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.wrapped_item_key.is_some());
    assert!(service.sync_put_payload_for(&stored).await.is_some());
    assert_eq!(
        service.decrypt_credential(&stored).unwrap().to_bytes().unwrap(),
        expected.to_bytes().unwrap()
    );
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
