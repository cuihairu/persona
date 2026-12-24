use super::*;

/// What the capture seam observes, in order: (kind, op, deleted_at?, payload?).
type CaptureLog = Vec<(
    ItemKind,
    OpType,
    Option<chrono::DateTime<chrono::Utc>>,
    bool,
)>;

struct TrashCapture(Arc<Mutex<CaptureLog>>);

#[async_trait::async_trait]
impl crate::sync::capture::SyncCapture for TrashCapture {
    async fn capture(
        &self,
        _item_id: Uuid,
        kind: ItemKind,
        op: OpType,
        ciphertext: Option<Vec<u8>>,
        _item_key: Option<Zeroizing<[u8; 32]>>,
        deleted_at: Option<chrono::DateTime<chrono::Utc>>,
    ) {
        self.0
            .lock()
            .unwrap()
            .push((kind, op, deleted_at, ciphertext.is_some()));
    }
}

async fn attach(service: &PersonaService) -> Arc<Mutex<CaptureLog>> {
    let log = Arc::new(Mutex::new(Vec::new()));
    service
        .attach_sync_capture(Some(Arc::new(TrashCapture(log.clone()))))
        .await;
    log
}

async fn history_types(service: &PersonaService, id: &Uuid) -> Vec<ChangeType> {
    service
        .get_entity_history(EntityType::Credential, id)
        .await
        .unwrap()
        .iter()
        .map(|row| row.change_type.clone())
        .collect()
}

#[tokio::test]
async fn trash_marks_row_and_captures_soft_delete_put() {
    let (_db, service) = unlocked_service().await;
    let identity = service
        .create_identity("Owner".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let log = attach(&service).await;
    let credential =
        seed_credential(&service, identity.id, "Trashed", CredentialType::Password).await;
    log.lock().unwrap().clear(); // ignore the create put

    assert!(service.trash_credential(&credential.id).await.unwrap());

    // The row survives with the marker, but leaves every normal read face.
    let row = service
        .get_credential(&credential.id)
        .await
        .unwrap()
        .expect("trashed row must survive");
    assert!(row.deleted_at.is_some(), "marker missing: {row:?}");
    assert!(
        service
            .get_credentials_for_identity(&identity.id)
            .await
            .unwrap()
            .is_empty(),
        "trashed item must leave the identity listing"
    );
    assert!(
        service
            .search_credentials("Trashed")
            .await
            .unwrap()
            .is_empty(),
        "trashed item must leave search"
    );
    assert!(
        service.get_favorite_credentials().await.unwrap().is_empty(),
        "trashed item must leave favorites"
    );
    let trash = service.list_trashed_credentials().await.unwrap();
    assert_eq!(trash.len(), 1);
    assert_eq!(trash[0].id, credential.id);
    // The payload survives: the encrypted bytes are byte-for-byte what the
    // create left behind (a restore can re-seal the same content).
    assert_eq!(row.encrypted_data, credential.encrypted_data);

    // The capture seam got exactly one soft-delete put: payload retained,
    // deleted_at set.
    let log = log.lock().unwrap();
    assert_eq!(log.len(), 1);
    let (kind, op, deleted_at, has_payload) = &log[0];
    assert_eq!(*kind, ItemKind::Credential);
    assert_eq!(*op, OpType::Put);
    assert!(
        deleted_at.is_some(),
        "soft-delete put must carry deleted_at"
    );
    assert!(has_payload, "soft-delete put must retain the payload");
}

#[tokio::test]
async fn restore_revives_with_active_put_and_revives_lists() {
    let (_db, service) = unlocked_service().await;
    let identity = service
        .create_identity("Owner".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let log = attach(&service).await;
    let credential =
        seed_credential(&service, identity.id, "Revived", CredentialType::Password).await;
    service.trash_credential(&credential.id).await.unwrap();
    log.lock().unwrap().clear();

    let restored = service
        .restore_trashed_credential(&credential.id)
        .await
        .unwrap();
    assert!(restored.deleted_at.is_none(), "marker must clear");

    // The revived row is back in the normal read faces, payload intact.
    assert_eq!(restored.encrypted_data, credential.encrypted_data);
    let listed = service
        .get_credentials_for_identity(&identity.id)
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, credential.id);
    assert!(
        service.list_trashed_credentials().await.unwrap().is_empty(),
        "restored item must leave the trash"
    );

    // The capture seam got an active put (no marker, payload retained) —
    // LWW revives it on every device.
    let log = log.lock().unwrap();
    assert_eq!(log.len(), 1);
    let (kind, op, deleted_at, has_payload) = &log[0];
    assert_eq!(*kind, ItemKind::Credential);
    assert_eq!(*op, OpType::Put);
    assert!(
        deleted_at.is_none(),
        "restore put must not carry deleted_at"
    );
    assert!(has_payload, "restore put must retain the payload");
}

#[tokio::test]
async fn purge_removes_row_and_captures_tombstone() {
    let (db, service) = unlocked_service().await;
    let identity = service
        .create_identity("Owner".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let log = attach(&service).await;
    let credential =
        seed_credential(&service, identity.id, "Purged", CredentialType::Password).await;
    service.trash_credential(&credential.id).await.unwrap();
    log.lock().unwrap().clear();

    assert!(service
        .purge_trashed_credential(&credential.id)
        .await
        .unwrap());

    // Physically gone from the vault...
    assert!(
        service
            .get_credential(&credential.id)
            .await
            .unwrap()
            .is_none(),
        "purged credential must be physically removed"
    );
    assert!(
        service.list_trashed_credentials().await.unwrap().is_empty(),
        "purged item must leave the trash"
    );

    // ...and the tombstone is the only capture: hard delete, no payload.
    let captured = log.lock().unwrap().clone();
    assert_eq!(captured.len(), 1);
    let (kind, op, deleted_at, has_payload) = &captured[0];
    assert_eq!(*kind, ItemKind::Credential);
    assert_eq!(*op, OpType::Delete);
    assert!(deleted_at.is_none(), "tombstone never carries deleted_at");
    assert!(!has_payload, "tombstone never carries a payload");

    // The history trail records the trashing and the purge as deletes.
    let change_types = history_types(&service, &credential.id).await;
    assert!(
        change_types
            .iter()
            .filter(|ct| **ct == ChangeType::Deleted)
            .count()
            >= 2,
        "trash + purge must both record Deleted history: {change_types:?}"
    );

    // The vault row is physically gone.
    let remaining: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM credentials WHERE id = ?")
        .bind(credential.id.to_string())
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(remaining, 0);
}

#[tokio::test]
async fn restore_of_non_trashed_item_is_refused() {
    let (_db, service) = unlocked_service().await;
    let identity = service
        .create_identity("Owner".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let credential =
        seed_credential(&service, identity.id, "Active", CredentialType::Password).await;

    let err = service
        .restore_trashed_credential(&credential.id)
        .await
        .unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("not in the trash"), "got: {msg}");

    let err = service
        .restore_trashed_credential(&Uuid::new_v4())
        .await
        .unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("not found"), "got: {msg}");
}

#[tokio::test]
async fn trash_and_restore_record_history_and_audit() {
    let (_db, service) = unlocked_service().await;
    let identity = service
        .create_identity("Owner".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let credential =
        seed_credential(&service, identity.id, "Audited", CredentialType::Password).await;

    service.trash_credential(&credential.id).await.unwrap();
    let restored = service
        .restore_trashed_credential(&credential.id)
        .await
        .unwrap();
    assert!(restored.deleted_at.is_none());

    let change_types = history_types(&service, &credential.id).await;
    assert!(
        change_types.contains(&ChangeType::Deleted),
        "trash must record Deleted history: {change_types:?}"
    );
    assert!(
        change_types.contains(&ChangeType::Restored),
        "restore must record Restored history: {change_types:?}"
    );
}
