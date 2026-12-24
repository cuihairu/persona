use super::*;

/// V1-SESSION-006: setting the active persona moves both surfaces (workspace
/// authority + shared-row snapshot) in one transaction; an independent
/// connection observes it; the contracted `identity_switched` audit is
/// principal-tagged (V1-AUDIT-001).
#[tokio::test]
async fn set_active_identity_moves_both_surfaces_and_audits() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::from_file(dir.path().join("identity.vault"))
        .await
        .unwrap();
    db.migrate().await.unwrap();
    let mut service = PersonaService::new(db.clone()).await.unwrap();
    let watcher_db = Database::from_file(dir.path().join("identity.vault"))
        .await
        .unwrap();
    let watcher = PersonaService::new(watcher_db).await.unwrap();

    service.unlock("master-pin", &[0u8; 32]).unwrap();
    // A workspace row so the authority surface is exercised too.
    let workspace_repo = WorkspaceRepository::new(db.clone());
    workspace_repo
        .create(&crate::models::Workspace::new(
            "/tmp/s006-ws",
            "S006".to_string(),
        ))
        .await
        .unwrap();
    let identity = service
        .create_identity("alpha".to_string(), crate::models::IdentityType::Personal)
        .await
        .unwrap();

    service.set_active_identity(identity.id).await.unwrap();

    // Workspace authority moved.
    let ws = Repository::find_all(&workspace_repo)
        .await
        .unwrap()
        .remove(0);
    assert_eq!(ws.active_identity_id, Some(identity.id));
    // Shared-row snapshot moved, observed by the independent connection.
    let row = watcher.observe_session_state().await.unwrap();
    assert_eq!(row.identity_id, Some(identity.id.to_string()));
    // Contracted audit: identity_switched, principal-tagged.
    let audits = service
        .audit_repo
        .find_by_action(&AuditAction::IdentitySwitched)
        .await
        .unwrap();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].principal.as_deref(), Some("local_session"));
    assert_eq!(audits[0].identity_id, Some(identity.id));

    service.clear_active_identity().await.unwrap();
    let ws = Repository::find_all(&workspace_repo)
        .await
        .unwrap()
        .remove(0);
    assert_eq!(ws.active_identity_id, None);
    let row = watcher.observe_session_state().await.unwrap();
    assert_eq!(row.identity_id, None);
    let audits = service
        .audit_repo
        .find_by_action(&AuditAction::IdentitySwitched)
        .await
        .unwrap();
    assert_eq!(audits.len(), 2);
}

/// V1-SESSION-006: an unknown persona and a locked service are both refused
/// with the old value retained on every surface.
#[tokio::test]
async fn set_active_identity_rejects_unknown_identity_and_locked_service() {
    let (_db, mut service) = unlocked_service().await;
    let workspace_repo = WorkspaceRepository::new(_db.clone());
    workspace_repo
        .create(&crate::models::Workspace::new(
            "/tmp/s006-r",
            "R".to_string(),
        ))
        .await
        .unwrap();
    let identity = service
        .create_identity("keep".to_string(), crate::models::IdentityType::Personal)
        .await
        .unwrap();
    service.set_active_identity(identity.id).await.unwrap();

    // Unknown persona: refused, both surfaces keep the old value.
    let ghost = uuid::Uuid::new_v4();
    let err = service.set_active_identity(ghost).await.unwrap_err();
    assert!(
        err.downcast_ref::<crate::PersonaError>()
            .is_some_and(|e| matches!(e, crate::PersonaError::IdentityNotFound(_))),
        "unexpected error: {err:?}"
    );
    let ws = Repository::find_all(&workspace_repo)
        .await
        .unwrap()
        .remove(0);
    assert_eq!(ws.active_identity_id, Some(identity.id));
    let row = service.observe_session_state().await.unwrap();
    assert_eq!(row.identity_id, Some(identity.id.to_string()));

    // Locked service: refused, old value still retained (both surfaces).
    service.lock().await;
    let err = service.set_active_identity(identity.id).await.unwrap_err();
    assert!(err
        .downcast_ref::<crate::PersonaError>()
        .is_some_and(|e| matches!(e, crate::PersonaError::AuthenticationFailed(_))));
    let err = service.clear_active_identity().await.unwrap_err();
    assert!(err
        .downcast_ref::<crate::PersonaError>()
        .is_some_and(|e| matches!(e, crate::PersonaError::AuthenticationFailed(_))));
    let ws = Repository::find_all(&workspace_repo)
        .await
        .unwrap()
        .remove(0);
    assert_eq!(ws.active_identity_id, Some(identity.id));
    let watcher = PersonaService::new(_db.clone()).await.unwrap();
    let row = watcher.observe_session_state().await.unwrap();
    assert_eq!(row.identity_id, Some(identity.id.to_string()));
}

/// V1-SESSION-004: one `lock()` call sweeps everything — the manager-side
/// session (Locked event + audit while the handle is still known), monitoring,
/// the session handle itself, and the local crypto context. The Locked event
/// fires from a spawned task, so the assertion polls.
#[tokio::test]
async fn lock_sweeps_session_handle_monitoring_and_keys_in_one_call() {
    let (_db, mut service) = unlocked_service().await;
    assert!(matches!(
        service.authenticate_user("master-pin").await.unwrap(),
        crate::auth::AuthResult::Success
    ));

    let events: Arc<Mutex<Vec<crate::auth::AutoLockEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    service
        .register_auto_lock_callback(Arc::new(move |event| {
            sink.lock().unwrap().push(event);
        }))
        .await;
    service.start_auto_lock_monitoring().await.unwrap();

    service.lock().await;

    assert!(!service.is_unlocked());
    assert!(service.current_user.is_none());
    // No user + no handle left: the session surface is empty.
    assert!(service.get_user_sessions().await.unwrap().is_empty());
    assert!(!service.is_session_locked().await);

    // The manager-side lock fired its Locked event (spawned task — poll).
    crate::events::testing::eventually(|| {
        events
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, crate::auth::AutoLockEvent::Locked { .. }))
    })
    .await;

    // The manager's SessionLocked audit landed while the handle was known.
    let audits = service
        .audit_repo
        .find_by_action(&AuditAction::SessionLocked)
        .await
        .unwrap();
    assert!(
        !audits.is_empty(),
        "lock must audit SessionLocked while the handle is known"
    );
}

/// V1-SESSION-004: `lock()` detaches the sync capture (it holds the group
/// key) and advances the shared row exactly once — a repeated lock call is a
/// no-op (epoch preserved), and an independent connection observes both.
#[tokio::test]
async fn lock_detaches_sync_capture_and_repeated_calls_stay_safe() {
    struct RecordingCapture(Arc<Mutex<Vec<String>>>);

    #[async_trait::async_trait]
    impl crate::sync::capture::SyncCapture for RecordingCapture {
        async fn capture(
            &self,
            _item_id: Uuid,
            kind: crate::sync::oplog::ItemKind,
            op: crate::sync::oplog::OpType,
            _ciphertext: Option<Vec<u8>>,
            _item_key: Option<zeroize::Zeroizing<[u8; 32]>>,
            _deleted_at: Option<chrono::DateTime<chrono::Utc>>,
        ) {
            self.0.lock().unwrap().push(format!("{kind:?}:{op:?}"));
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let db = Database::from_file(dir.path().join("sweep.vault"))
        .await
        .unwrap();
    db.migrate().await.unwrap();
    let mut service = PersonaService::new(db).await.unwrap();
    service.set_session_armer("desktop");
    let watcher_db = Database::from_file(dir.path().join("sweep.vault"))
        .await
        .unwrap();
    let watcher = PersonaService::new(watcher_db).await.unwrap();

    // `authenticate_user` is the converged unlock entry (V1-SESSION-010): it
    // arms the shared row itself, tagged with the host that declared itself.
    service.initialize_user("master-pin").await.unwrap();
    assert!(matches!(
        service.authenticate_user("master-pin").await.unwrap(),
        crate::auth::AuthResult::Success
    ));

    // Identity first (capture not attached yet), then attach, then write.
    let identity = service
        .create_identity("Sweep".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    service
        .attach_sync_capture(Some(Arc::new(RecordingCapture(log.clone()))))
        .await;
    seed_credential(&service, identity.id, "Synced", CredentialType::Password).await;
    assert_eq!(*log.lock().unwrap(), vec!["Credential:Put".to_string()]);

    // First lock: shared row advances to locked, capture detached.
    service.lock().await;
    let row = watcher.observe_session_state().await.unwrap();
    assert!(row.locked);
    assert_eq!(row.unlock_epoch, 2);
    assert!(!service.is_unlocked());

    // Repeated lock: safe no-op — epoch not bumped again.
    service.lock().await;
    let row = watcher.observe_session_state().await.unwrap();
    assert!(row.locked);
    assert_eq!(row.unlock_epoch, 2);

    // Re-login and write: the capture was detached by the lock and is NOT
    // re-attached by a mere unlock (hosts reattach on their sync paths).
    assert!(matches!(
        service.authenticate_user("master-pin").await.unwrap(),
        crate::auth::AuthResult::Success
    ));
    seed_credential(&service, identity.id, "Unsynced", CredentialType::Password).await;
    assert_eq!(
        *log.lock().unwrap(),
        vec!["Credential:Put".to_string()],
        "lock must detach the sync capture"
    );
}

/// V1-SESSION-005: the two auto-lock setters converge on one source. The
/// plain duration setter syncs the manager's inactivity field (narrowly —
/// the rest of the base config survives), so a host configuring the plain
/// duration lands in the same state as a `configure_auto_lock` caller.
#[tokio::test]
async fn auto_lock_timeout_setters_converge_on_one_source() {
    let (_db, mut service) = unlocked_service().await;
    service
        .configure_auto_lock(crate::auth::AutoLockConfig {
            inactivity_timeout_secs: 60,
            absolute_timeout_secs: 7200,
            require_reauth_sensitive: true,
            sensitive_operation_timeout_secs: 120,
        })
        .await
        .unwrap();
    assert_eq!(service.inactivity_timeout_secs(), 60);

    // The plain setter updates the manager's inactivity field and nothing
    // else: sensitive re-auth and the absolute cap are preserved.
    service.set_auto_lock_timeout(std::time::Duration::from_secs(120));
    assert_eq!(service.inactivity_timeout_secs(), 120);
    let base = service.auto_lock_manager.base_config();
    assert_eq!(base.inactivity_timeout_secs, 120);
    assert_eq!(base.absolute_timeout_secs, 7200);
    assert!(base.require_reauth_sensitive);
    assert_eq!(base.sensitive_operation_timeout_secs, 120);
}

/// V1-SESSION-005: the "never" tier gives the same result through both
/// setters — the local window never expires and the shared-row absolute cap
/// saturates to i64::MAX (a u64::MAX duration must not wrap negative).
#[tokio::test]
async fn never_tier_converges_across_both_setters() {
    let (_db, mut service) = unlocked_service().await;

    // Config path: 0 = never → service-side Duration::MAX (not ZERO, which
    // would make is_unlocked false forever), manager keeps 0 = disabled.
    service
        .configure_auto_lock(crate::auth::AutoLockConfig {
            inactivity_timeout_secs: 0,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(service.auto_lock_timeout, std::time::Duration::MAX);
    assert_eq!(
        service
            .auto_lock_manager
            .base_config()
            .inactivity_timeout_secs,
        0
    );

    // Plain path: Duration::MAX → manager u64::MAX (idle check never fires).
    service.set_auto_lock_timeout(std::time::Duration::MAX);
    assert_eq!(
        service
            .auto_lock_manager
            .base_config()
            .inactivity_timeout_secs,
        u64::MAX
    );

    // The shared-row cap saturates: u64::MAX as i64 would wrap negative and
    // arm a row that expires immediately.
    service.advance_unlocked_session("cli").await.unwrap();
    let row = service.observe_session_state().await.unwrap();
    assert_eq!(row.absolute_timeout_secs, i64::MAX);
}
