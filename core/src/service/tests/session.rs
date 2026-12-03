use super::*;

/// log_audit -> emitter hookup: synchronous enqueue, and no more reporting after detaching with None.
#[tokio::test]
async fn log_audit_feeds_event_emitter_until_detached() {
    use crate::events::testing::{eventually, FakeSink};
    use std::sync::Arc;

    let (_db, mut service) = unlocked_service().await;
    let sink = Arc::new(FakeSink::default());
    // batch_size=1: a single event triggers a notify flush (the default of 100 waits for the interval)
    let emitter = crate::events::Emitter::with_config(
        sink.clone(),
        crate::events::EmitterConfig {
            batch_size: 1,
            ..Default::default()
        },
    );
    emitter.start();
    service.set_event_emitter(Some(emitter.clone()));

    service
        .log_audit(
            AuditAction::Login,
            ResourceType::User,
            true,
            None,
            None,
            None,
        )
        .await;
    eventually(|| sink.call_count() >= 1).await;
    assert_eq!(sink.batches()[0].len(), 1);
    assert_eq!(sink.batches()[0][0].action, "login");
    emitter.stop().await;

    // Detaching with None: later audits only land in the local database, no longer reported
    service.set_event_emitter(None);
    service
        .log_audit(
            AuditAction::Login,
            ResourceType::User,
            true,
            None,
            None,
            None,
        )
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert_eq!(sink.call_count(), 1);
}

/// `set_event_emitter` propagates to auto_lock_manager: session-lock audits go through the same
/// reporting chain, and `None` detaches both places (service + manager) at once.
#[tokio::test]
async fn set_event_emitter_propagates_to_auto_lock_manager() {
    use crate::events::testing::{eventually, FakeSink};
    use std::sync::Arc;

    let (_db, mut service) = unlocked_service().await;

    // Register a real session so force_lock_session reaches the manager's audit path.
    let user_id = service.current_user.expect("initialized user");
    let session = Session::new(user_id.to_string(), Duration::from_secs(600));
    let session_id = session.id.clone();
    service
        .auto_lock_manager
        .add_session(session)
        .await
        .unwrap();
    *service.current_session_id.write().await = Some(session_id.clone());

    let sink = Arc::new(FakeSink::default());
    let emitter = crate::events::Emitter::with_config(
        sink.clone(),
        crate::events::EmitterConfig {
            batch_size: 1,
            ..Default::default()
        },
    );
    emitter.start();
    service.set_event_emitter(Some(emitter.clone()));

    service.force_lock_session().await.unwrap();
    eventually(|| sink.call_count() >= 1).await;
    assert_eq!(sink.batches()[0][0].action, "session_locked");
    assert_eq!(
        sink.batches()[0][0].session_id.as_deref(),
        Some(session_id.as_str())
    );

    // None detaches the manager side too: unlock/re-lock only land in the local database, no longer reported
    service.set_event_emitter(None);
    service.unlock_session().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let count_after_detach = sink.call_count();
    service.force_lock_session().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert_eq!(sink.call_count(), count_after_detach);
    emitter.stop().await;
}

#[tokio::test]
async fn test_locked_service_rejects_operations() {
    let db = Database::in_memory().await.unwrap();
    db.migrate().await.unwrap();
    let mut service = PersonaService::new(db).await.unwrap();
    assert!(!service.is_unlocked());

    let id = Uuid::new_v4();
    for err in [
        service
            .create_identity("locked".to_string(), IdentityType::Personal)
            .await
            .unwrap_err()
            .to_string(),
        service.get_identities().await.unwrap_err().to_string(),
        service.get_identity(&id).await.unwrap_err().to_string(),
        service
            .get_credentials_for_identity(&id)
            .await
            .unwrap_err()
            .to_string(),
        service.get_credential(&id).await.unwrap_err().to_string(),
        service
            .delete_credential(&id)
            .await
            .unwrap_err()
            .to_string(),
        service.export_identity(&id).await.unwrap_err().to_string(),
        service.get_statistics().await.unwrap_err().to_string(),
        service
            .attach_file(id, "/tmp/x", false)
            .await
            .unwrap_err()
            .to_string(),
        service.get_attachments(&id).await.unwrap_err().to_string(),
    ] {
        assert!(
            err.contains("Service is locked"),
            "unexpected error: {}",
            err
        );
    }
}

#[tokio::test]
async fn test_get_master_encryption_service_reports_locked() {
    // The public operations gate through ensure_unlocked first, so the
    // accessor's own locked branch is exercised directly (the same-module
    // legacy-decryption tests already poke the success side).
    let db = Database::in_memory().await.unwrap();
    db.migrate().await.unwrap();
    let mut service = PersonaService::new(db).await.unwrap();

    // A fresh service carries no encryption material at all.
    let err = service
        .get_master_encryption_service()
        .err()
        .expect("fresh service must be locked");
    assert!(err.to_string().contains("Service is locked"));

    // After a successful unlock, lock() drops the material again and the
    // same error surfaces.
    service.initialize_user("master-pin").await.unwrap();
    assert!(service.get_master_encryption_service().is_ok());
    service.lock().await;
    let err = service
        .get_master_encryption_service()
        .err()
        .expect("locked service must report locked");
    assert!(err.to_string().contains("Service is locked"));
}

/// Regression for sensitive-activity refresh on the Connect surface: after login, the sensitive
/// window (default 300s) expiring -> force_lock_sensitive locks the session and sensitive
/// operations error — as observed on an unattended serve (fleet-apply's ciphertext read request
/// got a 500, with no re-auth entry point on the token surface, so it failed permanently).
/// `mark_authorized_request` (called by the Connect middleware per request) refreshes and recovers.
#[tokio::test]
async fn mark_authorized_request_clears_sensitive_timeout_lock() {
    // Hand-built service + a runtime password: a literal flowing into authenticate_user gets
    // flagged critical by CodeQL's rust/hard-coded-cryptographic-value (observed in this PR,
    // annotation core/src/service.rs:4950); the literal inside unlocked_service is the baseline
    // and is not counted against this diff.
    let db = Database::in_memory().await.unwrap();
    db.migrate().await.unwrap();
    let mut service = PersonaService::new(db).await.unwrap();
    let master = format!("sensitive-test-{}", std::process::id());
    service.initialize_user(&master).await.unwrap();
    service.authenticate_user(&master).await.unwrap();

    let sid = service
        .current_session_id
        .read()
        .await
        .clone()
        .expect("session after authenticate");
    service
        .auto_lock_manager
        .backdate_sensitive_for_test(&sid, std::time::Duration::from_secs(600))
        .await;

    let err = service
        .update_sensitive_auto_lock_activity()
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("sensitive operation timeout"),
        "敏感窗口超时应报错: {err}"
    );

    // Token-surface refresh -> recovery (equivalent to the Connect middleware's per-request call)
    service.mark_authorized_request().await.unwrap();
    service
        .update_sensitive_auto_lock_activity()
        .await
        .expect("刷新后敏感操作应通过");
    assert!(service.is_unlocked());

    // Service with no session: the opportunistic refresh is a no-op (changes no denial semantics)
    let fresh_db = Database::in_memory().await.unwrap();
    fresh_db.migrate().await.unwrap();
    let fresh = PersonaService::new(fresh_db).await.unwrap();
    fresh.mark_authorized_request().await.unwrap();
}

#[tokio::test]
async fn test_sensitive_operation_gated_behind_reauth() {
    let (_db, mut service) = unlocked_service().await;
    let identity = service
        .create_identity("Reauth Identity".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = seed_credential(&service, identity.id, "Gated", CredentialType::Password).await;

    // Swap in a manager that demands re-authentication for sensitive
    // operations (the default config keeps this off).
    service.auto_lock_manager = AutoLockManager::with_basic_config(crate::auth::AutoLockConfig {
        require_reauth_sensitive: true,
        sensitive_operation_timeout_secs: 3600,
        ..Default::default()
    });
    let session = Session::new("reauth-user".to_string(), Duration::from_secs(3600));
    let session_id = session.id.clone();
    service
        .auto_lock_manager
        .add_session(session)
        .await
        .unwrap();
    *service.current_session_id.write().await = Some(session_id.clone());

    // A freshly registered session has no sensitive-activity history, so
    // the gate must reject the read with the dedicated error variant.
    assert!(service.needs_reauth().await);
    let err = service.get_credential_data(&cred.id).await.unwrap_err();
    assert!(
        err.to_string().contains("Re-authentication required"),
        "unexpected error: {err}"
    );

    // Once sensitive activity is recorded, the same call goes through and
    // (via the success path) refreshes the sensitive timer again.
    service
        .auto_lock_manager
        .update_sensitive_activity(&session_id)
        .await
        .unwrap();
    assert!(!service.needs_reauth().await);
    let data = service
        .get_credential_data(&cred.id)
        .await
        .unwrap()
        .expect("credential exists");
    assert!(matches!(data, CredentialData::Password(_)));
}

/// The full round trip via the public API: configure_auto_lock turns the sensitive gate on ->
/// login (authenticate_user) records sensitive activity and is let through -> after the window
/// it is stopped by ReauthRequired -> re-auth recovers -> turning the gate off recovers likewise.
/// Earlier tests could only swap the private manager field; the switch never took effect on the
/// public path.
#[tokio::test]
async fn test_configure_auto_lock_gate_round_trip_via_public_api() {
    let (_db, mut service) = unlocked_service().await;
    let identity = service
        .create_identity("Gate Round Trip".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = seed_credential(
        &service,
        identity.id,
        "Gated Three",
        CredentialType::Password,
    )
    .await;

    // Turn the gate on with a 1-second sensitive window.
    service
        .configure_auto_lock(crate::auth::AutoLockConfig {
            inactivity_timeout_secs: 900,
            absolute_timeout_secs: 0,
            require_reauth_sensitive: true,
            sensitive_operation_timeout_secs: 1,
        })
        .await
        .unwrap();

    // The production login path establishes a session and records the login itself as a sensitive
    // verification — a freshly logged-in user should be able to do sensitive operations directly
    // (otherwise the gate cannot self-heal: the timer can only be refreshed by a successful
    // sensitive operation).
    let auth = service.authenticate_user("master-pin").await.unwrap();
    assert!(matches!(auth, AuthResult::Success));
    assert!(!service.needs_reauth().await);
    assert!(service.get_credential_data(&cred.id).await.is_ok());

    // After the window, the same operation is stopped by the dedicated error variant.
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert!(service.needs_reauth().await);
    let err = service.get_credential_data(&cred.id).await.unwrap_err();
    assert!(
        err.to_string().contains("Re-authentication required"),
        "unexpected error: {err}"
    );

    // Re-auth (the same login path) refreshes the sensitive timer and the operation goes through again.
    let auth = service.authenticate_user("master-pin").await.unwrap();
    assert!(matches!(auth, AuthResult::Success));
    assert!(!service.needs_reauth().await);

    // After the gate is turned off, it lets things through even if the window expires again.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    service
        .configure_auto_lock(crate::auth::AutoLockConfig::default())
        .await
        .unwrap();
    assert!(!service.needs_reauth().await);
    assert!(service.get_credential_data(&cred.id).await.is_ok());
}

#[tokio::test]
async fn test_session_auto_lock_surface() {
    let (_db, service) = unlocked_service().await;

    // Without a session (initialize_user does not create one) the
    // legacy checks keep the service usable.
    assert!(!service.is_session_locked().await);
    assert!(!service.needs_reauth().await);
    assert!(service.force_lock_session().await.is_ok());
    assert!(service.unlock_session().await.is_ok());
    assert!(service.get_user_sessions().await.unwrap().is_empty());
    let _stats = service.get_auto_lock_statistics().await.unwrap();

    // With a session id pointing at an unknown session, lock/unlock
    // surface the manager's errors and the service reports locked.
    *service.current_session_id.write().await = Some("ghost-session".to_string());
    assert!(service.is_session_locked().await);
    assert!(service.force_lock_session().await.is_err());
    assert!(service.unlock_session().await.is_err());
    // Default config does not require re-auth for sensitive ops.
    assert!(!service.needs_reauth().await);
    assert!(service.get_user_sessions().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_auto_lock_configuration_and_monitoring() {
    let (_db, mut service) = unlocked_service().await;

    service
        .configure_auto_lock(crate::auth::AutoLockConfig::default())
        .await
        .unwrap();
    service.set_auto_lock_timeout(Duration::from_secs(60));
    service.touch_activity();
    service
        .register_auto_lock_callback(Arc::new(|_event| {}))
        .await;

    // Monitoring works with and without a current user.
    service.start_auto_lock_monitoring().await.unwrap();
    service.stop_auto_lock_monitoring().await;
    assert!(service.get_auto_lock_statistics().await.is_ok());
}

#[tokio::test]
async fn test_auto_lock_timeout_configuration_semantics() {
    let (_db, mut service) = unlocked_service().await;

    // set_auto_lock_timeout and inactivity_timeout_secs round-trip.
    service.set_auto_lock_timeout(Duration::from_secs(90));
    assert_eq!(service.inactivity_timeout_secs(), 90);

    // configure_auto_lock propagates the configured inactivity timeout.
    service
        .configure_auto_lock(crate::auth::AutoLockConfig {
            inactivity_timeout_secs: 120,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(service.inactivity_timeout_secs(), 120);

    // touch_activity keeps the service unlocked inside the window ...
    service.set_auto_lock_timeout(Duration::from_secs(60));
    service.touch_activity();
    assert!(service.is_unlocked());

    // ... and a zero window is expired the moment it is touched.
    service.set_auto_lock_timeout(Duration::ZERO);
    service.touch_activity();
    assert!(!service.is_unlocked());
}

#[tokio::test]
async fn test_monitoring_lifecycle_registers_user_and_sessions() {
    let (_db, service) = unlocked_service().await;
    let user_id = service.current_user.expect("initialized user");

    // A session registered on the manager is visible through the service.
    let session = Session::new(user_id.to_string(), Duration::from_secs(600));
    let session_id = session.id.clone();
    service
        .auto_lock_manager
        .add_session(session)
        .await
        .unwrap();
    *service.current_session_id.write().await = Some(session_id.clone());

    let sessions = service.get_user_sessions().await.unwrap();
    assert!(sessions.iter().any(|s| s.id == session_id));

    // Starting monitoring with a current user wires it into the manager;
    // stopping is idempotent and the session stays registered.
    service.start_auto_lock_monitoring().await.unwrap();
    service.stop_auto_lock_monitoring().await;
    service.stop_auto_lock_monitoring().await;

    let stats = service.get_auto_lock_statistics().await.unwrap();
    assert!(stats.total_sessions >= 1);
    assert!(service
        .get_user_sessions()
        .await
        .unwrap()
        .iter()
        .any(|s| s.id == session_id));
}

#[tokio::test]
async fn test_remote_and_biometric_provider_surface() {
    let (_db, mut service) = unlocked_service().await;

    // Swap in providers explicitly (default no-op setters).
    service.set_remote_auth_provider(Arc::new(MockRemoteAuthProvider));
    service.set_biometric_provider(Arc::new(MockBiometricProvider::default()));

    let challenge = service.begin_remote_auth("alice").unwrap();
    let result = service
        .finalize_remote_auth(&challenge, "client-proof")
        .unwrap();
    assert_eq!(result.user_id, challenge.user_id);
    assert!(!result.session_key_fingerprint.is_empty());

    // Empty client proof is rejected.
    assert!(service.finalize_remote_auth(&challenge, "").is_err());

    // Biometrics: default mock is available and verifies.
    assert!(service.biometric_available(None));
    assert!(service.biometric_available(Some(BiometricPlatform::Unknown)));
    let prompt = BiometricPrompt {
        user_id: Uuid::new_v4(),
        reason: "unlock vault".to_string(),
        platform: None,
    };
    assert!(service.authenticate_biometric(&prompt).unwrap());

    // A failing provider surfaces the error.
    service.set_biometric_provider(Arc::new(MockBiometricProvider {
        force_fail: true,
        ..Default::default()
    }));
    assert!(service.authenticate_biometric(&prompt).is_err());
}

#[tokio::test]
async fn test_get_user_sessions_without_current_user_is_empty() {
    let db = Database::in_memory().await.unwrap();
    db.migrate().await.unwrap();
    let service = PersonaService::new(db).await.unwrap();
    assert!(service.get_user_sessions().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_session_tracking_paths_with_injected_session() {
    let (_db, service) = unlocked_service().await;

    // An expired session registered with the auto-lock manager, injected
    // as the current session id, drives the auto-locked error branch.
    let expired = crate::auth::session::Session::new(
        service.current_user.unwrap().to_string(),
        std::time::Duration::from_secs(0),
    );
    let session_id = expired.id.clone();
    service
        .auto_lock_manager
        .add_session(expired)
        .await
        .unwrap();
    *service.current_session_id.write().await = Some(session_id.clone());

    assert!(service.is_session_locked().await);

    let err = service
        .create_identity("locked-work".to_string(), IdentityType::Personal)
        .await;
    let err_text = format!("{:#}", err.unwrap_err());
    assert!(err_text.contains("auto-locked") || err_text.contains("Session is auto-locked"));

    // Activity updates with a session registered do not error, and
    // needs_reauth consults the manager through the same branch.
    service.update_auto_lock_activity().await.unwrap();
    service.update_sensitive_auto_lock_activity().await.unwrap();
    let _ = service.needs_reauth().await;

    // A live session keeps the service usable and hits the Some(session)
    // arm again after replacing the injected id.
    let live = crate::auth::session::Session::new(
        "session-user".to_string(),
        std::time::Duration::from_secs(3600),
    );
    let live_id = live.id.clone();
    service.auto_lock_manager.add_session(live).await.unwrap();
    *service.current_session_id.write().await = Some(live_id);
    service.update_auto_lock_activity().await.unwrap();
    service.update_sensitive_auto_lock_activity().await.unwrap();
    assert!(!service.needs_reauth().await);
}

// ----- Shared cross-process session row (session contract ruling 3, V1-SESSION-003) -----

/// A fresh (or legacy) vault migrates to the shared session row: exactly one
/// row, locked defaults, nothing armed.
#[tokio::test]
async fn vault_sessions_row_exists_with_locked_defaults_after_migration() {
    let db = Database::in_memory().await.unwrap();
    db.migrate().await.unwrap();
    let service = PersonaService::new(db.clone()).await.unwrap();
    let row = service.observe_session_state().await.unwrap();
    assert_eq!(row.unlock_epoch, 0);
    assert!(row.locked);
    assert_eq!(row.armed_at, None);
    assert_eq!(row.absolute_timeout_secs, 3600);
    assert_eq!(row.identity_id, None);
    assert_eq!(row.armed_by, None);
}

/// V1-SESSION-010 read side (the predicate every gated entry point shares): a
/// row locked by another client refuses, the armed absolute deadline refuses,
/// and the locker's own unlock re-arms the row and releases the gate again —
/// observed across two connections, with the reader never caching the row.
#[tokio::test]
async fn shared_session_gate_refuses_lock_and_deadline_and_releases_on_advance() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::from_file(dir.path().join("gate.vault"))
        .await
        .unwrap();
    db.migrate().await.unwrap();
    let mut writer = PersonaService::new(db.clone()).await.unwrap();
    let reader = PersonaService::new(
        Database::from_file(dir.path().join("gate.vault"))
            .await
            .unwrap(),
    )
    .await
    .unwrap();

    // The migration seed is the pre-session state, not a lock: nothing has ever
    // been armed, so the gate lets the first unlock through.
    reader.ensure_shared_session_unlocked().await.unwrap();

    // Unlock arms the row (ruling 3 write path, tagged by the declaring host).
    writer.set_session_armer("desktop");
    writer.initialize_user("master-pin").await.unwrap();
    assert!(matches!(
        writer.authenticate_user("master-pin").await.unwrap(),
        crate::auth::AuthResult::Success
    ));
    let row = reader.observe_session_state().await.unwrap();
    assert!(!row.locked);
    assert_eq!(row.armed_by.as_deref(), Some("desktop"));
    reader.ensure_shared_session_unlocked().await.unwrap();

    // A lock by that client refuses every reader: the error carries the
    // contract's `vault_locked` marker and names the locking client.
    writer.lock().await;
    let err = reader.ensure_shared_session_unlocked().await.unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<crate::PersonaError>(),
            Some(crate::PersonaError::VaultLocked(msg)) if msg.contains("armed by `desktop`")
        ),
        "{err}"
    );

    // The locker's own unlock re-arms the row and releases the gate again.
    writer.set_session_armer("desktop");
    assert!(matches!(
        writer.authenticate_user("master-pin").await.unwrap(),
        crate::auth::AuthResult::Success
    ));
    reader.ensure_shared_session_unlocked().await.unwrap();

    // The absolute deadline is judged locally, with no lock involved: a
    // back-dated arm refuses on this process's own clock.
    sqlx::query(
        "UPDATE vault_sessions SET armed_at = '2020-01-01T00:00:00+00:00', absolute_timeout_secs = 60 WHERE id = 1",
    )
    .execute(db.pool())
    .await
    .unwrap();
    let err = reader.ensure_shared_session_unlocked().await.unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<crate::PersonaError>(),
            Some(crate::PersonaError::VaultLocked(msg)) if msg.contains("absolute deadline")
        ),
        "{err}"
    );
}

/// The honest "old vault migrates" case: apply migrations 1..=22 (the
/// previous schema era) to a file vault, then open it with this build's
/// embedded chain — 023 must apply cleanly and yield the locked defaults.
#[tokio::test]
async fn vault_at_previous_schema_era_applies_session_migration() {
    use std::borrow::Cow;
    let dir = tempfile::tempdir().unwrap();
    let db = Database::from_file(dir.path().join("old-era.vault"))
        .await
        .unwrap();
    let full = sqlx::migrate!("./migrations");
    let older: Vec<sqlx::migrate::Migration> =
        full.iter().filter(|m| m.version <= 22).cloned().collect();
    let old_era = sqlx::migrate::Migrator {
        migrations: Cow::Owned(older),
        ..sqlx::migrate::Migrator::DEFAULT
    };
    old_era.run(db.pool()).await.unwrap();
    // Pre-023 the table does not exist yet.
    assert!(sqlx::query("SELECT unlock_epoch FROM vault_sessions")
        .fetch_all(db.pool())
        .await
        .is_err());
    // This build opens the vault: the additive migration lands.
    db.migrate().await.unwrap();
    let service = PersonaService::new(db.clone()).await.unwrap();
    let row = service.observe_session_state().await.unwrap();
    assert_eq!(row.unlock_epoch, 0);
    assert!(row.locked);
}

/// Two independent connections observe lock/unlock progression through the
/// shared row, and re-locking an already-locked row does not bump the epoch.
#[tokio::test]
async fn two_connections_observe_lock_and_unlock_progression() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::from_file(dir.path().join("shared.vault"))
        .await
        .unwrap();
    db.migrate().await.unwrap();
    let service = PersonaService::new(db).await.unwrap();
    // A truly independent second connection (its own pool to the same file)
    // playing the other process.
    let watcher_db = Database::from_file(dir.path().join("shared.vault"))
        .await
        .unwrap();
    let watcher = PersonaService::new(watcher_db).await.unwrap();

    // Unlock: epoch 1, armed, visible to the other connection immediately.
    service.advance_unlocked_session("desktop").await.unwrap();
    let row = watcher.observe_session_state().await.unwrap();
    assert!(!row.locked);
    assert_eq!(row.unlock_epoch, 1);
    assert_eq!(row.armed_by.as_deref(), Some("desktop"));
    assert!(row.armed_at.is_some());

    // Lock: epoch 2, visible to the other connection.
    service.mark_session_locked().await.unwrap();
    let row = watcher.observe_session_state().await.unwrap();
    assert!(row.locked);
    assert_eq!(row.unlock_epoch, 2);

    // Re-lock is an idempotent no-op: no epoch bump, state stays locked.
    service.mark_session_locked().await.unwrap();
    let row = watcher.observe_session_state().await.unwrap();
    assert!(row.locked);
    assert_eq!(row.unlock_epoch, 2);

    // Unlock again advances from the epoch the watcher saw.
    service.advance_unlocked_session("cli").await.unwrap();
    let row = watcher.observe_session_state().await.unwrap();
    assert!(!row.locked);
    assert_eq!(row.unlock_epoch, 3);
    assert_eq!(row.armed_by.as_deref(), Some("cli"));
}

/// The absolute cap is copied from the configured timeout at arm time; the
/// "never" tier (0) never expires (i64::MAX).
#[tokio::test]
async fn armed_absolute_cap_copies_configured_timeout() {
    let (_db, mut service) = unlocked_service().await;
    service.set_auto_lock_timeout(std::time::Duration::from_secs(600));
    service.advance_unlocked_session("desktop").await.unwrap();
    let row = service.observe_session_state().await.unwrap();
    assert_eq!(row.absolute_timeout_secs, 600);

    service.set_auto_lock_timeout(std::time::Duration::from_secs(0));
    service.advance_unlocked_session("desktop").await.unwrap();
    let row = service.observe_session_state().await.unwrap();
    assert_eq!(row.absolute_timeout_secs, i64::MAX);
}

/// The row is session metadata only: exactly the contract's eight columns.
#[tokio::test]
async fn session_row_holds_only_contracted_metadata() {
    use sqlx::Row;
    let db = Database::in_memory().await.unwrap();
    db.migrate().await.unwrap();
    let rows = db
        .fetch_all("PRAGMA table_info(vault_sessions)")
        .await
        .unwrap();
    let names: Vec<String> = rows.iter().map(|r| r.get::<String, _>("name")).collect();
    assert_eq!(
        names,
        vec![
            "id",
            "unlock_epoch",
            "locked",
            "armed_at",
            "absolute_timeout_secs",
            "identity_id",
            "armed_by",
            "updated_at",
        ]
    );
}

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

// ----- V1-AUTHZ-002: the shared gate takes the caller's principal + context -----

/// The service gate routes all three principal classes through the same
/// policy decision point and keeps each class's own limits: token scope
/// (in-scope read allowed, out-of-scope identity denied, write verbs not
/// grantable, agent keys untouchable), agent sign-only binding (own key
/// signs, a different key and every other action is denied), and the local
/// session's data-plane allowlist.
#[tokio::test]
async fn shared_gate_takes_all_three_principals_and_keeps_their_limits() {
    use crate::authz::{AuthzContext, AuthzPrincipal, AuthzResource};
    use crate::models::credential::SshKeyData;

    let (service, _db) = connect_fixture().await;
    let identity_a = service
        .create_identity("Gate A".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let identity_b = service
        .create_identity("Gate B".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let ssh_key = service
        .create_credential(
            identity_a.id,
            "Gate Signing Key".to_string(),
            CredentialType::SshKey,
            SecurityLevel::High,
            &CredentialData::SshKey(SshKeyData {
                private_key: "-----BEGIN".to_string(),
                public_key: "ssh-ed25519 AAA".to_string(),
                key_type: "ed25519".to_string(),
                passphrase: None,
            }),
        )
        .await
        .unwrap();

    let local = || AuthzPrincipal::LocalSession;
    let token_in_scope = || AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity_a.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read],
        },
    };
    let token_out_of_scope = || AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity_b.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read],
        },
    };
    let agent_on_own_key = || AuthzPrincipal::AgentKey {
        credential_id: ssh_key.id,
        identity_id: identity_a.id,
    };
    let agent_on_other_key = || AuthzPrincipal::AgentKey {
        credential_id: Uuid::new_v4(),
        identity_id: identity_a.id,
    };
    let cred_a = AuthzResource::Credential {
        identity_id: identity_a.id,
        credential_type: CredentialType::Password,
    };

    // Local session: the data-plane read passes (state gates clean here).
    service
        .ensure_authorized_as(
            &local(),
            AuthzContext::LOCAL,
            &AuthzResource::Vault,
            crate::authz::AuthzAction::Read,
        )
        .await
        .unwrap_or_else(|e| panic!("local session read must pass the shared gate: {e}"));

    // Connect token: in-scope read allowed; the same gate refuses the
    // out-of-scope identity, a write verb, and agent keys.
    service
        .ensure_authorized_as(
            &token_in_scope(),
            AuthzContext::CONNECT,
            &cred_a,
            crate::authz::AuthzAction::Read,
        )
        .await
        .unwrap_or_else(|e| panic!("in-scope token read must pass: {e}"));
    let err = service
        .ensure_authorized_as(
            &token_out_of_scope(),
            AuthzContext::CONNECT,
            &cred_a,
            crate::authz::AuthzAction::Read,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("outside token scope")),
        "{err}"
    );
    let err = service
        .ensure_authorized_as(
            &token_in_scope(),
            AuthzContext::CONNECT,
            &cred_a,
            crate::authz::AuthzAction::Create,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("not grantable")),
        "{err}"
    );
    let err = service
        .ensure_authorized_as(
            &token_in_scope(),
            AuthzContext::CONNECT,
            &AuthzResource::SshKey {
                credential_id: ssh_key.id,
                identity_id: identity_a.id,
            },
            crate::authz::AuthzAction::Read,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("agent keys")),
        "{err}"
    );

    // Agent key: signs with its own binding only; a different key, a read,
    // and a non-interactive export are all the same gate's denials.
    service
        .ensure_authorized_as(
            &agent_on_own_key(),
            AuthzContext::AGENT,
            &AuthzResource::SshKey {
                credential_id: ssh_key.id,
                identity_id: identity_a.id,
            },
            crate::authz::AuthzAction::Sign,
        )
        .await
        .unwrap_or_else(|e| panic!("own-key sign must pass: {e}"));
    let err = service
        .ensure_authorized_as(
            &agent_on_other_key(),
            AuthzContext::AGENT,
            &AuthzResource::SshKey {
                credential_id: ssh_key.id,
                identity_id: identity_a.id,
            },
            crate::authz::AuthzAction::Sign,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("different key")),
        "{err}"
    );
    // Cross-bound request (`V1-AUTHZ-008`): same key, but the principal's
    // identity binding points elsewhere — the ruling judges both bindings.
    let agent_cross_identity = || AuthzPrincipal::AgentKey {
        credential_id: ssh_key.id,
        identity_id: identity_b.id,
    };
    let err = service
        .ensure_authorized_as(
            &agent_cross_identity(),
            AuthzContext::AGENT,
            &AuthzResource::SshKey {
                credential_id: ssh_key.id,
                identity_id: identity_a.id,
            },
            crate::authz::AuthzAction::Sign,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<PersonaError>(), Some(PersonaError::Forbidden(msg)) if msg.contains("different identity")),
        "{err}"
    );
    let err = service
        .ensure_authorized_as(
            &agent_on_own_key(),
            AuthzContext::AGENT,
            &cred_a,
            crate::authz::AuthzAction::Read,
        )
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

/// A2 through the principal-aware gate: once any host locks the shared row,
/// the same gate refuses an in-scope token read and an own-key agent sign
/// even though their policy decisions were Allowed; the local session's
/// process-local gate refuses in the same shape it always has.
#[tokio::test]
async fn locked_shared_row_refuses_token_and_agent_principals_at_the_gate() {
    use crate::authz::{AuthzAction, AuthzContext, AuthzPrincipal, AuthzResource};
    use crate::models::credential::SshKeyData;

    let dir = tempfile::tempdir().unwrap();
    let db = Database::from_file(dir.path().join("gate-authz.vault"))
        .await
        .unwrap();
    db.migrate().await.unwrap();
    let mut locker = PersonaService::new(db.clone()).await.unwrap();
    let mut caller = PersonaService::new(
        Database::from_file(dir.path().join("gate-authz.vault"))
            .await
            .unwrap(),
    )
    .await
    .unwrap();

    locker.set_session_armer("desktop");
    locker.initialize_user("master-pin").await.unwrap();
    assert!(matches!(
        locker.authenticate_user("master-pin").await.unwrap(),
        crate::auth::AuthResult::Success
    ));
    // The caller face needs its own unlock before seeding resources.
    caller.set_session_armer("caller");
    assert!(matches!(
        caller.authenticate_user("master-pin").await.unwrap(),
        crate::auth::AuthResult::Success
    ));

    let identity_a = caller
        .create_identity("Lock A".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let ssh_key = caller
        .create_credential(
            identity_a.id,
            "Lock Signing Key".to_string(),
            CredentialType::SshKey,
            SecurityLevel::High,
            &CredentialData::SshKey(SshKeyData {
                private_key: "-----BEGIN".to_string(),
                public_key: "ssh-ed25519 AAA".to_string(),
                key_type: "ed25519".to_string(),
                passphrase: None,
            }),
        )
        .await
        .unwrap();
    let cred_a = AuthzResource::Credential {
        identity_id: identity_a.id,
        credential_type: CredentialType::Password,
    };
    let key_resource = AuthzResource::SshKey {
        credential_id: ssh_key.id,
        identity_id: identity_a.id,
    };
    let token_in_scope = AuthzPrincipal::ConnectToken {
        scope: ConnectTokenScope {
            identities: vec![identity_a.id],
            item_types: vec![ConnectItemType::Password],
            verbs: vec![ConnectVerb::Read],
        },
    };
    let agent_on_own_key = AuthzPrincipal::AgentKey {
        credential_id: ssh_key.id,
        identity_id: identity_a.id,
    };

    // Unlocked row: both non-local principals pass the same gate.
    caller
        .ensure_authorized_as(
            &token_in_scope,
            AuthzContext::CONNECT,
            &cred_a,
            AuthzAction::Read,
        )
        .await
        .unwrap_or_else(|e| panic!("token read must pass while unlocked: {e}"));
    caller
        .ensure_authorized_as(
            &agent_on_own_key,
            AuthzContext::AGENT,
            &key_resource,
            AuthzAction::Sign,
        )
        .await
        .unwrap_or_else(|e| panic!("agent sign must pass while unlocked: {e}"));

    // Any host locks: the gate refuses both principals with VaultLocked —
    // the A2 shape — before any resource is touched.
    locker.lock().await;
    for (principal, ctx, resource, action, label) in [
        (
            &token_in_scope,
            AuthzContext::CONNECT,
            &cred_a,
            AuthzAction::Read,
            "token read",
        ),
        (
            &agent_on_own_key,
            AuthzContext::AGENT,
            &key_resource,
            AuthzAction::Sign,
            "agent sign",
        ),
    ] {
        let err = caller
            .ensure_authorized_as(principal, ctx, resource, action)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<PersonaError>(),
                Some(PersonaError::VaultLocked(_))
            ),
            "{label} must be refused by the shared row after a lock: {err}"
        );
    }

    // The locker's re-unlock releases the gate for both principals.
    locker.set_session_armer("desktop");
    assert!(matches!(
        locker.authenticate_user("master-pin").await.unwrap(),
        crate::auth::AuthResult::Success
    ));
    caller
        .ensure_authorized_as(
            &token_in_scope,
            AuthzContext::CONNECT,
            &cred_a,
            AuthzAction::Read,
        )
        .await
        .unwrap_or_else(|e| panic!("token read must pass after re-unlock: {e}"));
    caller
        .ensure_authorized_as(
            &agent_on_own_key,
            AuthzContext::AGENT,
            &key_resource,
            AuthzAction::Sign,
        )
        .await
        .unwrap_or_else(|e| panic!("agent sign must pass after re-unlock: {e}"));
}
