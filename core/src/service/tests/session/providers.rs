use super::*;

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
