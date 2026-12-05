use super::*;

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
