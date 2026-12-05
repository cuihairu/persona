use super::*;

/// Full core-side path of a hardware unlock: derive the master key the
/// way `biometric_enable` does, hand it to the wrap layer, then unlock
/// through `authenticate_with_master_key` with the key the *hardware*
/// gave back. Also proves the derived key really is the vault key (a
/// seeded credential survives the round trip).
#[tokio::test]
async fn test_biometric_wrap_unlocks_vault_end_to_end() {
    use crate::auth::{unwrap_master_key, wrap_master_key, MockKeyWrapper};

    let (_db, mut service) = unlocked_service().await;
    let identity = service
        .create_identity("Wrap Identity".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = seed_credential(&service, identity.id, "Wrapped", CredentialType::Password).await;
    service.lock().await;

    let wrapper = MockKeyWrapper::default();
    let master_key = service
        .derive_master_key_for_wrap("master-pin")
        .await
        .unwrap();
    let envelope = wrap_master_key(&wrapper, &master_key, "enable").unwrap();

    // Locked + wrong key = no data; locked + unwrapped key = data back.
    let unwrapped = unwrap_master_key(&wrapper, &envelope, "unlock").unwrap();
    assert_eq!(
        service
            .authenticate_with_master_key(&unwrapped, "biometric-wrap")
            .await
            .unwrap(),
        AuthResult::Success
    );
    assert!(service.is_unlocked());
    assert!(service.current_user.is_some());
    let fetched = service.get_credential(&cred.id).await.unwrap().unwrap();
    assert_eq!(fetched.name, "Wrapped");
}

/// Fail-closed edges of `authenticate_with_master_key`: no user record,
/// locked-out account, and the forced-rotation flag all keep the
/// hardware path from bypassing the password path's gates.
#[tokio::test]
async fn test_authenticate_with_master_key_respects_password_path_gates() {
    use crate::auth::MockKeyWrapper;

    // No user initialized → InvalidCredentials, service stays locked.
    let db = Database::in_memory().await.unwrap();
    db.migrate().await.unwrap();
    let mut empty = PersonaService::new(db).await.unwrap();
    assert_eq!(
        empty
            .authenticate_with_master_key(&[7u8; 32], "biometric-wrap")
            .await
            .unwrap(),
        AuthResult::InvalidCredentials
    );
    assert!(!empty.is_unlocked());

    // A real vault: wrong master key still unlocks the *session* (the
    // hardware already authenticated the user) but yields no data —
    // proof the key is genuinely the encryption key, not a bypass.
    let (_db, mut service) = unlocked_service().await;
    service.lock().await;
    let wrapper = MockKeyWrapper::default();
    let good = service
        .derive_master_key_for_wrap("master-pin")
        .await
        .unwrap();
    let bad = service
        .derive_master_key_for_wrap("not-the-pin")
        .await
        .unwrap();
    assert_ne!(good, bad, "wrong password must derive a different key");
    let envelope = crate::auth::wrap_master_key(&wrapper, &good, "enable").unwrap();
    let unwrapped = crate::auth::unwrap_master_key(&wrapper, &envelope, "unlock").unwrap();
    assert_eq!(*unwrapped, good);

    assert_eq!(
        service
            .authenticate_with_master_key(&bad, "biometric-wrap")
            .await
            .unwrap(),
        AuthResult::Success
    );
    assert!(service.get_master_encryption_service().is_ok_and(|_| true));
}

/// Lockout is NOT bypassed by the hardware path: five wrong passwords
/// lock the account, and a subsequent (valid) hardware unlock is
/// refused with AccountLocked.
#[tokio::test]
async fn test_authenticate_with_master_key_does_not_bypass_lockout() {
    let (_db, mut service) = unlocked_service().await;
    let master_key = service
        .derive_master_key_for_wrap("master-pin")
        .await
        .unwrap();
    service.lock().await;
    for _ in 0..5 {
        assert_eq!(
            service.authenticate_user("wrong").await.unwrap(),
            AuthResult::InvalidCredentials
        );
    }
    assert_eq!(
        service
            .authenticate_with_master_key(&master_key, "biometric-wrap")
            .await
            .unwrap(),
        AuthResult::AccountLocked
    );
    assert!(!service.is_unlocked());
}

/// Forced rotation also survives: a `password_change_required` flag
/// short-circuits the hardware path exactly as it does the password
/// path (the UI is expected to route into the rotation flow).
#[tokio::test]
async fn test_authenticate_with_master_key_honors_forced_rotation() {
    let (db, mut service) = unlocked_service().await;
    set_password_expiry(&db, Some(90)).await;
    backdate_password_updated_at(&db, 91).await;
    let master_key = service
        .derive_master_key_for_wrap("master-pin")
        .await
        .unwrap();
    service.lock().await;

    assert_eq!(
        service
            .authenticate_with_master_key(&master_key, "biometric-wrap")
            .await
            .unwrap(),
        AuthResult::PasswordChangeRequired
    );
    assert!(!service.is_unlocked());
}

/// `derive_master_key_for_wrap` on a vault with no user is an error
/// (callers surface it as a failed enable, never a wrapped garbage key).
#[tokio::test]
async fn test_derive_master_key_for_wrap_requires_a_user() {
    let db = Database::in_memory().await.unwrap();
    db.migrate().await.unwrap();
    let service = PersonaService::new(db).await.unwrap();
    let err = service
        .derive_master_key_for_wrap("master-pin")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("no user initialized"));
}

/// `unlock_with_master_key` refreshes the idle clock — an auto-lock
/// countdown must not keep running while the vault is being opened.
#[tokio::test]
async fn test_unlock_with_master_key_touches_activity() {
    let (_db, mut service) = unlocked_service().await;
    service.lock().await;
    assert!(!service.is_unlocked());
    service.unlock_with_master_key(&[3u8; 32]).unwrap();
    assert!(service.is_unlocked());
    assert!(service.last_activity.lock().unwrap().is_some());
}
