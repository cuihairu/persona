use super::*;

#[tokio::test]
async fn new_vault_records_the_kdf_floor() {
    let (_db, service) = unlocked_service().await;
    assert_eq!(
        service
            .user_auth_repo
            .get_first()
            .await
            .unwrap()
            .unwrap()
            .kdf_iterations,
        MASTER_KEY_PBKDF2_ITERATIONS
    );
}

#[tokio::test]
async fn legacy_kdf_vault_upgrades_on_unlock_without_losing_data() {
    let (_db, mut service) = unlocked_service().await;
    let identity = service
        .create_identity("Legacy".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let credential =
        seed_credential(&service, identity.id, "Google", CredentialType::Password).await;

    let before = service.user_auth_repo.get_first().await.unwrap().unwrap();
    downgrade_to_legacy_kdf(&service).await;
    assert_eq!(
        service
            .user_auth_repo
            .get_first()
            .await
            .unwrap()
            .unwrap()
            .kdf_iterations,
        crate::crypto::LEGACY_MASTER_KEY_PBKDF2_ITERATIONS
    );

    // One unlock re-derives at the legacy count, re-wraps, then advances
    // the stored count — password and salt stay put.
    assert_eq!(
        service.authenticate_user("master-pin").await.unwrap(),
        AuthResult::Success
    );

    let upgraded = service.user_auth_repo.get_first().await.unwrap().unwrap();
    assert_eq!(upgraded.kdf_iterations, MASTER_KEY_PBKDF2_ITERATIONS);
    assert_eq!(upgraded.master_key_salt, before.master_key_salt);
    assert!(upgraded.verify_master_password("master-pin").unwrap());
    assert!(!upgraded.verify_master_password("old-pin").unwrap());

    assert_password_credential(
        service
            .get_credential_data(&credential.id)
            .await
            .unwrap()
            .unwrap(),
    );
}

#[tokio::test]
async fn second_unlock_after_kdf_upgrade_is_a_noop() {
    let (_db, mut service) = unlocked_service().await;
    let identity = service
        .create_identity("Legacy".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let credential =
        seed_credential(&service, identity.id, "Google", CredentialType::Password).await;
    downgrade_to_legacy_kdf(&service).await;

    assert_eq!(
        service.authenticate_user("master-pin").await.unwrap(),
        AuthResult::Success
    );
    assert_eq!(
        service
            .user_auth_repo
            .get_first()
            .await
            .unwrap()
            .unwrap()
            .kdf_iterations,
        MASTER_KEY_PBKDF2_ITERATIONS
    );
    let stored = service
        .get_credential(&credential.id)
        .await
        .unwrap()
        .unwrap();

    // At the floor the fast path runs: no re-wrap, no envelope rewrite.
    assert_eq!(
        service.authenticate_user("master-pin").await.unwrap(),
        AuthResult::Success
    );
    let stored_after = service
        .get_credential(&credential.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.encrypted_data, stored_after.encrypted_data);
    assert_eq!(stored.wrapped_item_key, stored_after.wrapped_item_key);
    assert_eq!(
        service
            .user_auth_repo
            .get_first()
            .await
            .unwrap()
            .unwrap()
            .kdf_iterations,
        MASTER_KEY_PBKDF2_ITERATIONS
    );

    assert_password_credential(
        service
            .get_credential_data(&credential.id)
            .await
            .unwrap()
            .unwrap(),
    );
}

#[tokio::test]
async fn change_master_password_rotates_and_upgrades_a_legacy_vault() {
    let (_db, mut service) = unlocked_service().await;
    let identity = service
        .create_identity("Legacy".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let credential =
        seed_credential(&service, identity.id, "Rotated", CredentialType::Password).await;
    downgrade_to_legacy_kdf(&service).await;

    service
        .change_master_password("master-pin", "rotated-pin")
        .await
        .unwrap();

    let rotated = service.user_auth_repo.get_first().await.unwrap().unwrap();
    assert_eq!(rotated.kdf_iterations, MASTER_KEY_PBKDF2_ITERATIONS);
    assert!(rotated.verify_master_password("rotated-pin").unwrap());
    assert!(!rotated.verify_master_password("master-pin").unwrap());

    // The unlocked path swaps the in-memory key, so the credential reads
    // back under the new password.
    assert_password_credential(
        service
            .get_credential_data(&credential.id)
            .await
            .unwrap()
            .unwrap(),
    );

    // A fresh unlock goes straight to the upgraded count.
    service.force_lock_session().await.unwrap();
    assert_eq!(
        service.authenticate_user("rotated-pin").await.unwrap(),
        AuthResult::Success
    );
    assert_eq!(
        service.authenticate_user("master-pin").await.unwrap(),
        AuthResult::InvalidCredentials
    );
}

#[tokio::test]
async fn upgraded_kdf_count_survives_a_restart() {
    let (db, mut service) = unlocked_service().await;
    let identity = service
        .create_identity("Legacy".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let credential =
        seed_credential(&service, identity.id, "Google", CredentialType::Password).await;
    downgrade_to_legacy_kdf(&service).await;
    assert_eq!(
        service.authenticate_user("master-pin").await.unwrap(),
        AuthResult::Success
    );
    let wrapped = service
        .get_credential(&credential.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        service
            .user_auth_repo
            .get_first()
            .await
            .unwrap()
            .unwrap()
            .kdf_iterations,
        MASTER_KEY_PBKDF2_ITERATIONS
    );

    // A brand-new service over the same database must read the upgraded
    // count from the row and unlock without a second re-wrap.
    let mut restarted = PersonaService::new(db).await.unwrap();
    assert_eq!(
        restarted.authenticate_user("master-pin").await.unwrap(),
        AuthResult::Success
    );
    let stored = restarted
        .get_credential(&credential.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(wrapped.encrypted_data, stored.encrypted_data);
    assert_eq!(wrapped.wrapped_item_key, stored.wrapped_item_key);
    assert_password_credential(
        restarted
            .get_credential_data(&credential.id)
            .await
            .unwrap()
            .unwrap(),
    );
}

#[tokio::test]
async fn count_wrapped_under_the_wrong_master_key_fails_closed() {
    // Torn rotation: rows already rewrapped under the floor while the
    // stored count still claims the legacy figure. Unlock must error out
    // rather than derive the legacy key, unwrap garbage, and hand back
    // ciphertext. (Both real paths commit the count inside the same
    // transaction as the rewrap; this guards the invariant from a future
    // non-transactional writer.)
    let (_db, mut service) = unlocked_service().await;
    let identity = service
        .create_identity("Legacy".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    seed_credential(&service, identity.id, "Google", CredentialType::Password).await;
    downgrade_to_legacy_kdf(&service).await;

    let user_auth = service.user_auth_repo.get_first().await.unwrap().unwrap();
    let salt = user_auth.get_master_key_salt().unwrap();
    service
        .rewrap_all_item_keys(
            &service
                .master_key_service
                .create_encryption_service_with_iterations(
                    "master-pin",
                    &salt,
                    user_auth.kdf_iterations,
                ),
            &service
                .master_key_service
                .create_encryption_service("master-pin", &salt),
            &user_auth,
        )
        .await
        .unwrap();
    assert_eq!(
        service
            .user_auth_repo
            .get_first()
            .await
            .unwrap()
            .unwrap()
            .kdf_iterations,
        crate::crypto::LEGACY_MASTER_KEY_PBKDF2_ITERATIONS
    );
    service.force_lock_session().await.unwrap();

    let err = service
        .authenticate_user("master-pin")
        .await
        .expect_err("a torn rotation must fail closed");
    assert!(
        matches!(
            err.downcast_ref::<PersonaError>(),
            Some(PersonaError::CryptographicError(_))
        ),
        "expected a cryptographic error, got: {err}"
    );
}
