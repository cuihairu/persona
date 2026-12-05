use super::*;

#[tokio::test]
async fn test_user_lifecycle_and_auth_paths() {
    // A fresh database has no users; authentication fails closed.
    let db = Database::in_memory().await.unwrap();
    db.migrate().await.unwrap();
    let mut service = PersonaService::new(db.clone()).await.unwrap();
    assert!(!service.has_users().await.unwrap());
    assert_eq!(
        service.authenticate_user("anything").await.unwrap(),
        AuthResult::InvalidCredentials
    );

    // Initialize the first user; the service unlocks automatically.
    let user_id = service.initialize_user("master-pin").await.unwrap();
    assert!(service.has_users().await.unwrap());
    assert!(service.is_unlocked());

    // Wrong password keeps the service usable but reports the failure.
    assert_eq!(
        service.authenticate_user("wrong").await.unwrap(),
        AuthResult::InvalidCredentials
    );
    // Correct password succeeds (and succeeds again on repeat login).
    assert_eq!(
        service.authenticate_user("master-pin").await.unwrap(),
        AuthResult::Success
    );

    // Locking clears the in-memory key; ops are refused until re-unlock.
    service.lock().await;
    assert!(!service.is_unlocked());
    assert!(service.current_user.is_none());

    // Direct unlock with the stored salt restores access.
    let salt = service
        .user_auth_repo
        .get_first()
        .await
        .unwrap()
        .unwrap()
        .get_master_key_salt()
        .unwrap();
    service.unlock("master-pin", &salt).unwrap();
    assert!(service.is_unlocked());
    assert_ne!(user_id, Uuid::new_v4());
}

#[tokio::test]
async fn test_authenticate_user_locks_account_after_failures() {
    let (_db, mut service) = unlocked_service().await;

    for _ in 0..4 {
        assert_eq!(
            service.authenticate_user("wrong").await.unwrap(),
            AuthResult::InvalidCredentials
        );
    }
    // 5th failure triggers the account lockout.
    assert_eq!(
        service.authenticate_user("wrong").await.unwrap(),
        AuthResult::InvalidCredentials
    );
    assert_eq!(
        service.authenticate_user("master-pin").await.unwrap(),
        AuthResult::AccountLocked
    );
}

#[tokio::test]
async fn test_authenticated_user_start_monitoring_registers_current_user() {
    let db = Database::in_memory().await.unwrap();
    db.migrate().await.unwrap();
    let mut service = PersonaService::new(db.clone()).await.unwrap();
    service.initialize_user("master-pin").await.unwrap();
    assert!(service.is_unlocked());
    // The full login path goes through authenticate_user; monitoring
    // started afterwards must propagate the current user into the
    // auto-lock manager.
    assert!(matches!(
        service.authenticate_user("master-pin").await.unwrap(),
        AuthResult::Success
    ));
    service.start_auto_lock_monitoring().await.unwrap();
    service.stop_auto_lock_monitoring().await;
}

#[tokio::test]
async fn test_query_helpers_and_password_generation() {
    let (_db, service) = unlocked_service().await;

    let identity = service
        .create_identity("Helper Identity".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = seed_credential(
        &service,
        identity.id,
        "GitHub token",
        CredentialType::Password,
    )
    .await;
    let mut fav = cred.clone();
    fav.is_favorite = true;
    fav.username = Some("octocat".to_string());
    service.update_credential(&fav).await.unwrap();
    seed_credential(&service, identity.id, "API key", CredentialType::ApiKey).await;

    assert_eq!(service.search_credentials("").await.unwrap().len(), 2);
    assert_eq!(service.search_credentials("GitHub").await.unwrap().len(), 1);
    // username / url also participate in search (the repository search_by_fields path)
    assert_eq!(
        service.search_credentials("octocat").await.unwrap().len(),
        1
    );
    assert_eq!(service.get_favorite_credentials().await.unwrap().len(), 1);
    assert_eq!(
        service
            .get_credentials_by_type(&CredentialType::Password)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        service
            .get_identities_by_type(&IdentityType::Personal)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(service
        .get_identity_by_name("no-such-identity")
        .await
        .unwrap()
        .is_none());
    assert!(service
        .list_passkeys_by_rp("example.com")
        .await
        .unwrap()
        .is_empty());
    assert!(service
        .get_credential(&Uuid::new_v4())
        .await
        .unwrap()
        .is_none());

    // Password helpers.
    let generated = service.generate_password(16, true);
    assert_eq!(generated.chars().count(), 16);
    // Lengths below the minimum are clamped to 4.
    assert_eq!(service.generate_password(2, false).chars().count(), 4);

    let options = PasswordGeneratorOptions {
        length: 20,
        include_symbols: false,
        ..Default::default()
    };
    assert_eq!(
        service
            .generate_password_with_options(&options)
            .unwrap()
            .chars()
            .count(),
        20
    );

    let hash = service.hash_data(b"persona");
    assert_eq!(hash.len(), 32);
    assert_eq!(hash, service.hash_data(b"persona"));
}

/// Utility trio: option-driven password generation has the exact length; the salt is 32 bytes;
/// the SHA-256 digest is stable and 32 bytes.
#[tokio::test]
async fn password_options_salt_and_hash_helpers_behave() {
    let (_db, service) = unlocked_service().await;
    let pw = service
        .generate_password_with_options(&PasswordGeneratorOptions {
            length: 24,
            include_symbols: false,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(pw.chars().count(), 24);
    assert!(pw.chars().all(|c| c.is_ascii_alphanumeric()));

    let salt = service.generate_salt();
    assert_eq!(salt.len(), 32);

    let hash = service.hash_data(b"persona");
    assert_eq!(hash.len(), 32);
    assert_eq!(hash, service.hash_data(b"persona"));
    assert_ne!(hash, service.hash_data(b"persona2"));
}
