use super::*;

/// Full rotation: flags wrapped + legacy + passkey rows, swaps the hash,
/// keeps the salt, keeps data readable, writes the audit entry.
#[tokio::test]
async fn change_master_password_rotates_wrapped_legacy_and_passkey_rows() {
    let (db, mut service) = unlocked_service().await;
    let identity = service
        .create_identity("main".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let wrapped_cred =
        seed_credential(&service, identity.id, "wrapped", CredentialType::Password).await;
    let legacy_cred =
        seed_credential(&service, identity.id, "legacy", CredentialType::Password).await;
    convert_credential_to_legacy(&db, &service, &legacy_cred.id).await;

    // A passkey row sealed under the current master key.
    let master = service.get_master_encryption_service().unwrap();
    let hierarchy = KeyHierarchy::new(master);
    let envelope = hierarchy.encrypt_with_new_item_key(&[7u8; 32]).unwrap();
    sqlx::query(
        "INSERT INTO passkeys (id, identity_id, rp_id, user_handle, credential_id, \
             encrypted_private_key, wrapped_item_key, public_key_cose, created_at) \
             VALUES (?, ?, 'example.com', x'0102', x'0304', ?, ?, x'0506', ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(identity.id.to_string())
    .bind(&envelope.ciphertext)
    .bind(&envelope.wrapped_key)
    .bind(chrono::Utc::now().timestamp())
    .execute(db.pool())
    .await
    .unwrap();

    let salt_before = UserAuthRepository::new(db.clone())
        .get_first()
        .await
        .unwrap()
        .unwrap()
        .master_key_salt
        .clone();

    // Forced-rotation flow: policy flags → rotate from locked state →
    // old password rejected, new one unlocks, all rows readable.
    set_password_expiry(&db, Some(90)).await;
    backdate_password_updated_at(&db, 91).await;
    assert_eq!(
        service.authenticate_user("master-pin").await.unwrap(),
        AuthResult::PasswordChangeRequired
    );
    service
        .change_master_password("master-pin", "new-master-pin")
        .await
        .unwrap();

    assert_eq!(
        service.authenticate_user("master-pin").await.unwrap(),
        AuthResult::InvalidCredentials
    );
    assert_eq!(
        service.authenticate_user("new-master-pin").await.unwrap(),
        AuthResult::Success
    );

    // Wrapped + legacy credentials both decrypt under the new master.
    match service
        .get_credential_data(&wrapped_cred.id)
        .await
        .unwrap()
        .expect("row exists")
    {
        CredentialData::Password(p) => assert_eq!(p.password, "pw"),
        other => panic!("unexpected credential data: {other:?}"),
    }
    match service
        .get_credential_data(&legacy_cred.id)
        .await
        .unwrap()
        .expect("row exists")
    {
        CredentialData::Password(p) => assert_eq!(p.password, "pw"),
        other => panic!("unexpected credential data: {other:?}"),
    }

    // Passkey item key unwraps under the new master with unchanged payload.
    let (stored_wrapped, stored_ct): (Vec<u8>, Vec<u8>) =
        sqlx::query_as("SELECT wrapped_item_key, encrypted_private_key FROM passkeys")
            .fetch_one(db.pool())
            .await
            .unwrap();
    let hierarchy = KeyHierarchy::new(service.get_master_encryption_service().unwrap());
    assert_eq!(
        hierarchy
            .decrypt_with_wrapped_key(&stored_wrapped, &stored_ct)
            .unwrap(),
        vec![7u8; 32]
    );

    // Salt stable, flag cleared, timestamp advanced, audit written.
    let ua = UserAuthRepository::new(db.clone())
        .get_first()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ua.master_key_salt, salt_before);
    assert!(!ua.password_change_required);
    assert!(ua.password_updated_at.is_some());
    let audit_count: i64 =
        sqlx::query_scalar("SELECT COUNT(1) FROM audit_logs WHERE action = 'password_change'")
            .fetch_one(db.pool())
            .await
            .unwrap();
    assert_eq!(audit_count, 1);
}

/// Wrong old password: error, attempt recorded, zero bytes touched.
#[tokio::test]
async fn change_master_password_rejects_wrong_old_password() {
    let (db, mut service) = unlocked_service().await;
    let identity = service
        .create_identity("main".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let cred = seed_credential(&service, identity.id, "c", CredentialType::Password).await;
    let before: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT wrapped_item_key FROM credentials WHERE id = ?")
            .bind(cred.id.to_string())
            .fetch_one(db.pool())
            .await
            .unwrap();
    let hash_before: String = sqlx::query_scalar("SELECT master_password_hash FROM user_auth")
        .fetch_one(db.pool())
        .await
        .unwrap();

    let err = service
        .change_master_password("wrong-pin", "new-master-pin")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("Invalid current master password"));

    let after: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT wrapped_item_key FROM credentials WHERE id = ?")
            .bind(cred.id.to_string())
            .fetch_one(db.pool())
            .await
            .unwrap();
    let hash_after: String = sqlx::query_scalar("SELECT master_password_hash FROM user_auth")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(before, after);
    assert_eq!(hash_before, hash_after);
    let ua = UserAuthRepository::new(db.clone())
        .get_first()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ua.failed_attempts, 1);
    assert!(!ua.password_change_required);
    let _ = cred;
}

/// A row that fails to unwrap under the old key aborts the whole
/// rotation; the transaction rolls back leaving every byte untouched.
#[tokio::test]
async fn change_master_password_rolls_back_on_rewrap_failure() {
    let (db, mut service) = unlocked_service().await;
    let identity = service
        .create_identity("main".to_string(), IdentityType::Personal)
        .await
        .unwrap();
    let _cred = seed_credential(&service, identity.id, "c", CredentialType::Password).await;

    // Passkey whose wrapped key cannot be unwrapped under the old master.
    let master = service.get_master_encryption_service().unwrap();
    let envelope = KeyHierarchy::new(master)
        .encrypt_with_new_item_key(&[7u8; 32])
        .unwrap();
    sqlx::query(
        "INSERT INTO passkeys (id, identity_id, rp_id, user_handle, credential_id, \
             encrypted_private_key, wrapped_item_key, public_key_cose, created_at) \
             VALUES (?, ?, 'example.com', x'0102', x'0304', ?, ?, x'0506', ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(identity.id.to_string())
    .bind(&envelope.ciphertext)
    .bind(vec![0xABu8; 40])
    .bind(chrono::Utc::now().timestamp())
    .execute(db.pool())
    .await
    .unwrap();

    let before: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT wrapped_item_key FROM credentials WHERE id = ?")
            .bind(_cred.id.to_string())
            .fetch_one(db.pool())
            .await
            .unwrap();
    let hash_before: String = sqlx::query_scalar("SELECT master_password_hash FROM user_auth")
        .fetch_one(db.pool())
        .await
        .unwrap();

    let err = service
        .change_master_password("master-pin", "new-master-pin")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("Failed to unwrap item key"));

    let after: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT wrapped_item_key FROM credentials WHERE id = ?")
            .bind(_cred.id.to_string())
            .fetch_one(db.pool())
            .await
            .unwrap();
    let hash_after: String = sqlx::query_scalar("SELECT master_password_hash FROM user_auth")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(before, after, "rollback must restore every byte");
    assert_eq!(hash_before, hash_after, "rollback must keep the old hash");
}

/// Validation: empty and unchanged new passwords are rejected up front.
#[tokio::test]
async fn change_master_password_validates_new_password() {
    let (_db, mut service) = unlocked_service().await;
    let err = service
        .change_master_password("master-pin", "")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("must not be empty"));
    let err = service
        .change_master_password("master-pin", "master-pin")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("must differ"));
}

/// Change-password precondition: the vault was never initialized (no user_auth row) -> reports
/// "not initialized" honestly, without misreporting "no user" as a wrong password.
#[tokio::test]
async fn change_master_password_requires_an_initialized_workspace() {
    let db = Database::in_memory().await.unwrap();
    db.migrate().await.unwrap();
    let mut service = PersonaService::new(db).await.unwrap();

    let err = service
        .change_master_password("old-pass", "new-pass")
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("Workspace not initialized"),
        "{err}"
    );
}

/// Password change is not a lockout bypass: once consecutive failures trigger the lockout, the
/// change first hits the lock gate (verify-old-password runs after the lock check, so it is not a
/// password-guessing oracle while locked).
#[tokio::test]
async fn change_master_password_refused_while_account_locked() {
    let (_db, mut service) = unlocked_service().await;

    for _ in 0..5 {
        assert_eq!(
            service.authenticate_user("wrong").await.unwrap(),
            AuthResult::InvalidCredentials
        );
    }

    let err = service
        .change_master_password("master-pin", "rotated-pin")
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("Account is locked due to too many failed attempts"),
        "{err}"
    );
}

/// Rotation hitting a corrupted legacy row: the decryption failure is reported honestly and the
/// whole rotation rolls back, without silently skipping (skipping would brick that row under the
/// new master key permanently). The old password still works after the rollback.
#[tokio::test]
async fn master_password_rotation_fails_closed_on_corrupt_legacy_row() {
    let (db, mut service) = unlocked_service().await;
    let identity = service
        .create_identity("Legacy".into(), IdentityType::Personal)
        .await
        .unwrap();

    let credentials = crate::storage::CredentialRepository::new(db.clone());
    let corrupt = Credential::new(
        identity.id,
        "corrupt legacy".to_string(),
        CredentialType::Password,
        SecurityLevel::Medium,
        b"not-a-valid-ciphertext".to_vec(),
        None,
    );
    credentials.create(&corrupt).await.unwrap();

    let err = service
        .change_master_password("master-pin", "rotated-pin")
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("Failed to decrypt legacy credential during rotation"),
        "{err}"
    );
    assert_eq!(
        service.authenticate_user("master-pin").await.unwrap(),
        AuthResult::Success
    );
}
