use super::*;

fn passwd_args(identifier: &str) -> WalletArgs {
    WalletArgs {
        command: WalletCommand::Passwd {
            wallet_identifier: identifier.to_string(),
        },
    }
}

#[tokio::test]
async fn passwd_rewraps_private_key_and_mnemonic() {
    let _guard = lock_process_env();
    std::env::remove_var("PERSONA_WALLET_PASSWORD");

    let dir = TempDir::new().unwrap();
    let mut config = config_for(&dir);
    config.ui.interactive = true;
    let identity_id = seed_identity_get_id(&dir, "alice").await;
    let old_password = "rotate-old-pass";
    let new_password = "rotate-new-pass";
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    let wallet = persona_core::crypto::import_from_mnemonic(
        identity_id,
        "rotate-me".to_string(),
        phrase,
        "",
        BlockchainNetwork::Ethereum,
        None,
        1,
        old_password,
    )
    .unwrap();
    insert_wallet(&config, &wallet).await;

    // ScriptedUi consumes one answer per password() call (confirmation
    // auto-matches), so old + new is two scripted answers.
    let ui = ScriptedUi::new()
        .password(old_password)
        .password(new_password);
    handle_wallet_with(passwd_args("rotate-me"), &config, &ui)
        .await
        .expect("passwd must succeed");
    assert!(ui.exhausted());

    let repo = init_wallet_repository(&config).await.unwrap();
    let updated = find_wallet_by_identifier(&repo, "rotate-me").await.unwrap();

    // New password unlocks both blobs; the old one unlocks neither.
    let mnemonic = persona_core::crypto::export_mnemonic(&updated, new_password).unwrap();
    assert_eq!(mnemonic, phrase);
    let private_key = persona_core::crypto::export_private_key(&updated, new_password).unwrap();
    let before = persona_core::crypto::export_private_key(&wallet, old_password).unwrap();
    assert_eq!(private_key, before);

    assert!(persona_core::crypto::export_mnemonic(&updated, old_password).is_err());
    assert!(persona_core::crypto::export_private_key(&updated, old_password).is_err());

    // Both wraps got fresh salt/nonce (independent re-wrap).
    let old_key: persona_core::crypto::EncryptedWalletKey =
        serde_json::from_slice(&wallet.encrypted_private_key).unwrap();
    let new_key: persona_core::crypto::EncryptedWalletKey =
        serde_json::from_slice(&updated.encrypted_private_key).unwrap();
    assert_ne!(old_key.salt, new_key.salt);
    assert_ne!(old_key.nonce, new_key.nonce);
    let old_mnemonic: persona_core::crypto::EncryptedMnemonic =
        serde_json::from_slice(wallet.encrypted_mnemonic.as_ref().unwrap()).unwrap();
    let new_mnemonic: persona_core::crypto::EncryptedMnemonic =
        serde_json::from_slice(updated.encrypted_mnemonic.as_ref().unwrap()).unwrap();
    assert_ne!(old_mnemonic.salt, new_mnemonic.salt);
    assert_ne!(old_mnemonic.nonce, new_mnemonic.nonce);
}

#[tokio::test]
async fn passwd_rejects_wrong_old_password_without_touching_the_row() {
    let _guard = lock_process_env();
    std::env::remove_var("PERSONA_WALLET_PASSWORD");

    let dir = TempDir::new().unwrap();
    let mut config = config_for(&dir);
    config.ui.interactive = true;
    let identity_id = seed_identity_get_id(&dir, "alice").await;
    let password = "rotate-real-pass";

    let wallet = persona_core::crypto::import_from_private_key(
        identity_id,
        "wrong-old".to_string(),
        "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce036f9b14da7c84f0f4f6b",
        BlockchainNetwork::Ethereum,
        password,
    )
    .unwrap();
    insert_wallet(&config, &wallet).await;

    let ui = ScriptedUi::new()
        .password("totally-wrong")
        .password("rotate-new-pass");
    let err = handle_wallet_with(passwd_args("wrong-old"), &config, &ui)
        .await
        .expect_err("wrong old password must fail");
    assert!(err
        .to_string()
        .contains("Failed to re-wrap private key (wrong password?)"));

    // The row is untouched: the original password still decrypts.
    let repo = init_wallet_repository(&config).await.unwrap();
    let unchanged = find_wallet_by_identifier(&repo, "wrong-old").await.unwrap();
    assert!(persona_core::crypto::export_private_key(&unchanged, password).is_ok());
    assert!(persona_core::crypto::export_private_key(&unchanged, "rotate-new-pass").is_err());
}

#[tokio::test]
async fn passwd_rejects_watch_only_and_weak_or_same_new_password() {
    let _guard = lock_process_env();
    std::env::remove_var("PERSONA_WALLET_PASSWORD");

    let dir = TempDir::new().unwrap();
    let mut config = config_for(&dir);
    config.ui.interactive = true;
    let identity_id = seed_identity_get_id(&dir, "alice").await;

    let mut watcher = CryptoWallet::new(
        identity_id,
        "watcher".to_string(),
        BlockchainNetwork::Ethereum,
        persona_core::models::wallet::WalletType::SingleAddress,
        vec![],
    );
    watcher.watch_only = true;
    // DB CHECK constraint: watch-only rows must carry an xpub.
    watcher.extended_public_key = Some("xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDHsk3PeQXtoy3xsj5BfuDGLJbl26NZf8Koc1tSNevURNWrqzEMBEq9VXdGiJZzhyTNt7ESChi".to_string());
    insert_wallet(&config, &watcher).await;

    let err = handle_wallet_with(
        passwd_args("watcher"),
        &config,
        &ScriptedUi::new().password("x").password("y"),
    )
    .await
    .expect_err("watch-only wallet must be refused");
    assert!(err
        .to_string()
        .contains("Watch-only wallets hold no key material"));

    // Same new password as the old one is rejected.
    let wallet = persona_core::crypto::import_from_private_key(
        identity_id,
        "same-pass".to_string(),
        "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce036f9b14da7c84f0f4f6b",
        BlockchainNetwork::Ethereum,
        "same-old-pass",
    )
    .unwrap();
    insert_wallet(&config, &wallet).await;
    let err = handle_wallet_with(
        passwd_args("same-pass"),
        &config,
        &ScriptedUi::new()
            .password("same-old-pass")
            .password("same-old-pass"),
    )
    .await
    .expect_err("same password must be refused");
    assert!(err.to_string().contains("New password must be different"));

    // Short new password is rejected.
    let err = handle_wallet_with(
        passwd_args("same-pass"),
        &config,
        &ScriptedUi::new()
            .password("same-old-pass")
            .password("short"),
    )
    .await
    .expect_err("short password must be refused");
    assert!(err.to_string().contains("at least 8 characters"));
}
