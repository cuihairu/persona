use super::*;

#[tokio::test]
async fn create_transaction_request_and_listing() {
    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    let identity_id = seed_identity_get_id(&dir, "alice").await;

    let eth_single = persona_core::crypto::import_from_private_key(
        identity_id,
        "tx-src".to_string(),
        "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce036f9b14da7c84f0f4f6b",
        BlockchainNetwork::Ethereum,
        "unused-here",
    )
    .unwrap();
    insert_wallet(&config, &eth_single).await;

    let fresh = persona_core::crypto::import_from_private_key(
        identity_id,
        "quiet-wallet".to_string(),
        "2222222222222222222222222222222222222222222222222222222222222222",
        BlockchainNetwork::Ethereum,
        "unused-here",
    )
    .unwrap();
    insert_wallet(&config, &fresh).await;

    // Create a request without signing (memo covers the listing line).
    handle_wallet_with(
        tx_args(
            "tx-src",
            "0x1111111111111111111111111111111111111111",
            "1000000000000000000",
            "21000",
            None,
            None,
            None,
            Some("run money"),
            false,
        ),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("create transaction request");

    // Listing shows the pending request for one wallet and the empty
    // hint for the other.
    handle_wallet_with(list_tx_args("tx-src"), &config, &ScriptedUi::new())
        .await
        .expect("list transactions");
    handle_wallet_with(list_tx_args("quiet-wallet"), &config, &ScriptedUi::new())
        .await
        .expect("empty transaction list");

    let repo = init_wallet_repository(&config).await.unwrap();
    let pending = repo
        .get_pending_requests(&eth_single.id)
        .await
        .into_anyhow()
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].memo.as_deref(), Some("run money"));
}

#[tokio::test]
async fn create_transaction_sign_success_and_failure_paths() {
    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    let identity_id = seed_identity_get_id(&dir, "alice").await;
    let password = "sign-pass-123";

    let eth_single = persona_core::crypto::import_from_private_key(
        identity_id,
        "signer".to_string(),
        "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce036f9b14da7c84f0f4f6b",
        BlockchainNetwork::Ethereum,
        password,
    )
    .unwrap();
    insert_wallet(&config, &eth_single).await;

    let btc_single = persona_core::crypto::import_from_private_key(
        identity_id,
        "btc-signer".to_string(),
        &"11".repeat(32),
        BlockchainNetwork::Bitcoin,
        password,
    )
    .unwrap();
    insert_wallet(&config, &btc_single).await;

    let sol_hd = persona_core::crypto::import_from_mnemonic(
            identity_id,
            "sol-signer".to_string(),
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
            BlockchainNetwork::Solana,
            None,
            1,
            "sol-pass-123",
        )
        .unwrap();
    insert_wallet(&config, &sol_hd).await;

    let watcher = CryptoWallet::new_watch_only(
            identity_id,
            "watch-signer".to_string(),
            BlockchainNetwork::Ethereum,
            "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYf1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs".to_string(),
        );
    insert_wallet(&config, &watcher).await;

    // Ethereum: full sign -> verify -> raw assembly -> stored.
    let ui = ScriptedUi::new().password(password);
    handle_wallet_with(
        tx_args(
            "signer",
            "0x1111111111111111111111111111111111111111",
            "1000000000000000000",
            "21000",
            Some("20000000000"),
            Some(21000),
            Some(0),
            None,
            true,
        ),
        &config,
        &ui,
    )
    .await
    .expect("ethereum sign must succeed");
    assert!(ui.exhausted());

    let repo = init_wallet_repository(&config).await.unwrap();
    let stats = repo
        .get_transaction_stats(&eth_single.id)
        .await
        .into_anyhow()
        .unwrap();
    assert_eq!(stats.total_transactions, 1);
    drop(repo);

    // Wrong password fails key derivation.
    let ui = ScriptedUi::new().password("wrong-pass");
    let err = handle_wallet_with(
        tx_args(
            "signer",
            "0x1111111111111111111111111111111111111111",
            "1",
            "1",
            Some("1"),
            Some(21000),
            Some(0),
            None,
            true,
        ),
        &config,
        &ui,
    )
    .await
    .expect_err("wrong password must fail");
    assert!(err.to_string().contains("Failed to derive signing key"));
    assert!(ui.exhausted());

    // Watch-only wallets cannot sign.
    let ui = ScriptedUi::new().password(password);
    let err = handle_wallet_with(
        tx_args(
            "watch-signer",
            "0x1111111111111111111111111111111111111111",
            "1",
            "1",
            Some("1"),
            Some(21000),
            Some(0),
            None,
            true,
        ),
        &config,
        &ui,
    )
    .await
    .expect_err("watch-only signing must fail");
    assert!(format!("{:#}", err).contains("Watch-only wallets cannot sign"));
    assert!(ui.exhausted());

    // Solana signing requires the serialized message in
    // `raw_transaction_data`, which the request does not carry -> the
    // signing itself fails before anything is stored.
    let ui = ScriptedUi::new().password("sol-pass-123");
    let err = handle_wallet_with(
        tx_args(
            "sol-signer",
            &sol_hd.addresses[0].address,
            "1",
            "1",
            None,
            None,
            None,
            None,
            true,
        ),
        &config,
        &ui,
    )
    .await
    .expect_err("solana sign without raw data must fail");
    assert!(err.to_string().contains("Failed to sign transaction"));
    assert!(format!("{:#}", err).contains("raw_transaction_data"));
    assert!(ui.exhausted());

    // Bitcoin without UTXO metadata stores only the audit signature.
    let ui = ScriptedUi::new().password(password);
    handle_wallet_with(
        tx_args(
            "btc-signer",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "5000",
            "300",
            None,
            None,
            None,
            None,
            true,
        ),
        &config,
        &ui,
    )
    .await
    .expect("bitcoin audit sign must succeed");
    assert!(ui.exhausted());

    let repo = init_wallet_repository(&config).await.unwrap();
    let stats = repo
        .get_transaction_stats(&btc_single.id)
        .await
        .into_anyhow()
        .unwrap();
    assert_eq!(stats.total_transactions, 1);
}
