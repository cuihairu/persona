use super::*;

fn psbt_export_args(wallet: &str, to: &str, confirm: bool) -> WalletArgs {
    WalletArgs {
        command: WalletCommand::ExportPsbt {
            wallet_identifier: wallet.to_string(),
            to: to.to_string(),
            amount: "280000".to_string(),
            fee: "20000".to_string(),
            inputs: PSBT_INPUTS_JSON.to_string(),
            change_address: None,
            confirm_poisoning_check: confirm,
        },
    }
}

#[tokio::test]
async fn psbt_export_sign_finalize_roundtrip() {
    let _guard = lock_process_env();
    std::env::remove_var("PERSONA_WALLET_PASSWORD");

    let dir = TempDir::new().unwrap();
    let mut config = config_for(&dir);
    config.ui.interactive = true;
    let identity_id = seed_identity_get_id(&dir, "alice").await;
    let password = "psbt-pass-123";

    let wallet = persona_core::crypto::import_from_private_key(
        identity_id,
        "psbt-wallet".to_string(),
        "619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9",
        BlockchainNetwork::Bitcoin,
        password,
    )
    .unwrap();
    assert!(wallet.addresses[0].address.starts_with("bc1q"));
    insert_wallet(&config, &wallet).await;
    let to = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string();

    // Export through the command arm (wiring), then through the helper
    // for the bytes (content): both must agree.
    let repo = init_wallet_repository(&config).await.unwrap();
    handle_wallet_with(
        psbt_export_args("psbt-wallet", &to, false),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("psbt export wiring must succeed");
    let unsigned = run_export_psbt(
        &repo,
        "psbt-wallet",
        &to,
        "280000",
        "20000",
        PSBT_INPUTS_JSON,
        None,
        false,
    )
    .await
    .expect("psbt export helper must succeed");
    let unsigned_again = run_export_psbt(
        &repo,
        "psbt-wallet",
        &to,
        "280000",
        "20000",
        PSBT_INPUTS_JSON,
        None,
        false,
    )
    .await
    .unwrap();
    assert_eq!(unsigned, unsigned_again, "export must be deterministic");

    // Sign via the command arm needs no captured output; use the helper
    // for the bytes and chain them into finalize.
    let signed = run_sign_psbt(
        &repo,
        "psbt-wallet",
        &BASE64.encode(&unsigned),
        &config,
        &ScriptedUi::new().password(password),
    )
    .await
    .expect("psbt sign must succeed");
    assert_ne!(signed, unsigned, "signing must change the PSBT");

    // Deterministic signing (RFC-6979): same inputs → same artifact.
    let signed_again = run_sign_psbt(
        &repo,
        "psbt-wallet",
        &BASE64.encode(&unsigned),
        &config,
        &ScriptedUi::new().password(password),
    )
    .await
    .unwrap();
    assert_eq!(signed, signed_again);

    // Finalize via the command arm wiring; via the core path for content.
    handle_wallet_with(
        WalletArgs {
            command: WalletCommand::FinalizePsbt {
                psbt: BASE64.encode(&signed),
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("finalize wiring must succeed");
    let finalized = persona_core::crypto::finalize_bitcoin_psbt(&signed).unwrap();
    assert_eq!(finalized.hash.len(), 64);
    assert!(!finalized.raw.is_empty());
}

#[tokio::test]
async fn psbt_export_enforces_poisoning_and_network_gates() {
    let _guard = lock_process_env();
    std::env::remove_var("PERSONA_WALLET_PASSWORD");

    let dir = TempDir::new().unwrap();
    let mut config = config_for(&dir);
    config.ui.interactive = true;
    let identity_id = seed_identity_get_id(&dir, "alice").await;

    // Non-Bitcoin wallet is refused outright.
    let eth = persona_core::crypto::import_from_private_key(
        identity_id,
        "eth-only".to_string(),
        "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce036f9b14da7c84f0f4f6b",
        BlockchainNetwork::Ethereum,
        "psbt-pass-123",
    )
    .unwrap();
    insert_wallet(&config, &eth).await;
    let err = run_export_psbt(
        &init_wallet_repository(&config).await.unwrap(),
        "eth-only",
        "0x3535353535353535353535353535353535353535",
        "280000",
        "20000",
        PSBT_INPUTS_JSON,
        None,
        false,
    )
    .await
    .expect_err("non-Bitcoin export must be refused");
    assert!(err.to_string().contains("only supported for Bitcoin"));

    // A spoofed recipient is refused before any artifact is built.
    let btc = persona_core::crypto::import_from_private_key(
        identity_id,
        "btc-spoofed".to_string(),
        "619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9",
        BlockchainNetwork::Bitcoin,
        "psbt-pass-123",
    )
    .unwrap();
    insert_wallet(&config, &btc).await;
    let own = btc.addresses[0].address.clone();
    let spoof = format!(
        "{}{}{}",
        &own[..6],
        "q".repeat(own.len() - 12),
        &own[own.len() - 6..]
    );
    let err = run_export_psbt(
        &init_wallet_repository(&config).await.unwrap(),
        "btc-spoofed",
        &spoof,
        "280000",
        "20000",
        PSBT_INPUTS_JSON,
        None,
        false,
    )
    .await
    .expect_err("spoofed recipient must be refused");
    assert!(err.to_string().contains("Address-poisoning check refused"));
}

#[tokio::test]
async fn psbt_sign_rejects_watch_only_foreign_psbt_and_bad_base64() {
    let _guard = lock_process_env();
    std::env::remove_var("PERSONA_WALLET_PASSWORD");

    let dir = TempDir::new().unwrap();
    let mut config = config_for(&dir);
    config.ui.interactive = true;
    let identity_id = seed_identity_get_id(&dir, "alice").await;
    let password = "psbt-pass-123";

    let wallet = persona_core::crypto::import_from_private_key(
        identity_id,
        "btc-signer".to_string(),
        "619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9",
        BlockchainNetwork::Bitcoin,
        password,
    )
    .unwrap();
    insert_wallet(&config, &wallet).await;
    let repo = init_wallet_repository(&config).await.unwrap();

    // Bad base64.
    let err = run_sign_psbt(
        &repo,
        "btc-signer",
        "!!!not base64!!!",
        &config,
        &ScriptedUi::new().password(password),
    )
    .await
    .expect_err("bad base64 must be refused");
    assert!(err.to_string().contains("Invalid base64 PSBT"));

    // Wrong password fails at key derivation, before the PSBT is touched.
    let to = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string();
    let unsigned = run_export_psbt(
        &repo,
        "btc-signer",
        &to,
        "280000",
        "20000",
        PSBT_INPUTS_JSON,
        None,
        false,
    )
    .await
    .unwrap();
    let err = run_sign_psbt(
        &repo,
        "btc-signer",
        &BASE64.encode(&unsigned),
        &config,
        &ScriptedUi::new().password("wrong-pass-1"),
    )
    .await
    .expect_err("wrong password must be refused");
    assert!(err.to_string().contains("wrong password?"));

    // A PSBT from a foreign key is refused by ownership.
    let stranger = persona_core::crypto::import_from_private_key(
        identity_id,
        "btc-stranger".to_string(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        BlockchainNetwork::Bitcoin,
        password,
    )
    .unwrap();
    insert_wallet(&config, &stranger).await;
    let repo2 = init_wallet_repository(&config).await.unwrap();
    let err = run_sign_psbt(
        &repo2,
        "btc-stranger",
        &BASE64.encode(&unsigned),
        &config,
        &ScriptedUi::new().password(password),
    )
    .await
    .expect_err("foreign PSBT must be refused");
    assert!(err
        .to_string()
        .contains("No wallet key owns all PSBT inputs"));

    // Watch-only wallets refuse to sign.
    let mut watcher = CryptoWallet::new(
        identity_id,
        "psbt-watcher".to_string(),
        BlockchainNetwork::Bitcoin,
        persona_core::models::wallet::WalletType::SingleAddress,
        vec![],
    );
    watcher.watch_only = true;
    watcher.extended_public_key = Some("xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDHsk3PeQXtoy3xsj5BfuDGLJbl26NZf8Koc1tSNevURNWrqzEMBEq9VXdGiJZzhyTNt7ESChi".to_string());
    insert_wallet(&config, &watcher).await;
    let err = run_sign_psbt(
        &repo,
        "psbt-watcher",
        &BASE64.encode(&unsigned),
        &config,
        &ScriptedUi::new().password(password),
    )
    .await
    .expect_err("watch-only sign must be refused");
    assert!(err
        .to_string()
        .contains("Watch-only wallets hold no key material"));
}
