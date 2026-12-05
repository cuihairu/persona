use super::*;

#[tokio::test]
async fn import_flows_cover_every_format_and_error_path() {
    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    seed_identity(&dir, "alice").await;

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const WIF: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";

    // Unknown format fails before any prompt is shown.
    let err = handle_wallet_with(
        import_args("yaml", "junk", None),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect_err("unknown import format must fail");
    assert!(err.to_string().contains("Unknown import format"));

    // Malformed keystore JSON fails after the password prompt.
    let ui = ScriptedUi::new().password("import-pass-123");
    let err = handle_wallet_with(import_args("keystore", "{}", None), &config, &ui)
        .await
        .expect_err("malformed keystore import must fail");
    assert!(err.to_string().contains("Failed to import keystore"));
    assert!(ui.exhausted());

    // A real keystore file imports end to end with no extra prompts
    // (network is implied by the format; scrypt factors kept tiny).
    let key = [7u8; 32];
    let keystore_json = persona_core::crypto::wallet_encryption::export_to_keystore_with_params(
        &key,
        "import-pass-123",
        None,
        persona_core::crypto::wallet_encryption::ScryptExportParams {
            log_n: 4,
            r: 1,
            p: 1,
        },
    )
    .expect("build keystore fixture");
    let keystore_path = dir.path().join("wallet.json");
    std::fs::write(&keystore_path, &keystore_json).unwrap();
    let ui = ScriptedUi::new().password("import-pass-123");
    handle_wallet_with(
        import_args(
            "keystore",
            keystore_path.to_str().unwrap(),
            Some("Keystore Wallet"),
        ),
        &config,
        &ui,
    )
    .await
    .expect("keystore import must succeed");
    assert!(ui.exhausted());

    // Short password bails.
    let ui = ScriptedUi::new().password("short");
    let err = handle_wallet_with(import_args("mnemonic", PHRASE, None), &config, &ui)
        .await
        .expect_err("short import password must fail");
    assert!(err.to_string().contains("at least 8 characters"));
    assert!(ui.exhausted());

    // Invalid network answer for the mnemonic flow.
    let ui = ScriptedUi::new().password("import-pass-123").input("moon");
    let err = handle_wallet_with(import_args("mnemonic", PHRASE, None), &config, &ui)
        .await
        .expect_err("bad network answer must fail");
    assert!(err.to_string().contains("Unsupported network"));
    assert!(ui.exhausted());

    // Mnemonic import with scripted network and a custom address count.
    let ui = ScriptedUi::new()
        .password("import-pass-123")
        .input("ethereum")
        .input("3");
    handle_wallet_with(
        import_args("mnemonic", PHRASE, Some("imp-mnemonic")),
        &config,
        &ui,
    )
    .await
    .expect("mnemonic import");
    assert!(ui.exhausted());

    // Private-key import (hex) on bitcoin.
    let ui = ScriptedUi::new()
        .password("import-pass-123")
        .input("bitcoin");
    handle_wallet_with(
        import_args("private_key", &"11".repeat(32), Some("imp-key")),
        &config,
        &ui,
    )
    .await
    .expect("private key import");
    assert!(ui.exhausted());

    // WIF import asks no network question.
    let ui = ScriptedUi::new().password("import-pass-123");
    handle_wallet_with(import_args("wif", WIF, Some("imp-wif")), &config, &ui)
        .await
        .expect("wif import");
    assert!(ui.exhausted());

    // A `data` that points at a file is read from disk.
    let phrase_file = dir.path().join("phrase.txt");
    std::fs::write(&phrase_file, PHRASE).unwrap();
    let ui = ScriptedUi::new()
        .password("import-pass-123")
        .input("solana")
        .input("2");
    handle_wallet_with(
        import_args(
            "mnemonic",
            &phrase_file.display().to_string(),
            Some("imp-file"),
        ),
        &config,
        &ui,
    )
    .await
    .expect("file-based mnemonic import");
    assert!(ui.exhausted());

    // JSON export round-trip with a name override.
    let source = persona_core::crypto::import_from_mnemonic(
        uuid::Uuid::new_v4(),
        "json-src".to_string(),
        PHRASE,
        "",
        BlockchainNetwork::Bitcoin,
        None,
        2,
        "export-pass",
    )
    .unwrap();
    let json = persona_core::crypto::export_to_json(&source, true, Some("export-pass")).unwrap();
    let ui = ScriptedUi::new().password("import-pass-123");
    handle_wallet_with(import_args("json", &json, Some("renamed")), &config, &ui)
        .await
        .expect("json import");
    assert!(ui.exhausted());

    // Verify what landed in the database.
    let repo = init_wallet_repository(&config).await.unwrap();
    let all = repo.find_all().await.into_anyhow().unwrap();
    drop(repo);

    let mnemonic_wallet = all.iter().find(|w| w.name == "imp-mnemonic").unwrap();
    assert_eq!(mnemonic_wallet.addresses.len(), 3);
    assert_eq!(mnemonic_wallet.network, BlockchainNetwork::Ethereum);

    let key_wallet = all.iter().find(|w| w.name == "imp-key").unwrap();
    assert_eq!(key_wallet.addresses.len(), 1);
    assert!(key_wallet.addresses[0].address.starts_with("bc1q"));

    let wif_wallet = all.iter().find(|w| w.name == "imp-wif").unwrap();
    assert_eq!(wif_wallet.network, BlockchainNetwork::Bitcoin);
    assert_eq!(wif_wallet.addresses.len(), 1);

    let file_wallet = all.iter().find(|w| w.name == "imp-file").unwrap();
    assert_eq!(file_wallet.network, BlockchainNetwork::Solana);
    assert_eq!(file_wallet.addresses.len(), 2);

    let renamed = all.iter().find(|w| w.name == "renamed").unwrap();
    assert_eq!(renamed.addresses.len(), 2);
}

#[tokio::test]
async fn export_private_flows_prompt_for_a_password() {
    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    let identity_id = seed_identity_get_id(&dir, "alice").await;

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const ETH_KEY: &str = "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce036f9b14da7c84f0f4f6b";
    let password = "export-pass-123";

    let hd = persona_core::crypto::import_from_mnemonic(
        identity_id,
        "hd-export".to_string(),
        PHRASE,
        "",
        BlockchainNetwork::Ethereum,
        None,
        2,
        password,
    )
    .unwrap();
    insert_wallet(&config, &hd).await;

    let eth_single = persona_core::crypto::import_from_private_key(
        identity_id,
        "eth-single".to_string(),
        ETH_KEY,
        BlockchainNetwork::Ethereum,
        password,
    )
    .unwrap();
    insert_wallet(&config, &eth_single).await;

    let btc_single = persona_core::crypto::import_from_private_key(
        identity_id,
        "btc-single".to_string(),
        &"11".repeat(32),
        BlockchainNetwork::Bitcoin,
        password,
    )
    .unwrap();
    insert_wallet(&config, &btc_single).await;

    // Wrong password fails the mnemonic decryption.
    let ui = ScriptedUi::new().password("wrong-pass");
    let err = handle_wallet_with(
        export_args("hd-export", "mnemonic", false, None),
        &config,
        &ui,
    )
    .await
    .expect_err("wrong password must fail");
    assert!(err.to_string().contains("Failed to export mnemonic"));
    assert!(ui.exhausted());

    // Correct password exports the phrase.
    let ui = ScriptedUi::new().password(password);
    handle_wallet_with(
        export_args("hd-export", "mnemonic", false, None),
        &config,
        &ui,
    )
    .await
    .expect("mnemonic export");
    assert!(ui.exhausted());

    // Private key export works for a single-key wallet.
    let ui = ScriptedUi::new().password(password);
    handle_wallet_with(
        export_args("eth-single", "private_key", false, None),
        &config,
        &ui,
    )
    .await
    .expect("private key export");
    assert!(ui.exhausted());

    // WIF export for the bitcoin single-address wallet.
    let ui = ScriptedUi::new().password(password);
    handle_wallet_with(export_args("btc-single", "wif", false, None), &config, &ui)
        .await
        .expect("wif export");
    assert!(ui.exhausted());

    // WIF is rejected for non-bitcoin wallets.
    let ui = ScriptedUi::new().password(password);
    let err = handle_wallet_with(export_args("eth-single", "wif", false, None), &config, &ui)
        .await
        .expect_err("wif export on ethereum must fail");
    assert!(format!("{:#}", err).contains("only supported for Bitcoin"));
    assert!(ui.exhausted());

    // JSON export with private data to a file (password branch + warning).
    let out_path = dir.path().join("private-export.json");
    let ui = ScriptedUi::new().password(password);
    handle_wallet_with(
        export_args(
            "hd-export",
            "json",
            true,
            Some(&out_path.display().to_string()),
        ),
        &config,
        &ui,
    )
    .await
    .expect("json private export");
    assert!(ui.exhausted());
    assert!(out_path.exists());
    let exported = std::fs::read_to_string(&out_path).unwrap();
    assert!(exported.contains(PHRASE), "mnemonic included in export");

    // A wallet without a stored mnemonic cannot export one.
    let ui = ScriptedUi::new().password(password);
    let err = handle_wallet_with(
        export_args("eth-single", "mnemonic", false, None),
        &config,
        &ui,
    )
    .await
    .expect_err("mnemonic export without mnemonic must fail");
    assert!(format!("{:#}", err).contains("Wallet has no mnemonic"));
    assert!(ui.exhausted());
}

#[tokio::test]
async fn import_prompt_errors_propagate() {
    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    seed_identity(&dir, "alice").await;

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    // A failing password prompt aborts the import immediately.
    let inner = ScriptedUi::new();
    let ui = FailOn::new(&inner, PromptKind::Password);
    let err = handle_wallet_with(import_args("mnemonic", PHRASE, None), &config, &ui)
        .await
        .expect_err("failing password must abort");
    assert!(err.to_string().contains("failing ui: password prompt"));

    // A failing address-count prompt aborts after network selection.
    let inner = ScriptedUi::new()
        .password("import-pass-123")
        .input("bitcoin");
    let ui = FailOn::new(&inner, PromptKind::InputWithDefault);
    let err = handle_wallet_with(import_args("mnemonic", PHRASE, None), &config, &ui)
        .await
        .expect_err("failing count prompt must abort");
    assert!(err.to_string().contains("failing ui: default input prompt"));
}
