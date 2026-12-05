use super::*;

#[tokio::test]
async fn generate_scripts_password_and_press_enter_ack() {
    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    seed_identity(&dir, "alice").await;

    // A too-short password bails before any key material exists.
    let ui = ScriptedUi::new().password("short");
    let err = handle_wallet_with(
        generate_args("never-created", "bitcoin", false, 1),
        &config,
        &ui,
    )
    .await
    .expect_err("short password must fail");
    assert!(err.to_string().contains("at least 8 characters"));
    assert!(ui.exhausted());

    // Happy path consumes the password and the "Press Enter" ack.
    let ui = ScriptedUi::new()
        .password("long-enough-passphrase")
        .input("");
    handle_wallet_with(generate_args("gen", "bitcoin", true, 12), &config, &ui)
        .await
        .expect("generate must succeed");
    assert!(ui.exhausted());

    let repo = init_wallet_repository(&config).await.unwrap();
    let all = repo.find_all().await.into_anyhow().unwrap();
    let gen = all.iter().find(|w| w.name == "gen").unwrap().clone();
    drop(repo);

    assert_eq!(gen.addresses.len(), 12);
    assert!(
        gen.encrypted_mnemonic.is_some(),
        "mnemonic stored encrypted"
    );
    assert_eq!(
        gen.derivation_path.as_deref(),
        Some("m/44'/0'/1'/0"),
        "hd generation uses the account-aware BIP-44 path"
    );

    // Showing a wallet with more than 10 addresses exercises the
    // "... and N more addresses" branch.
    handle_wallet_with(show_args("gen"), &config, &ScriptedUi::new())
        .await
        .expect("show generated wallet");
}

#[tokio::test]
async fn find_wallet_by_identifier_resolution_paths() {
    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    let identity_id = seed_identity_get_id(&dir, "alice").await;

    let repo = init_wallet_repository(&config).await.unwrap();

    let mk_wallet = |name: &str, id: Option<uuid::Uuid>| {
        let mut wallet = CryptoWallet::new(
            identity_id,
            name.to_string(),
            BlockchainNetwork::Bitcoin,
            persona_core::models::wallet::WalletType::SingleAddress,
            vec![1, 2, 3, 4],
        );
        if let Some(id) = id {
            wallet.id = id;
        }
        wallet
    };

    // Two wallets whose ids share the "aaaaaaaa" prefix.
    repo.create(&mk_wallet(
        "alpha",
        Some(uuid::Uuid::parse_str("aaaaaaaa-0000-0000-0000-000000000001").unwrap()),
    ))
    .await
    .unwrap();
    repo.create(&mk_wallet(
        "gamma",
        Some(uuid::Uuid::parse_str("aaaaaaaa-0000-0000-0000-000000000002").unwrap()),
    ))
    .await
    .unwrap();

    // A wallet with a hex-like name exercises the prefix-to-name
    // fall-through, and twins exercise the name/fuzzy ambiguity errors.
    repo.create(&mk_wallet("deadbeef01", None)).await.unwrap();
    repo.create(&mk_wallet("twin", None)).await.unwrap();
    repo.create(&mk_wallet("twin", None)).await.unwrap();

    // A single, uniquely prefixed id is resolvable by its short form.
    let delta = repo.create(&mk_wallet("delta", None)).await.unwrap();
    drop(repo);

    // Ambiguous id prefix lists the candidates and bails.
    let err =
        find_wallet_by_identifier(&init_wallet_repository(&config).await.unwrap(), "aaaaaaaa")
            .await
            .expect_err("ambiguous prefix must fail");
    let msg = err.to_string();
    assert!(msg.contains("Multiple wallets match ID prefix 'aaaaaaaa'"));
    assert!(msg.contains("alpha") && msg.contains("gamma"));

    // Full UUID resolves directly.
    let wallet = find_wallet_by_identifier(
        &init_wallet_repository(&config).await.unwrap(),
        "aaaaaaaa-0000-0000-0000-000000000001",
    )
    .await
    .unwrap();
    assert_eq!(wallet.name, "alpha");

    // Short unique prefix resolves.
    let prefix = delta.id.to_string()[..8].to_string();
    let wallet =
        find_wallet_by_identifier(&init_wallet_repository(&config).await.unwrap(), &prefix)
            .await
            .unwrap();
    assert_eq!(wallet.name, "delta");

    // A hex-looking name that matches no id falls through to the name.
    let wallet = find_wallet_by_identifier(
        &init_wallet_repository(&config).await.unwrap(),
        "deadbeef01",
    )
    .await
    .unwrap();
    assert_eq!(wallet.name, "deadbeef01");

    // Ambiguous exact names.
    let err = find_wallet_by_identifier(&init_wallet_repository(&config).await.unwrap(), "twin")
        .await
        .expect_err("duplicate names must fail");
    assert!(err
        .to_string()
        .contains("Multiple wallets are named 'twin'"));

    // Fuzzy match: single and ambiguous.
    let wallet = find_wallet_by_identifier(&init_wallet_repository(&config).await.unwrap(), "alph")
        .await
        .unwrap();
    assert_eq!(wallet.name, "alpha");
    let err = find_wallet_by_identifier(&init_wallet_repository(&config).await.unwrap(), "twi")
        .await
        .expect_err("ambiguous fuzzy match must fail");
    assert!(err.to_string().contains("Multiple wallets match 'twi'"));

    // Unknown identifier fails.
    let err = find_wallet_by_identifier(&init_wallet_repository(&config).await.unwrap(), "ghost")
        .await
        .expect_err("unknown identifier must fail");
    assert!(err.to_string().contains("Wallet 'ghost' not found"));
}

#[tokio::test]
async fn create_rejects_unknown_wallet_type_bip_and_security_level() {
    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    seed_identity(&dir, "alice").await;

    let err = handle_wallet_with(
        create_args("w1", "bitcoin", "paper", false, None, None, None),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect_err("unknown wallet type must fail");
    assert!(err.to_string().contains("Unsupported wallet type: paper"));

    let err = handle_wallet_with(
        WalletArgs {
            command: WalletCommand::Create {
                name: "w2".into(),
                description: None,
                network: "bitcoin".into(),
                wallet_type: "hd".into(),
                bip_version: Some(33),
                address_count: None,
                watch_only: false,
                xpub: None,
                security_level: None,
                mnemonic: None,
                private_key: None,
                derivation_path: None,
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect_err("unknown BIP version must fail");
    assert!(err.to_string().contains("Unsupported BIP version: 33"));

    let err = handle_wallet_with(
        create_args("w3", "bitcoin", "single", false, None, Some("ultra"), None),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect_err("invalid security level must fail");
    assert!(err.to_string().contains("Invalid security level"));
}

#[tokio::test]
async fn create_wallet_requires_a_seed_identity() {
    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);

    let err = handle_wallet_with(
        create_args("orphan", "bitcoin", "single", false, None, None, None),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect_err("creating without any identity must fail");
    assert!(err.to_string().contains("No identity found"));
}

#[tokio::test]
async fn resolve_default_identity_prefers_the_active_workspace_identity() {
    use persona_core::models::Workspace;
    use persona_core::storage::WorkspaceRepository;
    use persona_core::Repository;

    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    seed_identity_get_id(&dir, "first").await;
    let second = seed_identity_get_id(&dir, "second").await;

    let db = Database::from_file(config.get_database_path())
        .await
        .unwrap();
    db.migrate().await.unwrap();
    let mut ws = Workspace::new(config.workspace.path.clone(), "ws".to_string());
    ws.switch_identity(second);
    WorkspaceRepository::new(db.clone())
        .create(&ws)
        .await
        .unwrap();
    drop(db);

    assert_eq!(resolve_default_identity_id(&config).await.unwrap(), second);
}

#[tokio::test]
async fn resolve_default_identity_falls_back_to_the_first_identity() {
    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    let only = seed_identity_get_id(&dir, "only").await;

    assert_eq!(resolve_default_identity_id(&config).await.unwrap(), only);
}

#[tokio::test]
async fn resolve_default_identity_requires_an_identity() {
    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);

    let err = resolve_default_identity_id(&config)
        .await
        .expect_err("no identity must fail");
    assert!(err.to_string().contains("No identity found"));
}

#[tokio::test]
async fn terminal_entry_point_and_watch_only_filter_hint() {
    // The TerminalUi-backed entry point works on a fresh workspace: the
    // repository bootstraps an empty database and lists zero wallets.
    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    handle_wallet(
        WalletArgs {
            command: WalletCommand::List {
                network: None,
                security_level: None,
                watch_only: false,
                search: None,
            },
        },
        &config,
    )
    .await
    .expect("empty workspace lists zero wallets");

    // A watch-only filter that hides every wallet prints the dedicated
    // hint instead of the table.
    seed_identity(&dir, "alice").await;
    handle_wallet_with(
        create_args("plain", "bitcoin", "single", false, None, None, None),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("non-watch-only wallet created");
    handle_wallet_with(
        WalletArgs {
            command: WalletCommand::List {
                network: None,
                security_level: None,
                watch_only: true,
                search: None,
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("watch-only filter with no matches succeeds");
}
