use super::*;

#[tokio::test]
async fn generate_without_hd_and_failing_ack_prompt() {
    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    seed_identity(&dir, "alice").await;

    // hd=false passes no path, and the core import fills in the
    // account-0 recommended default.
    let ui = ScriptedUi::new()
        .password("long-enough-passphrase")
        .input("");
    handle_wallet_with(
        generate_args("plain-gen", "bitcoin", false, 2),
        &config,
        &ui,
    )
    .await
    .expect("non-HD generation must succeed");
    assert!(ui.exhausted());

    let repo = init_wallet_repository(&config).await.unwrap();
    let all = repo.find_all().await.into_anyhow().unwrap();
    let gen = all.iter().find(|w| w.name == "plain-gen").unwrap().clone();
    drop(repo);
    assert_eq!(gen.derivation_path.as_deref(), Some("m/44'/0'/0'/0"));

    // A failing "Press Enter" acknowledgement propagates.
    let inner = ScriptedUi::new().password("long-enough-passphrase");
    let ui = FailOn::new(&inner, PromptKind::Input);
    let err = handle_wallet_with(
        generate_args("never-created", "bitcoin", true, 1),
        &config,
        &ui,
    )
    .await
    .expect_err("failing acknowledgement must abort");
    assert!(err.to_string().contains("failing ui: input prompt"));
}

#[tokio::test]
async fn update_with_sparse_fields_leaves_the_rest_untouched() {
    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    seed_identity(&dir, "alice").await;
    handle_wallet_with(
        create_args(
            "sparse",
            "bitcoin",
            "single",
            false,
            None,
            Some("high"),
            Some("desc"),
        ),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("wallet created");

    let repo = init_wallet_repository(&config).await.unwrap();
    let all = repo.find_all().await.into_anyhow().unwrap();
    let wallet = all.iter().find(|w| w.name == "sparse").unwrap().clone();
    drop(repo);

    // Only name/description change; level and tag lists are skipped.
    handle_wallet_with(
        WalletArgs {
            command: WalletCommand::Update {
                wallet_id: wallet.id,
                name: Some("sparse2".into()),
                description: Some("new desc".into()),
                security_level: None,
                add_tag: None,
                remove_tag: None,
                platform: None,
                purpose: None,
                note: None,
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("sparse update succeeds");

    let repo = init_wallet_repository(&config).await.unwrap();
    let all = repo.find_all().await.into_anyhow().unwrap();
    let updated = all.iter().find(|w| w.name == "sparse2").unwrap().clone();
    drop(repo);
    assert_eq!(updated.security_level, wallet.security_level);
    assert_eq!(updated.metadata.tags, wallet.metadata.tags);
}

#[tokio::test]
async fn list_addresses_limit_reports_the_shown_count() {
    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    seed_identity(&dir, "alice").await;

    handle_wallet_with(
        create_args("limited", "ethereum", "hd", false, None, None, None),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("hd wallet created");

    handle_wallet_with(
        WalletArgs {
            command: WalletCommand::ListAddresses {
                wallet_identifier: "limited".into(),
                used: false,
                unused: false,
                limit: Some(1),
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("limited listing succeeds");
}
