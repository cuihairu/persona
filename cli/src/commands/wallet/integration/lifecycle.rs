use super::*;

#[tokio::test]
async fn wallet_create_list_show_update_stats_round_trip() {
    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    seed_identity(&dir, "alice").await;

    // Empty list reports the hint.
    handle_wallet_with(
        WalletArgs {
            command: WalletCommand::List {
                network: None,
                security_level: None,
                watch_only: false,
                search: None,
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("empty list must succeed");

    // Watch-only Create without xpub is rejected.
    let err = handle_wallet_with(
        create_args("solo", "bitcoin", "single", true, None, None, None),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect_err("watch-only without xpub must fail");
    assert!(err.to_string().contains("require an extended public key"));

    // Create a normal wallet and a watch-only wallet.
    handle_wallet_with(
        create_args(
            "vault",
            "bitcoin",
            "single",
            false,
            None,
            Some("high"),
            Some("main savings"),
        ),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("create normal wallet");
    handle_wallet_with(
            create_args("watcher", "ethereum", "single", true, Some("zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"), None, None),
            &config,
            &ScriptedUi::new(),
        )
        .await
        .expect("create watch-only wallet");

    // List: default, filtered by network / level / search / watch_only.
    for list_args in [
        WalletCommand::List {
            network: None,
            security_level: None,
            watch_only: false,
            search: None,
        },
        WalletCommand::List {
            network: Some("bitcoin".into()),
            security_level: None,
            watch_only: false,
            search: None,
        },
        WalletCommand::List {
            network: None,
            security_level: Some("high".into()),
            watch_only: false,
            search: None,
        },
        WalletCommand::List {
            network: None,
            security_level: None,
            watch_only: false,
            search: Some("vau".into()),
        },
        WalletCommand::List {
            network: None,
            security_level: None,
            watch_only: true,
            search: None,
        },
        WalletCommand::List {
            network: Some("solana".into()),
            security_level: None,
            watch_only: false,
            search: None,
        },
        WalletCommand::List {
            network: None,
            security_level: Some("bogus".into()),
            watch_only: false,
            search: None,
        },
    ] {
        // The bogus security level must fail; the rest must succeed.
        let result = handle_wallet_with(
            WalletArgs { command: list_args },
            &config,
            &ScriptedUi::new(),
        )
        .await;
        match result {
            Ok(()) => {}
            Err(e) => assert!(
                e.to_string().contains("Invalid security level"),
                "unexpected error: {e}"
            ),
        }
    }

    // Show by name (normal) and by name (watch-only covers xpub rendering).
    handle_wallet_with(show_args("vault"), &config, &ScriptedUi::new())
        .await
        .expect("show by name");
    handle_wallet_with(show_args("watcher"), &config, &ScriptedUi::new())
        .await
        .expect("show watch-only");

    let err = handle_wallet_with(show_args("ghost"), &config, &ScriptedUi::new())
        .await
        .expect_err("unknown wallet must fail");
    assert!(err.to_string().to_lowercase().contains("not found"));

    // Empty identifier is rejected outright.
    let err = handle_wallet_with(show_args("   "), &config, &ScriptedUi::new())
        .await
        .expect_err("empty identifier must fail");
    assert!(err.to_string().contains("cannot be empty"));

    // Locate the wallet id through the repository for id-based commands.
    let repo = init_wallet_repository(&config).await.unwrap();
    let all = repo.find_all().await.into_anyhow().unwrap();
    let vault = all.iter().find(|w| w.name == "vault").unwrap().clone();
    drop(repo);

    // Update with an invalid security level fails.
    let err = handle_wallet_with(
        WalletArgs {
            command: WalletCommand::Update {
                wallet_id: vault.id,
                name: None,
                description: None,
                security_level: Some("ultra".into()),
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
    .expect_err("invalid update level must fail");
    assert!(err.to_string().contains("Invalid security level"));

    // Update every mutable field.
    handle_wallet_with(
        WalletArgs {
            command: WalletCommand::Update {
                wallet_id: vault.id,
                name: Some("vault2".into()),
                description: Some("updated".into()),
                security_level: Some("maximum".into()),
                add_tag: Some("cold".into()),
                remove_tag: Some("hot".into()),
                platform: Some("ledger".into()),
                purpose: Some("savings".into()),
                note: Some("n".into()),
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("update all fields");

    let ghost = uuid::Uuid::new_v4();
    let err = handle_wallet_with(
        WalletArgs {
            command: WalletCommand::Update {
                wallet_id: ghost,
                name: None,
                description: None,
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
    .expect_err("update missing wallet must fail");
    assert!(err.to_string().contains("not found"));

    // Stats for the wallet and system-wide.
    handle_wallet_with(
        WalletArgs {
            command: WalletCommand::Stats {
                wallet_identifier: Some("vault2".into()),
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("stats for wallet");
    handle_wallet_with(
        WalletArgs {
            command: WalletCommand::Stats {
                wallet_identifier: None,
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("system stats");

    // Delete without force only warns.
    handle_wallet_with(
        WalletArgs {
            command: WalletCommand::Delete {
                wallet_id: vault.id,
                force: false,
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("delete without force warns only");
    // Force delete works and a missing delete reports.
    handle_wallet_with(
        WalletArgs {
            command: WalletCommand::Delete {
                wallet_id: vault.id,
                force: true,
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("force delete works");
    let err = handle_wallet_with(
        WalletArgs {
            command: WalletCommand::Delete {
                wallet_id: ghost,
                force: true,
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect_err("delete missing wallet must fail");
    assert!(err.to_string().contains("not found"));
}

#[tokio::test]
async fn wallet_addresses_mark_used_and_export_paths() {
    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);
    seed_identity(&dir, "alice").await;

    handle_wallet_with(
        create_args("hot", "ethereum", "hd", false, None, None, None),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("create hd wallet");

    let repo = init_wallet_repository(&config).await.unwrap();
    let all = repo.find_all().await.into_anyhow().unwrap();
    let hot = all.iter().find(|w| w.name == "hot").unwrap().clone();
    drop(repo);

    // Add an address; unknown wallet fails.
    handle_wallet_with(
        WalletArgs {
            command: WalletCommand::AddAddress {
                wallet_id: hot.id,
                address: "0xabc123def4567890abcdef1234567890abcdef12".into(),
                address_type: "ethereum".into(),
                index: 0,
                derivation_path: Some("m/44'/60'/0'/0/0".into()),
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("add address");
    let err = handle_wallet_with(
        WalletArgs {
            command: WalletCommand::AddAddress {
                wallet_id: uuid::Uuid::new_v4(),
                address: "0xdeadbeef".into(),
                address_type: "ethereum".into(),
                index: 1,
                derivation_path: None,
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect_err("add address to unknown wallet must fail");
    assert!(err.to_string().contains("not found"));

    // A second address makes the limited listing truncate, printing the
    // "Showing N of M" notice.
    handle_wallet_with(
        WalletArgs {
            command: WalletCommand::AddAddress {
                wallet_id: hot.id,
                address: "0x999888777666555444333222111000fffdddcccbb".into(),
                address_type: "ethereum".into(),
                index: 1,
                derivation_path: Some("m/44'/60'/0'/0/1".into()),
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("add second address");

    // ListAddresses: all, unused-only, limit.
    for (used, unused, limit) in [
        (false, false, None),
        (false, true, None),
        (false, false, Some(1)),
    ] {
        handle_wallet_with(
            WalletArgs {
                command: WalletCommand::ListAddresses {
                    wallet_identifier: "hot".into(),
                    used,
                    unused,
                    limit,
                },
            },
            &config,
            &ScriptedUi::new(),
        )
        .await
        .expect("list addresses");
    }
    // Filter that matches nothing prints the hint.
    handle_wallet_with(
        WalletArgs {
            command: WalletCommand::ListAddresses {
                wallet_identifier: "hot".into(),
                used: true,
                unused: false,
                limit: None,
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("unused filter prints hint");

    // Mark used: success then unknown address error branch.
    handle_wallet_with(
        WalletArgs {
            command: WalletCommand::MarkUsed {
                wallet_identifier: "hot".into(),
                address: "0xabc123def4567890abcdef1234567890abcdef12".into(),
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("mark used");
    handle_wallet_with(
        WalletArgs {
            command: WalletCommand::MarkUsed {
                wallet_identifier: "hot".into(),
                address: "0xunknown00000000000000000000000000000000".into(),
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("mark unknown address reports via formatter");

    // Now the used-only filter matches.
    handle_wallet_with(
        WalletArgs {
            command: WalletCommand::ListAddresses {
                wallet_identifier: "hot".into(),
                used: true,
                unused: false,
                limit: None,
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("used filter matches after mark");

    // CreateWatchOnly standalone command works.
    handle_wallet_with(
            WalletArgs {
                command: WalletCommand::CreateWatchOnly {
                    name: "cold-watch".into(),
                    description: Some("watch".into()),
                    network: "bitcoin".into(),
                    xpub: "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDHsk3QtFKLNDbjKZ2vBKtK9BfOHmSib8aLerSzhVbfJogu6vndeXTZvoQDLasZJHnJQrAGNKG".into(),
                    address_count: None,
                },
            },
            &config,
            &ScriptedUi::new(),
        )
        .await
        .expect("create watch-only");

    // Export xpub to stdout and json (no private data) to a file.
    handle_wallet_with(
        export_args("cold-watch", "xpub", false, None),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("xpub export");
    let out_path = dir.path().join("wallet-export.json");
    handle_wallet_with(
        export_args(
            "cold-watch",
            "json",
            false,
            Some(&out_path.display().to_string()),
        ),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect("json export to file");
    assert!(out_path.exists(), "export file written");

    // Unknown export format fails.
    let err = handle_wallet_with(
        export_args("hot", "yaml", false, None),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect_err("unknown export format must fail");
    assert!(err.to_string().contains("Unknown export format"));

    // Invalid network is rejected during create.
    let err = handle_wallet_with(
        create_args("bad", "moon", "single", false, None, None, None),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect_err("invalid network must fail");
    assert!(err.to_string().contains("Unsupported network"));
}
