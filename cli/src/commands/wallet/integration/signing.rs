use super::*;

#[tokio::test]
async fn create_transaction_non_interactive_uses_env_password() {
    let _guard = lock_process_env();
    std::env::remove_var("PERSONA_WALLET_PASSWORD");

    let dir = TempDir::new().unwrap();
    let mut config = config_for(&dir);
    config.ui.interactive = false;
    let identity_id = seed_identity_get_id(&dir, "alice").await;
    let password = "env-pass-123";

    let eth_single = persona_core::crypto::import_from_private_key(
        identity_id,
        "env-signer".to_string(),
        "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce036f9b14da7c84f0f4f6b",
        BlockchainNetwork::Ethereum,
        password,
    )
    .unwrap();
    insert_wallet(&config, &eth_single).await;

    // Missing env var is rejected.
    let err = handle_wallet_with(
        tx_args(
            "env-signer",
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
        &ScriptedUi::new(),
    )
    .await
    .expect_err("missing env password must fail");
    assert!(err
        .to_string()
        .contains("PERSONA_WALLET_PASSWORD must be set"));

    // The env var supplies the password.
    std::env::set_var("PERSONA_WALLET_PASSWORD", password);
    handle_wallet_with(
        tx_args(
            "env-signer",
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
        &ScriptedUi::new(),
    )
    .await
    .expect("env-password sign must succeed");

    std::env::remove_var("PERSONA_WALLET_PASSWORD");
}

#[tokio::test]
async fn sign_refuses_address_poisoning_spoof_until_confirmed() {
    let _guard = lock_process_env();
    let dir = TempDir::new().unwrap();
    let mut config = config_for(&dir);
    config.ui.interactive = false;
    let identity_id = seed_identity_get_id(&dir, "alice").await;
    let password = "poison-pass-1";

    let signer = persona_core::crypto::import_from_private_key(
        identity_id,
        "poison-signer".to_string(),
        "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce036f9b14da7c84f0f4f6b",
        BlockchainNetwork::Ethereum,
        password,
    )
    .unwrap();
    insert_wallet(&config, &signer).await;

    // Impersonation address: matches the wallet's own address in the first 6 + last 6 characters, differing in the middle
    let own = signer.addresses.first().unwrap().address.clone();
    assert!(own.len() >= 12);
    let spoof = format!(
        "{}{}{}",
        &own[..6],
        "0".repeat(own.len() - 12),
        &own[own.len() - 6..]
    );
    let (gas_price, gas_limit, nonce) = (Some("20000000000"), Some(21000), Some(0));

    std::env::set_var("PERSONA_WALLET_PASSWORD", password);

    // Blocked: refused without a passphrase being typed (the check runs before the passphrase prompt)
    let err = handle_wallet_with(
        tx_args(
            "poison-signer",
            &spoof,
            "1",
            "100",
            gas_price,
            gas_limit,
            nonce,
            None,
            true,
        ),
        &config,
        &ScriptedUi::new(),
    )
    .await
    .expect_err("address-poisoning spoof must be refused");
    assert!(err.to_string().contains("Address-poisoning check refused"));
    // The inner PersonaError text shows up in anyhow's full-chain display (same terms as the other assertions in this file)
    assert!(format!("{:#}", err).contains("address-poisoning spoof"));

    // Allowed through after an explicit confirmation
    let args = WalletArgs {
        command: WalletCommand::CreateTransaction {
            wallet_identifier: "poison-signer".to_string(),
            to: spoof.clone(),
            amount: "1".to_string(),
            fee: "100".to_string(),
            gas_price: gas_price.map(String::from),
            gas_limit,
            nonce,
            memo: None,
            sign: true,
            confirm_poisoning_check: true,
            broadcast: false,
            expires_in: None,
        },
    };
    handle_wallet_with(args, &config, &ScriptedUi::new())
        .await
        .expect("confirmed poisoning sign must succeed");
}
