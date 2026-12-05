use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn export_psbt(
    repo: &CryptoWalletRepository,
    formatter: &OutputFormatter,
    wallet_identifier: String,
    to: String,
    amount: String,
    fee: String,
    inputs: String,
    change_address: Option<String>,
    confirm_poisoning_check: bool,
) -> Result<()> {
    let psbt = run_export_psbt(
        repo,
        &wallet_identifier,
        &to,
        &amount,
        &fee,
        &inputs,
        change_address.as_deref(),
        confirm_poisoning_check,
    )
    .await?;
    formatter.print_info("Unsigned PSBT (base64, BIP-174):");
    println!("{}", BASE64.encode(&psbt));
    Ok(())
}

pub(super) async fn sign_psbt(
    repo: &CryptoWalletRepository,
    config: &CliConfig,
    ui: &dyn PromptUi,
    formatter: &OutputFormatter,
    wallet_identifier: String,
    psbt: String,
) -> Result<()> {
    let signed = run_sign_psbt(repo, &wallet_identifier, &psbt, config, ui).await?;
    formatter.print_info("Signed PSBT (base64):");
    println!("{}", BASE64.encode(&signed));
    formatter.print_info("Finalize with: persona wallet finalize-psbt <psbt>");
    Ok(())
}

pub(super) async fn finalize_psbt(formatter: &OutputFormatter, psbt: String) -> Result<()> {
    let bytes = decode_psbt_input(&psbt)?;
    let finalized = persona_core::crypto::finalize_bitcoin_psbt(&bytes)?;
    formatter.print_success(&format!("Finalized transaction {}", finalized.hash));
    formatter.print_info("Raw transaction (hex, not broadcast):");
    println!("{}", hex::encode(&finalized.raw));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn create_transaction(
    repo: &CryptoWalletRepository,
    config: &CliConfig,
    ui: &dyn PromptUi,
    formatter: &OutputFormatter,
    wallet_identifier: String,
    to: String,
    amount: String,
    fee: String,
    gas_price: Option<String>,
    gas_limit: Option<u64>,
    nonce: Option<u64>,
    memo: Option<String>,
    sign: bool,
    confirm_poisoning_check: bool,
    expires_in: Option<u64>,
) -> Result<()> {
    let wallet = find_wallet_by_identifier(repo, &wallet_identifier).await?;

    let transaction = TransactionRequest {
        id: uuid::Uuid::new_v4(),
        wallet_id: wallet.id,
        network: wallet.network.clone(),
        from_address: wallet
            .addresses
            .first()
            .map(|a| a.address.clone())
            .unwrap_or_default(),
        to_address: to,
        amount,
        fee,
        gas_price,
        gas_limit,
        nonce,
        memo,
        raw_transaction_data: None,
        required_signatures: 1,
        created_at: chrono::Utc::now(),
        expires_at: expires_in
            .map(|mins| chrono::Utc::now() + chrono::Duration::minutes(mins as i64)),
        metadata: std::collections::HashMap::new(),
    };

    let created = repo
        .create_transaction_request(&transaction)
        .await
        .into_anyhow()?;
    formatter.print_success(&format!(
        "Created transaction request with ID: {}",
        created.id
    ));
    formatter.print_info(&format!("From: {}", created.from_address));
    formatter.print_info(&format!("To: {}", created.to_address));
    formatter.print_info(&format!("Amount: {} units", created.amount));
    formatter.print_info(&format!("Fee: {} units", created.fee));

    if !sign {
        return Ok(());
    }

    // Backend-enforced anti-poisoning check (WALLET_DESIGN.md §5 rule 3): if the to
    // address imitates any known address of this wallet, refuse to sign unless
    // --confirm-poisoning-check is given explicitly. Placed before the passphrase
    // prompt: no reason to make the user type a passphrase first just to be blocked.
    let known_addresses: Vec<String> = wallet.addresses.iter().map(|a| a.address.clone()).collect();
    persona_core::crypto::enforce_poisoning_check(
        &created.to_address,
        &known_addresses,
        confirm_poisoning_check,
    )
    .with_context(|| format!("Address-poisoning check refused '{}'", created.to_address))?;

    // Sign the created request with the wallet's first address key
    let password = if config.ui.interactive {
        ui.password("Enter wallet password to sign:", false, None)?
    } else {
        std::env::var("PERSONA_WALLET_PASSWORD")
            .context("PERSONA_WALLET_PASSWORD must be set in non-interactive mode")?
    };

    let key = signing_key_for_address(&wallet, &password, &created.from_address)
        .context("Failed to derive signing key (wrong password?)")?;
    let signature = sign_transaction(&created, &key).context("Failed to sign transaction")?;

    // Verify locally before persisting anything
    match created.network {
        BlockchainNetwork::Ethereum
        | BlockchainNetwork::Polygon
        | BlockchainNetwork::Arbitrum
        | BlockchainNetwork::Optimism
        | BlockchainNetwork::BinanceSmartChain => {
            anyhow::ensure!(
                verify_ethereum_transaction(&created, &signature)?,
                "Signature verification failed; refusing to store signed transaction"
            );
        }
        BlockchainNetwork::Solana => {
            let message = created
                .raw_transaction_data
                .clone()
                .ok_or_else(|| anyhow!("Solana signing requires raw_transaction_data"))?;
            anyhow::ensure!(
                verify_solana_transaction(&signature, &message)?,
                "Signature verification failed; refusing to store signed transaction"
            );
        }
        _ => {}
    }

    // Bitcoin raw assembly needs the UTXO set; without 'inputs'
    // metadata only the audit signature is recorded.
    let (raw_bytes, tx_hash, raw_assembled) = match build_raw_transaction(&created, &key) {
        Ok(raw) => (raw.raw, raw.hash, true),
        Err(e) => {
            formatter.print_warning(&format!(
                "⚠️  Raw transaction not assembled: {e}. \
                 Only the audit signature will be stored."
            ));
            // The schema requires a non-empty `transaction_hash`; the
            // audit-only record is identified by the digest of its
            // signature instead of a chain transaction hash.
            let audit_hash = format!(
                "audit:{}",
                hex::encode(Sha256::digest(&signature.signature))
            );
            (Vec::new(), audit_hash, false)
        }
    };

    let signed = SignedTransaction {
        id: uuid::Uuid::new_v4(),
        request: created.clone(),
        signatures: vec![signature],
        raw_signed_transaction: raw_bytes,
        transaction_hash: tx_hash.clone(),
        signed_at: chrono::Utc::now(),
        broadcast_status: persona_core::models::wallet::BroadcastStatus::NotBroadcast,
    };
    repo.create_signed_transaction(&signed)
        .await
        .into_anyhow()?;

    formatter.print_success("Transaction signed and stored");
    if raw_assembled {
        formatter.print_info(&format!("Transaction hash: {}", tx_hash));
        formatter.print_warning(
            "⚠️  Broadcast it with your node/RPC provider; Persona does not broadcast.",
        );
    }
    Ok(())
}

pub(super) async fn list_transactions(
    repo: &CryptoWalletRepository,
    formatter: &OutputFormatter,
    wallet_identifier: String,
) -> Result<()> {
    let wallet = find_wallet_by_identifier(repo, &wallet_identifier).await?;
    let transactions = repo.get_pending_requests(&wallet.id).await.into_anyhow()?;

    if transactions.is_empty() {
        formatter.print_info("No pending transactions found.");
        return Ok(());
    }

    formatter.print_info(&format!(
        "💳 Pending transactions for wallet '{}':",
        wallet.name
    ));
    for tx in &transactions {
        formatter.print_info(&format!("  ID: {}", tx.id));
        formatter.print_info(&format!("  To: {}", tx.to_address));
        formatter.print_info(&format!("  Amount: {} units", tx.amount));
        formatter.print_info(&format!("  Fee: {} units", tx.fee));
        formatter.print_info(&format!(
            "  Created: {}",
            tx.created_at.format("%Y-%m-%d %H:%M:%S UTC")
        ));
        if let Some(memo) = &tx.memo {
            formatter.print_info(&format!("  Memo: {}", memo));
        }
        formatter.print_info("");
    }
    Ok(())
}
