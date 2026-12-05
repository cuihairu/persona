use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn create(
    repo: &CryptoWalletRepository,
    config: &CliConfig,
    formatter: &OutputFormatter,
    name: String,
    description: Option<String>,
    network: String,
    wallet_type: String,
    bip_version: Option<u32>,
    address_count: Option<usize>,
    watch_only: bool,
    xpub: Option<String>,
    security_level: Option<String>,
    derivation_path: Option<String>,
) -> Result<()> {
    let network = parse_network(&network)?;
    let wallet_type = parse_wallet_type(&wallet_type, bip_version, address_count)?;
    let security_level = security_level
        .map(|s| parse_wallet_security_level(&s))
        .transpose()?
        .unwrap_or(WalletSecurityLevel::Medium);

    if watch_only {
        if xpub.is_none() {
            bail!("Watch-only wallets require an extended public key (--xpub)");
        }

        let identity_id = resolve_default_identity_id(config).await?;
        let wallet = CryptoWallet::new_watch_only(identity_id, name, network, xpub.unwrap());

        let created = repo.create(&wallet).await.into_anyhow()?;
        formatter.print_success(&format!(
            "👁️ Created watch-only wallet '{}' with ID: {}",
            created.name, created.id
        ));
    } else {
        let identity_id = resolve_default_identity_id(config).await?;
        // For now, create with placeholder encrypted key
        // In real implementation, this would involve key generation and encryption
        let mut wallet = CryptoWallet::new(
            identity_id,
            name,
            network,
            wallet_type,
            vec![1, 2, 3, 4], // Placeholder encrypted private key
        );

        wallet.description = description;
        wallet.security_level = security_level;
        wallet.derivation_path = derivation_path;

        let created = repo.create(&wallet).await.into_anyhow()?;
        formatter.print_success(&format!(
            "🔐 Created wallet '{}' with ID: {}",
            created.name, created.id
        ));
        formatter.print_warning("⚠️  This is a demo implementation with placeholder encryption.");
        formatter
            .print_info("In a production environment, private keys would be securely encrypted.");
    }
    Ok(())
}

pub(super) async fn create_watch_only(
    repo: &CryptoWalletRepository,
    config: &CliConfig,
    formatter: &OutputFormatter,
    name: String,
    description: Option<String>,
    network: String,
    xpub: String,
) -> Result<()> {
    let network = parse_network(&network)?;
    let identity_id = resolve_default_identity_id(config).await?;
    let mut wallet = CryptoWallet::new_watch_only(identity_id, name, network, xpub);

    wallet.description = description;

    let created = repo.create(&wallet).await.into_anyhow()?;
    formatter.print_success(&format!(
        "👁️ Created watch-only wallet '{}' with ID: {}",
        created.name, created.id
    ));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn generate(
    repo: &CryptoWalletRepository,
    config: &CliConfig,
    ui: &dyn PromptUi,
    formatter: &OutputFormatter,
    name: String,
    network: String,
    hd: bool,
    account: u32,
    address_count: usize,
) -> Result<()> {
    use persona_core::crypto::{import_from_mnemonic, MnemonicWordCount, SecureMnemonic};

    let network = parse_network(&network)?;
    let network_str = network.to_string();

    // Prompt for password
    let password = ui.password("🔐 Enter a password to encrypt your wallet:", false, None)?;

    if password.len() < 8 {
        bail!("Password must be at least 8 characters long");
    }

    // Generate mnemonic
    formatter.print_info("🎲 Generating new mnemonic phrase...");
    let mnemonic = SecureMnemonic::generate(MnemonicWordCount::Words24)
        .context("Failed to generate mnemonic")?;
    let mnemonic_phrase = mnemonic.phrase();

    // Show mnemonic to user (IMPORTANT: they must write this down!)
    formatter.print_warning("\n⚠️  IMPORTANT: Write down your recovery phrase!");
    formatter.print_warning("This is the ONLY way to recover your wallet if you lose access.\n");
    formatter.print_success(&format!("Recovery Phrase:\n{}\n", mnemonic_phrase));
    ui.input(
        "Press Enter after you've written it down securely...",
        None,
        true,
    )?;

    // Create wallet using import function
    let derivation_path = if hd {
        Some(CryptoWallet::recommended_derivation_path(&network, account))
    } else {
        None
    };

    let identity_id = resolve_default_identity_id(config).await?;
    let wallet = import_from_mnemonic(
        identity_id,
        name.clone(),
        &mnemonic_phrase,
        "", // No additional passphrase
        network,
        derivation_path.clone(),
        address_count,
        &password,
    )
    .context("Failed to create wallet from mnemonic")?;

    let created = repo.create(&wallet).await.into_anyhow()?;

    formatter.print_success(&format!(
        "🔐 Generated new wallet '{}' with ID: {}",
        created.name, created.id
    ));
    formatter.print_info(&format!("Network: {}", network_str));
    formatter.print_info(&format!("Addresses generated: {}", address_count));

    if let Some(path) = &created.derivation_path {
        formatter.print_info(&format!("Derivation Path: {}", path));
    }

    formatter.print_warning("\n⚠️  Security Reminder:");
    formatter.print_info("- Keep your recovery phrase safe and offline");
    formatter.print_info("- Never share your recovery phrase with anyone");
    formatter.print_info("- Your password is required to use this wallet");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn update(
    repo: &CryptoWalletRepository,
    formatter: &OutputFormatter,
    wallet_id: uuid::Uuid,
    name: Option<String>,
    description: Option<String>,
    security_level: Option<String>,
    add_tag: Option<String>,
    remove_tag: Option<String>,
    platform: Option<String>,
    purpose: Option<String>,
    note: Option<String>,
) -> Result<()> {
    let mut wallet = repo
        .find_by_id(&wallet_id)
        .await
        .into_anyhow()?
        .ok_or_else(|| anyhow!("Wallet with ID {} not found", wallet_id))?;

    // Update fields
    if let Some(n) = name {
        wallet.name = n;
    }
    if let Some(d) = description {
        wallet.description = Some(d);
    }
    if let Some(level_str) = security_level {
        let level = parse_wallet_security_level(&level_str)?;
        wallet.security_level = level;
    }

    // Update metadata
    if let Some(tag) = add_tag {
        if !wallet.metadata.tags.contains(&tag) {
            wallet.metadata.tags.push(tag);
        }
    }
    if let Some(tag) = remove_tag {
        wallet.metadata.tags.retain(|t| t != &tag);
    }
    if let Some(p) = platform {
        wallet.metadata.platform = Some(p);
    }
    if let Some(purp) = purpose {
        wallet.metadata.purpose = Some(purp);
    }
    if let Some(n) = note {
        wallet.metadata.notes = Some(n);
    }

    wallet.updated_at = chrono::Utc::now();

    let updated = repo.update(&wallet).await.into_anyhow()?;
    formatter.print_success(&format!("Updated wallet '{}'", updated.name));
    Ok(())
}

pub(super) async fn delete(
    repo: &CryptoWalletRepository,
    formatter: &OutputFormatter,
    wallet_id: uuid::Uuid,
    force: bool,
) -> Result<()> {
    let wallet = repo
        .find_by_id(&wallet_id)
        .await
        .into_anyhow()?
        .ok_or_else(|| anyhow!("Wallet with ID {} not found", wallet_id))?;

    if !force {
        formatter.print_warning(&format!(
            "This will permanently delete wallet '{}'",
            wallet.name
        ));
        formatter.print_warning("All associated addresses and transactions will be removed.");
        formatter.print_warning("Use --force to skip this confirmation.");
        return Ok(());
    }

    let deleted = repo.delete(&wallet_id).await.into_anyhow()?;
    if deleted {
        formatter.print_success(&format!("Deleted wallet '{}'", wallet.name));
    } else {
        formatter.print_error("Failed to delete wallet");
    }
    Ok(())
}

pub(super) async fn passwd(
    repo: &CryptoWalletRepository,
    config: &CliConfig,
    ui: &dyn PromptUi,
    formatter: &OutputFormatter,
    wallet_identifier: String,
) -> Result<()> {
    execute_passwd(repo, &wallet_identifier, config, ui, formatter).await?;
    Ok(())
}
