use super::*;

pub(super) async fn export(
    repo: &CryptoWalletRepository,
    ui: &dyn PromptUi,
    formatter: &OutputFormatter,
    wallet_identifier: String,
    format: String,
    include_private: bool,
    output: Option<String>,
) -> Result<()> {
    use persona_core::crypto::{
        export_keystore, export_mnemonic, export_private_key, export_to_json, export_to_wif,
        export_xpub, parse_export_format, ExportFormat,
    };

    let wallet = find_wallet_by_identifier(repo, &wallet_identifier).await?;
    let export_format = parse_export_format(&format)?;
    let requires_password = export_requires_password(export_format, include_private);

    // Get password if exporting private data
    let password = if requires_password {
        formatter.print_warning("⚠️  You are about to export private key data!");
        let pwd = ui.password("Enter wallet password:", false, None)?;
        Some(pwd)
    } else {
        None
    };

    let exported_data = match export_format {
        ExportFormat::Mnemonic => {
            let pwd = password.ok_or_else(|| anyhow!("Password required for mnemonic export"))?;
            export_mnemonic(&wallet, &pwd).context("Failed to export mnemonic")?
        }
        ExportFormat::PrivateKey => {
            let pwd =
                password.ok_or_else(|| anyhow!("Password required for private key export"))?;
            export_private_key(&wallet, &pwd).context("Failed to export private key")?
        }
        ExportFormat::Wif => {
            let pwd = password.ok_or_else(|| anyhow!("Password required for WIF export"))?;
            export_to_wif(&wallet, &pwd).context("Failed to export WIF")?
        }
        ExportFormat::Xpub => export_xpub(&wallet).context("Failed to export xpub")?,
        ExportFormat::Json => export_to_json(&wallet, include_private, password.as_deref())
            .context("Failed to export to JSON")?,
        ExportFormat::Keystore => {
            let pwd = password.ok_or_else(|| anyhow!("Password required for keystore export"))?;
            export_keystore(&wallet, &pwd).context("Failed to export keystore")?
        }
    };

    // Output to file or stdout
    if let Some(output_path) = output {
        std::fs::write(&output_path, exported_data.as_bytes())
            .context("Failed to write export file")?;
        formatter.print_success(&format!("✅ Exported wallet to: {}", output_path));
    } else {
        formatter.print_success("Wallet Export:");
        println!("{}", exported_data);
    }

    // Keystore JSON always wraps the private key, regardless of the
    // include_private flag.
    if include_private || matches!(export_format, ExportFormat::Keystore) {
        formatter.print_warning("\n⚠️  Security Warning:");
        formatter.print_info("- This export contains sensitive private data");
        formatter.print_info("- Store it securely and delete it when done");
        formatter.print_info("- Never share this data with anyone");
    }
    Ok(())
}

pub(super) async fn import(
    repo: &CryptoWalletRepository,
    config: &CliConfig,
    ui: &dyn PromptUi,
    formatter: &OutputFormatter,
    format: String,
    data: String,
    name: Option<String>,
) -> Result<()> {
    use persona_core::crypto::{
        import_from_json, import_from_mnemonic, import_from_private_key, import_from_wif,
        parse_import_format, ImportFormat,
    };

    let import_format = parse_import_format(&format)?;

    let password = ui.password(
        "Enter a password to encrypt the imported wallet:",
        false,
        None,
    )?;

    if password.len() < 8 {
        bail!("Password must be at least 8 characters long");
    }

    // Read import data (from file or direct input)
    let import_data = if std::path::Path::new(&data).exists() {
        std::fs::read_to_string(&data).context("Failed to read import file")?
    } else {
        data.clone()
    };

    // Wallet rows carry a foreign key into `identities`, so the
    // imported wallet must belong to the workspace's default identity.
    let identity_id = resolve_default_identity_id(config).await?;

    let wallet = match import_format {
        ImportFormat::Mnemonic => {
            let network_input =
                ui.input("Enter network (bitcoin/ethereum/solana):", None, false)?;
            let network = parse_network(network_input.trim())?;

            let count_input =
                ui.input_with_default("Enter number of addresses to derive (default: 20):", "20")?;
            let address_count = count_input.trim().parse().unwrap_or(20);

            let wallet_name = name.unwrap_or_else(|| "Imported Wallet".to_string());

            import_from_mnemonic(
                identity_id,
                wallet_name,
                import_data.trim(),
                "",
                network,
                None,
                address_count,
                &password,
            )
            .context("Failed to import from mnemonic")?
        }
        ImportFormat::PrivateKey => {
            let network_input =
                ui.input("Enter network (bitcoin/ethereum/solana):", None, false)?;
            let network = parse_network(network_input.trim())?;

            let wallet_name = name.unwrap_or_else(|| "Imported Wallet".to_string());

            import_from_private_key(
                identity_id,
                wallet_name,
                import_data.trim(),
                network,
                &password,
            )
            .context("Failed to import from private key")?
        }
        ImportFormat::Wif => {
            let wallet_name = name.unwrap_or_else(|| "Imported Wallet".to_string());

            import_from_wif(identity_id, wallet_name, import_data.trim(), &password)
                .context("Failed to import from WIF")?
        }
        ImportFormat::Json => import_from_json(identity_id, name, import_data.trim(), &password)
            .context("Failed to import from JSON export")?,
        ImportFormat::Keystore => {
            // Keystore JSON is defined over Ethereum-style secp256k1
            // keys; the format itself carries no network hint.
            let secret = persona_core::crypto::wallet_encryption::import_from_keystore(
                import_data.trim(),
                &password,
            )
            .context("Failed to import keystore")?;
            let wallet_name = name.unwrap_or_else(|| "Imported Wallet".to_string());
            import_from_private_key(
                identity_id,
                wallet_name,
                &hex::encode(secret),
                BlockchainNetwork::Ethereum,
                &password,
            )
            .context("Failed to import from keystore")?
        }
    };

    let created = repo.create(&wallet).await.into_anyhow()?;
    formatter.print_success(&format!(
        "✅ Imported wallet '{}' with ID: {}",
        created.name, created.id
    ));
    formatter.print_info(&format!("Addresses: {}", created.addresses.len()));
    Ok(())
}
