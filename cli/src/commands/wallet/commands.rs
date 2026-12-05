use super::*;

mod addresses;
mod lifecycle;
mod listing;
mod transactions;
mod transfer;

/// Table display for WalletAddress
#[derive(Tabled)]
struct AddressTable {
    #[tabled(rename = "Index")]
    index: u32,
    #[tabled(rename = "Address")]
    address: String,
    #[tabled(rename = "Type")]
    address_type: String,
    #[tabled(rename = "Used")]
    used: String,
    #[tabled(rename = "Balance")]
    balance: String,
    #[tabled(rename = "Last Activity")]
    last_activity: String,
}

pub async fn handle_wallet(args: WalletArgs, config: &CliConfig) -> Result<()> {
    handle_wallet_with(args, config, &TerminalUi).await
}

/// Like [`handle_wallet`], but every interactive prompt is driven through
/// `ui` so tests can script the terminal (see [`crate::utils::prompt`]).
pub(crate) async fn handle_wallet_with(
    args: WalletArgs,
    config: &CliConfig,
    ui: &dyn PromptUi,
) -> Result<()> {
    let repo = init_wallet_repository(config).await?;
    let formatter = OutputFormatter;

    match args.command {
        WalletCommand::List {
            network,
            security_level,
            watch_only,
            search,
        } => {
            listing::list(
                &repo,
                &formatter,
                network,
                security_level,
                watch_only,
                search,
            )
            .await
        }

        WalletCommand::Show { wallet_identifier } => {
            listing::show(&repo, &formatter, wallet_identifier).await
        }

        WalletCommand::Create {
            name,
            description,
            network,
            wallet_type,
            bip_version,
            address_count,
            watch_only,
            xpub,
            security_level,
            mnemonic: _,
            private_key: _,
            derivation_path,
        } => {
            lifecycle::create(
                &repo,
                config,
                &formatter,
                name,
                description,
                network,
                wallet_type,
                bip_version,
                address_count,
                watch_only,
                xpub,
                security_level,
                derivation_path,
            )
            .await
        }

        WalletCommand::CreateWatchOnly {
            name,
            description,
            network,
            xpub,
            address_count: _,
        } => {
            lifecycle::create_watch_only(
                &repo,
                config,
                &formatter,
                name,
                description,
                network,
                xpub,
            )
            .await
        }

        WalletCommand::Generate {
            name,
            description: _,
            network,
            hd,
            bip_version: _,
            account,
            address_count,
        } => {
            lifecycle::generate(
                &repo,
                config,
                ui,
                &formatter,
                name,
                network,
                hd,
                account,
                address_count,
            )
            .await
        }

        WalletCommand::Update {
            wallet_id,
            name,
            description,
            security_level,
            add_tag,
            remove_tag,
            platform,
            purpose,
            note,
        } => {
            lifecycle::update(
                &repo,
                &formatter,
                wallet_id,
                name,
                description,
                security_level,
                add_tag,
                remove_tag,
                platform,
                purpose,
                note,
            )
            .await
        }

        WalletCommand::Delete { wallet_id, force } => {
            lifecycle::delete(&repo, &formatter, wallet_id, force).await
        }

        WalletCommand::Passwd { wallet_identifier } => {
            lifecycle::passwd(&repo, config, ui, &formatter, wallet_identifier).await
        }

        WalletCommand::ExportPsbt {
            wallet_identifier,
            to,
            amount,
            fee,
            inputs,
            change_address,
            confirm_poisoning_check,
        } => {
            transactions::export_psbt(
                &repo,
                &formatter,
                wallet_identifier,
                to,
                amount,
                fee,
                inputs,
                change_address,
                confirm_poisoning_check,
            )
            .await
        }

        WalletCommand::SignPsbt {
            wallet_identifier,
            psbt,
        } => transactions::sign_psbt(&repo, config, ui, &formatter, wallet_identifier, psbt).await,

        WalletCommand::FinalizePsbt { psbt } => transactions::finalize_psbt(&formatter, psbt).await,

        WalletCommand::AddAddress {
            wallet_id,
            address,
            address_type,
            index,
            derivation_path,
        } => {
            addresses::add_address(
                &repo,
                &formatter,
                wallet_id,
                address,
                address_type,
                index,
                derivation_path,
            )
            .await
        }

        WalletCommand::ListAddresses {
            wallet_identifier,
            used,
            unused,
            limit,
        } => {
            addresses::list_addresses(&repo, &formatter, wallet_identifier, used, unused, limit)
                .await
        }

        WalletCommand::MarkUsed {
            wallet_identifier,
            address,
        } => addresses::mark_used(&repo, &formatter, wallet_identifier, address).await,

        WalletCommand::Stats { wallet_identifier } => {
            listing::stats(&repo, &formatter, wallet_identifier).await
        }

        WalletCommand::Export {
            wallet_identifier,
            format,
            include_private,
            output,
        } => {
            transfer::export(
                &repo,
                ui,
                &formatter,
                wallet_identifier,
                format,
                include_private,
                output,
            )
            .await
        }

        WalletCommand::Import { format, data, name } => {
            transfer::import(&repo, config, ui, &formatter, format, data, name).await
        }

        WalletCommand::CreateTransaction {
            wallet_identifier,
            to,
            amount,
            fee,
            gas_price,
            gas_limit,
            nonce,
            memo,
            sign,
            confirm_poisoning_check,
            broadcast: _,
            expires_in,
        } => {
            transactions::create_transaction(
                &repo,
                config,
                ui,
                &formatter,
                wallet_identifier,
                to,
                amount,
                fee,
                gas_price,
                gas_limit,
                nonce,
                memo,
                sign,
                confirm_poisoning_check,
                expires_in,
            )
            .await
        }

        WalletCommand::ListTransactions {
            wallet_identifier,
            pending: _,
            signed: _,
            broadcast: _,
        } => transactions::list_transactions(&repo, &formatter, wallet_identifier).await,
    }
}

// Helper functions

/// `persona wallet passwd` — re-wrap a wallet's private key and mnemonic
/// under a new password (WALLET_DESIGN.md §3).
///
/// Old-key decryption and rewrapping both complete before the write-back: if any step
/// fails the original wallet row stays untouched, so there is never a half-written state
/// where the two materials disagree on the passphrase. The old passphrase is resolved the
/// same way as signing (`PERSONA_WALLET_PASSWORD` env takes priority, a prompt in
/// interactive mode); the new passphrase is typed interactively (same rule as
/// `persona passwd`: no env override — a stale environment variable must never be able
/// to rotate the passphrase silently).
async fn execute_passwd(
    repo: &CryptoWalletRepository,
    wallet_identifier: &str,
    config: &CliConfig,
    ui: &dyn PromptUi,
    formatter: &OutputFormatter,
) -> Result<()> {
    let wallet = find_wallet_by_identifier(repo, wallet_identifier).await?;

    if wallet.watch_only {
        bail!("Watch-only wallets hold no key material to re-wrap");
    }

    let old_password = if config.ui.interactive {
        ui.password("Enter current wallet password:", false, None)?
    } else {
        std::env::var("PERSONA_WALLET_PASSWORD")
            .context("PERSONA_WALLET_PASSWORD must be set in non-interactive mode")?
    };

    if !config.ui.interactive {
        bail!("The new wallet password is interactive-only; re-run in an interactive terminal");
    }

    let new_password = ui.password(
        "Set a new wallet password",
        false,
        Some(("Confirm new wallet password", "Passwords don't match")),
    )?;
    if new_password == old_password {
        bail!("New password must be different from the current password");
    }
    if new_password.len() < 8 {
        bail!("New password must be at least 8 characters");
    }

    // Decrypt everything first (a wrong old passphrase fails here, leaving no half-written state), then rewrap everything.
    let old_key: EncryptedWalletKey = serde_json::from_slice(&wallet.encrypted_private_key)
        .map_err(|e| anyhow!("Stored private key is not valid wallet encryption JSON: {e}"))?;
    let new_key = change_wallet_password(&old_key, &old_password, &new_password)
        .map_err(|e| anyhow!("Failed to re-wrap private key (wrong password?): {e}"))?;

    let new_mnemonic_bytes = if let Some(bytes) = &wallet.encrypted_mnemonic {
        let old_mnemonic: EncryptedMnemonic = serde_json::from_slice(bytes)
            .map_err(|e| anyhow!("Stored mnemonic is not valid wallet encryption JSON: {e}"))?;
        let new_mnemonic = change_mnemonic_password(&old_mnemonic, &old_password, &new_password)
            .map_err(|e| anyhow!("Failed to re-wrap mnemonic: {e}"))?;
        Some(serde_json::to_vec(&new_mnemonic)?)
    } else {
        None
    };

    let mut updated = wallet.clone();
    updated.encrypted_private_key = serde_json::to_vec(&new_key)?;
    updated.encrypted_mnemonic = new_mnemonic_bytes;
    updated.updated_at = chrono::Utc::now();
    repo.update(&updated).await.into_anyhow()?;

    formatter.print_success(&format!("Wallet password changed for '{}'", updated.name));
    Ok(())
}

pub(super) async fn init_wallet_repository(config: &CliConfig) -> Result<CryptoWalletRepository> {
    let db_path = config.get_database_path();
    let db = Database::from_file(&db_path)
        .await
        .into_anyhow()
        .with_context(|| format!("Failed to open database at {}", db_path.display()))?;
    db.migrate()
        .await
        .into_anyhow()
        .context("Failed to run database migrations")?;
    Ok(CryptoWalletRepository::new(Arc::new(db)))
}

/// Resolve the identity a new wallet belongs to: the workspace's active
/// identity if set, otherwise the first identity in the database. Wallets
/// cannot be created without one (`identity_id` is a foreign key).
pub(super) async fn resolve_default_identity_id(config: &CliConfig) -> Result<uuid::Uuid> {
    use persona_core::storage::{IdentityRepository, WorkspaceRepository};
    use persona_core::Repository;

    let db_path = config.get_database_path();
    let db = Database::from_file(&db_path)
        .await
        .into_anyhow()
        .with_context(|| format!("Failed to open database at {}", db_path.display()))?;
    db.migrate()
        .await
        .into_anyhow()
        .context("Failed to run database migrations")?;

    let path_str = config.workspace.path.to_string_lossy().to_string();
    if let Some(active_id) = WorkspaceRepository::new(db.clone())
        .find_by_path(&path_str)
        .await
        .into_anyhow()?
        .and_then(|ws| ws.active_identity_id)
    {
        return Ok(active_id);
    }

    IdentityRepository::new(db)
        .find_all()
        .await
        .into_anyhow()?
        .into_iter()
        .next()
        .map(|identity| identity.id)
        .ok_or_else(|| anyhow!("No identity found. Create one with 'persona add' first"))
}

pub(super) async fn find_wallet_by_identifier(
    repo: &CryptoWalletRepository,
    identifier: &str,
) -> Result<CryptoWallet> {
    let identifier = identifier.trim();
    if identifier.is_empty() {
        bail!("Wallet identifier cannot be empty");
    }

    if let Ok(uuid) = uuid::Uuid::parse_str(identifier) {
        return repo
            .find_by_id(&uuid)
            .await
            .into_anyhow()?
            .ok_or_else(|| anyhow!("Wallet with ID {} not found", uuid));
    }

    // Allow shortened IDs (CLI list shows first 8 chars).
    let looks_like_id_prefix = identifier.len() >= 8
        && identifier.len() <= 32
        && identifier.chars().all(|c| c.is_ascii_hexdigit());
    if looks_like_id_prefix {
        let matches = repo.find_by_id_prefix(identifier).await.into_anyhow()?;

        match matches.len() {
            0 => { /* fall through to name search */ }
            1 => return Ok(matches.into_iter().next().unwrap()),
            _ => {
                let listed = matches
                    .iter()
                    .take(10)
                    .map(|w| format!("- {} ({})", w.name, w.id))
                    .collect::<Vec<_>>()
                    .join("\n");
                bail!(
                    "Multiple wallets match ID prefix '{}':\n{}\nPlease use the full wallet ID.",
                    identifier,
                    listed
                );
            }
        }
    }

    // Case-insensitive exact name match.
    let exact = repo.find_by_name(identifier).await.into_anyhow()?;
    match exact.len() {
        0 => { /* fall through to fuzzy */ }
        1 => return Ok(exact.into_iter().next().unwrap()),
        _ => {
            let listed = exact
                .iter()
                .take(10)
                .map(|w| format!("- {} ({})", w.name, w.id))
                .collect::<Vec<_>>()
                .join("\n");
            bail!(
                "Multiple wallets are named '{}':\n{}\nPlease use the wallet ID.",
                identifier,
                listed
            );
        }
    }

    // Fuzzy name search (substring).
    let matches = repo.find_by_name_like(identifier).await.into_anyhow()?;
    match matches.len() {
        0 => bail!("Wallet '{}' not found", identifier),
        1 => Ok(matches.into_iter().next().unwrap()),
        _ => {
            let listed = matches
                .iter()
                .take(10)
                .map(|w| format!("- {} ({})", w.name, w.id))
                .collect::<Vec<_>>()
                .join("\n");
            bail!(
                "Multiple wallets match '{}':\n{}\nPlease use the wallet ID.",
                identifier,
                listed
            );
        }
    }
}
