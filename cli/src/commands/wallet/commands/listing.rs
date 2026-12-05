use super::*;

/// Table display for CryptoWallet
#[derive(Tabled)]
struct WalletTable {
    #[tabled(rename = "ID")]
    id: String,
    #[tabled(rename = "Name")]
    name: String,
    #[tabled(rename = "Network")]
    network: String,
    #[tabled(rename = "Type")]
    wallet_type: String,
    #[tabled(rename = "Security")]
    security: String,
    #[tabled(rename = "Addresses")]
    address_count: String,
    #[tabled(rename = "Watch-Only")]
    watch_only: String,
}

pub(super) async fn list(
    repo: &CryptoWalletRepository,
    formatter: &OutputFormatter,
    network: Option<String>,
    security_level: Option<String>,
    watch_only: bool,
    search: Option<String>,
) -> Result<()> {
    let mut wallets = if let Some(level_str) = security_level {
        let level = parse_wallet_security_level(&level_str)?;
        repo.find_by_security_level(&level).await.into_anyhow()?
    } else if let Some(net_str) = network {
        let network = parse_network(&net_str)?;
        repo.find_by_network(&network).await.into_anyhow()?
    } else {
        repo.find_all().await.into_anyhow()?
    };

    if let Some(pattern) = search {
        let needle = pattern.to_lowercase();
        wallets.retain(|wallet| wallet.name.to_lowercase().contains(&needle));
    }

    if wallets.is_empty() {
        formatter.print_info("No wallets found.");
        return Ok(());
    }

    let filtered_wallets: Vec<_> = wallets
        .into_iter()
        .filter(|w| !watch_only || w.watch_only)
        .collect();

    if filtered_wallets.is_empty() {
        formatter.print_info("No wallets match the specified filters.");
        return Ok(());
    }

    let table_data: Vec<WalletTable> = filtered_wallets
        .iter()
        .map(|w| WalletTable {
            id: w.id.to_string().chars().take(8).collect(),
            name: w.name.clone(),
            network: format!("{}", w.network),
            wallet_type: format_wallet_type(&w.wallet_type),
            security: format!("{}", w.security_level),
            address_count: w.addresses.len().to_string(),
            watch_only: if w.watch_only { "✓" } else { "✗" }.to_string(),
        })
        .collect();

    let table = Table::new(&table_data).with(Style::modern()).to_string();
    formatter.print_output(&table);
    Ok(())
}

pub(super) async fn show(
    repo: &CryptoWalletRepository,
    formatter: &OutputFormatter,
    wallet_identifier: String,
) -> Result<()> {
    let wallet = find_wallet_by_identifier(repo, &wallet_identifier).await?;

    formatter.print_info(&format!("🔐 Crypto Wallet: {}", wallet.name));
    formatter.print_info(&format!("ID: {}", wallet.id));
    formatter.print_info(&format!("Network: {}", wallet.network));
    formatter.print_info(&format!(
        "Type: {}",
        format_wallet_type(&wallet.wallet_type)
    ));
    formatter.print_info(&format!("Security Level: {}", wallet.security_level));
    formatter.print_info(&format!(
        "Watch-Only: {}",
        if wallet.watch_only { "Yes" } else { "No" }
    ));

    if let Some(desc) = &wallet.description {
        formatter.print_info(&format!("Description: {}", desc));
    }

    if let Some(path) = &wallet.derivation_path {
        formatter.print_info(&format!("Derivation Path: {}", path));
    }

    if let Some(xpub) = &wallet.extended_public_key {
        formatter.print_info(&format!(
            "Extended Public Key: {}...",
            &xpub[..std::cmp::min(xpub.len(), 20)]
        ));
    }

    formatter.print_info(&format!("Address Count: {}", wallet.addresses.len()));
    formatter.print_info(&format!("Security Score: {}/100", wallet.security_score()));

    let unused_count = wallet.get_unused_addresses().len();
    formatter.print_info(&format!("Unused Addresses: {}", unused_count));

    formatter.print_info(&format!(
        "Created: {}",
        wallet.created_at.format("%Y-%m-%d %H:%M:%S UTC")
    ));
    formatter.print_info(&format!(
        "Updated: {}",
        wallet.updated_at.format("%Y-%m-%d %H:%M:%S UTC")
    ));

    // Show addresses
    if !wallet.addresses.is_empty() {
        formatter.print_info("\n📝 Addresses:");
        let address_data: Vec<AddressTable> = wallet
            .addresses
            .iter()
            .take(10) // Limit to first 10 for readability
            .map(|addr| AddressTable {
                index: addr.index,
                address: format!(
                    "{}...{}",
                    &addr.address[..std::cmp::min(addr.address.len(), 10)],
                    &addr.address[std::cmp::max(addr.address.len().saturating_sub(10), 0)..]
                ),
                address_type: format_address_type(&addr.address_type),
                used: if addr.used { "✓" } else { "✗" }.to_string(),
                balance: addr
                    .balance
                    .clone()
                    .unwrap_or_else(|| "Unknown".to_string()),
                last_activity: addr
                    .last_activity
                    .map(|dt| dt.format("%Y-%m-%d").to_string())
                    .unwrap_or_else(|| "Never".to_string()),
            })
            .collect();

        let address_table = Table::new(&address_data).with(Style::modern()).to_string();
        formatter.print_output(&address_table);

        if wallet.addresses.len() > 10 {
            formatter.print_info(&format!(
                "... and {} more addresses",
                wallet.addresses.len() - 10
            ));
        }
    }
    Ok(())
}

pub(super) async fn stats(
    repo: &CryptoWalletRepository,
    formatter: &OutputFormatter,
    wallet_identifier: Option<String>,
) -> Result<()> {
    if let Some(identifier) = wallet_identifier {
        let wallet = find_wallet_by_identifier(repo, &identifier).await?;
        let stats = repo.get_transaction_stats(&wallet.id).await.into_anyhow()?;

        formatter.print_info(&format!("📊 Statistics for wallet '{}':", wallet.name));
        formatter.print_info(&format!("Network: {}", wallet.network));
        formatter.print_info(&format!("Security Level: {}", wallet.security_level));
        formatter.print_info(&format!("Total Addresses: {}", wallet.addresses.len()));
        formatter.print_info(&format!(
            "Unused Addresses: {}",
            wallet.get_unused_addresses().len()
        ));
        formatter.print_info(&format!("Security Score: {}/100", wallet.security_score()));
        formatter.print_info(&format!("Total Transactions: {}", stats.total_transactions));
        formatter.print_info(&format!(
            "Successful Transactions: {}",
            stats.successful_transactions
        ));
        formatter.print_info(&format!(
            "Failed Transactions: {}",
            stats.failed_transactions
        ));
        formatter.print_info(&format!(
            "Total Amount Sent: {} units",
            stats.total_amount_sent
        ));
    } else {
        // System-wide statistics (simplified)
        formatter.print_info("📊 System Wallet Statistics:");
        formatter.print_info("Wallet feature is in development");
        formatter.print_info("Use 'persona wallet list' to see available wallets");
    }
    Ok(())
}
