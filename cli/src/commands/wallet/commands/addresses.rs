use super::*;

pub(super) async fn add_address(
    repo: &CryptoWalletRepository,
    formatter: &OutputFormatter,
    wallet_id: uuid::Uuid,
    address: String,
    address_type: String,
    index: u32,
    derivation_path: Option<String>,
) -> Result<()> {
    let _wallet = repo
        .find_by_id(&wallet_id)
        .await
        .into_anyhow()?
        .ok_or_else(|| anyhow!("Wallet with ID {} not found", wallet_id))?;

    let addr_type = parse_address_type(&address_type)?;
    let wallet_address = WalletAddress {
        address: address.clone(),
        address_type: addr_type,
        derivation_path,
        index,
        used: false,
        balance: None,
        last_activity: None,
        metadata: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };

    repo.add_address(&wallet_id, &wallet_address)
        .await
        .into_anyhow()?;
    formatter.print_success(&format!("Added address '{}' to wallet", address));
    Ok(())
}

pub(super) async fn list_addresses(
    repo: &CryptoWalletRepository,
    formatter: &OutputFormatter,
    wallet_identifier: String,
    used: bool,
    unused: bool,
    limit: Option<usize>,
) -> Result<()> {
    let wallet = find_wallet_by_identifier(repo, &wallet_identifier).await?;

    let mut addresses: Vec<_> = wallet
        .addresses
        .iter()
        .filter(|addr| (!used || addr.used) && (!unused || !addr.used))
        .collect();

    if let Some(lim) = limit {
        addresses.truncate(lim);
    }

    if addresses.is_empty() {
        formatter.print_info("No addresses match the specified filters.");
        return Ok(());
    }

    let table_data: Vec<AddressTable> = addresses
        .iter()
        .map(|addr| AddressTable {
            index: addr.index,
            address: format!(
                "{}...{}",
                &addr.address[..std::cmp::min(addr.address.len(), 15)],
                &addr.address[std::cmp::max(addr.address.len().saturating_sub(8), 0)..]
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

    let table = Table::new(&table_data).with(Style::modern()).to_string();
    formatter.print_info(&format!("📝 Addresses for wallet '{}':", wallet.name));
    formatter.print_output(&table);

    if addresses.len() < wallet.addresses.len() {
        formatter.print_info(&format!(
            "Showing {} of {} addresses",
            addresses.len(),
            wallet.addresses.len()
        ));
    }
    Ok(())
}

pub(super) async fn mark_used(
    repo: &CryptoWalletRepository,
    formatter: &OutputFormatter,
    wallet_identifier: String,
    address: String,
) -> Result<()> {
    let wallet = find_wallet_by_identifier(repo, &wallet_identifier).await?;
    let updated = repo
        .update_address_usage(&wallet.id, &address, true)
        .await
        .into_anyhow()?;

    if updated {
        formatter.print_success(&format!("Marked address '{}' as used", address));
    } else {
        formatter.print_error(&format!("Address '{}' not found in wallet", address));
    }
    Ok(())
}
