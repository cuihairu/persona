use super::*;

#[command(rename_all = "snake_case")]
pub async fn wallet_list_addresses(
    wallet_id: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<WalletAddressesResponse>, String> {
    let service_unlocked = {
        let guard = state.service.lock().await;
        match guard.as_ref() {
            Some(service) => service.is_unlocked(),
            None => return Ok(ApiResponse::error("Service not initialized".to_string())),
        }
    };
    if !service_unlocked {
        return Ok(ApiResponse::error("Service is locked".to_string()));
    }

    let db_path = db_path_or_return!(state);

    let db = open_db_or_return!(db_path);

    let repo = CryptoWalletRepository::new(Arc::new(db));

    let uuid = ok_or_error_response!(
        Uuid::from_str(&wallet_id).map_err(|_| "Invalid wallet UUID format".to_string())
    );
    let wallet: CryptoWallet = match repo.find_by_id(&uuid).await.map_err(|e| e.to_string())? {
        Some(wallet) => wallet,
        None => return Ok(ApiResponse::error("Wallet not found".to_string())),
    };

    let addresses = wallet
        .addresses
        .into_iter()
        .map(|addr| SerializableWalletAddress {
            address: addr.address,
            address_type: match addr.address_type {
                persona_core::models::wallet::AddressType::P2PKH => "P2PKH".to_string(),
                persona_core::models::wallet::AddressType::P2SH => "P2SH".to_string(),
                persona_core::models::wallet::AddressType::P2WPKH => "P2WPKH".to_string(),
                persona_core::models::wallet::AddressType::P2TR => "P2TR".to_string(),
                persona_core::models::wallet::AddressType::Ethereum => "ETH".to_string(),
                persona_core::models::wallet::AddressType::Solana => "SOL".to_string(),
                persona_core::models::wallet::AddressType::Custom(name) => name,
            },
            index: addr.index,
            used: addr.used,
            balance: addr.balance.unwrap_or_else(|| "-".to_string()),
            derivation_path: addr.derivation_path,
        })
        .collect();

    Ok(ApiResponse::success(WalletAddressesResponse { addresses }))
}

#[command(rename_all = "snake_case")]
pub async fn wallet_add_address(
    wallet_id: String,
    password: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<SerializableWalletAddress>, String> {
    let service_unlocked = {
        let guard = state.service.lock().await;
        match guard.as_ref() {
            Some(service) => service.is_unlocked(),
            None => return Ok(ApiResponse::error("Service not initialized".to_string())),
        }
    };
    if !service_unlocked {
        return Ok(ApiResponse::error("Service is locked".to_string()));
    }

    let wallet_id = ok_or_error_response!(
        Uuid::from_str(&wallet_id).map_err(|_| "Invalid wallet UUID format".to_string())
    );
    if password.len() < 8 {
        return Ok(ApiResponse::error(
            "Wallet password must be at least 8 characters".to_string(),
        ));
    }

    let db_path = db_path_or_return!(state);

    let db = open_db_or_return!(db_path);
    let repo = CryptoWalletRepository::new(Arc::new(db));

    let wallet: CryptoWallet = match ok_or_error_response!(repo.find_by_id(&wallet_id).await) {
        Some(wallet) => wallet,
        None => return Ok(ApiResponse::error("Wallet not found".to_string())),
    };

    if wallet.watch_only {
        return Ok(ApiResponse::error(
            "Address generation for watch-only wallets is not implemented yet.".to_string(),
        ));
    }

    if !matches!(
        wallet.wallet_type,
        persona_core::models::wallet::WalletType::HierarchicalDeterministic { .. }
    ) {
        return Ok(ApiResponse::error(
            "Address generation is only supported for HD wallets.".to_string(),
        ));
    }

    let derivation_path = wallet
        .derivation_path
        .clone()
        .unwrap_or_else(|| CryptoWallet::recommended_derivation_path(&wallet.network, 0));

    let next_index = wallet
        .addresses
        .iter()
        .map(|addr| addr.index)
        .max()
        .map(|v| v + 1)
        .unwrap_or(0);

    let encrypted_key: persona_core::crypto::wallet_encryption::EncryptedWalletKey = ok_or_error_response_ctx!(
        serde_json::from_slice(&wallet.encrypted_private_key),
        "Invalid wallet key encoding: {}"
    );
    let master_key = ok_or_error_response!(
        persona_core::crypto::wallet_encryption::decrypt_master_key(&encrypted_key, &password)
    );

    let parent = ok_or_error_response!(master_key.derive_path(&derivation_path));
    let child = ok_or_error_response!(parent.derive_child(next_index, false));

    let (address_string, address_type) = match wallet.network {
        BlockchainNetwork::Bitcoin => (
            ok_or_error_response!(
                persona_core::crypto::address_generator::generate_bitcoin_address(
                    &child,
                    persona_core::crypto::address_generator::BitcoinAddressType::P2WPKH,
                    false,
                )
            ),
            persona_core::models::wallet::AddressType::P2WPKH,
        ),
        BlockchainNetwork::Ethereum
        | BlockchainNetwork::Polygon
        | BlockchainNetwork::Arbitrum
        | BlockchainNetwork::Optimism
        | BlockchainNetwork::BinanceSmartChain => (
            ok_or_error_response!(
                persona_core::crypto::address_generator::generate_ethereum_address_checksummed(
                    &child
                )
            ),
            persona_core::models::wallet::AddressType::Ethereum,
        ),
        other => {
            return Ok(ApiResponse::error(format!(
                "Address generation not implemented for {}",
                other
            )))
        }
    };

    let wallet_address = persona_core::models::wallet::WalletAddress {
        address: address_string,
        address_type,
        derivation_path: Some(format!("{}/{}", derivation_path, next_index)),
        index: next_index,
        used: false,
        balance: None,
        last_activity: None,
        metadata: HashMap::new(),
        created_at: chrono::Utc::now(),
    };

    ok_or_error_response!(repo.add_address(&wallet_id, &wallet_address).await);
    ok_or_error_response!(repo.touch(&wallet_id).await);

    Ok(ApiResponse::success(serialize_wallet_address(
        wallet_address,
    )))
}
