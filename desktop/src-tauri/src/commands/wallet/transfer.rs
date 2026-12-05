use super::*;

#[command(rename_all = "snake_case")]
pub async fn wallet_import(
    identity_id: String,
    request: WalletImportRequest,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<SerializableWallet>, String> {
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

    let identity_id = ok_or_error_response!(
        Uuid::from_str(&identity_id).map_err(|_| "Invalid identity UUID format".to_string())
    );
    let wallet = match import_wallet_from_request(identity_id, &request) {
        Ok(wallet) => wallet,
        Err(error) => return Ok(ApiResponse::error(error)),
    };

    let db_path = db_path_or_return!(state);

    let db = open_db_or_return!(db_path);
    let repo = CryptoWalletRepository::new(Arc::new(db));

    let created = ok_or_error_response!(repo.create(&wallet).await);
    Ok(ApiResponse::success(serialize_wallet_summary(&created)))
}

#[command]
pub async fn wallet_export(
    request: WalletExportRequest,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<String>, String> {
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

    let wallet_id =
        ok_or_error_response!(Uuid::from_str(&request.wallet_id)
            .map_err(|_| "Invalid wallet UUID format".to_string()));
    let wallet = match ok_or_error_response!(repo.find_by_id(&wallet_id).await) {
        Some(wallet) => wallet,
        None => return Ok(ApiResponse::error("Wallet not found".to_string())),
    };

    // Export ruling (`V1-AUTHZ-010`): the desktop wallet export judges the
    // same Export decision as every other export face, on the identity the
    // wallet belongs to. The interactive confirmation lives at the UI edge
    // (InteractionRequired passes through here).
    {
        let guard = state.service.lock().await;
        match guard.as_ref() {
            Some(service) => {
                if let Err(e) = service
                    .ensure_identity_export_allowed(&wallet.identity_id)
                    .await
                {
                    let (code, msg) = crate::error::map_persona_error(&e);
                    return Ok(match code {
                        Some(code) => ApiResponse::error_with_code(code, msg),
                        None => ApiResponse::error(format!("Wallet export denied: {msg}")),
                    });
                }
                // Plaintext-export tier gate (`V1-SEC-004`): the wallet's
                // mapped protection tier must grant export, or the
                // disclosure of its key material is refused outright.
                if let Err(e) = service.ensure_wallet_export_allowed(&wallet.security_level) {
                    let (code, msg) = crate::error::map_persona_error(&e);
                    return Ok(match code {
                        Some(code) => ApiResponse::error_with_code(code, msg),
                        None => ApiResponse::error(format!("Wallet export denied: {msg}")),
                    });
                }
            }
            None => return Ok(ApiResponse::error("Service not initialized".to_string())),
        }
    }

    let exported = match export_wallet_from_request(&wallet, &request) {
        Ok(exported) => exported,
        Err(error) => return Ok(ApiResponse::error(error)),
    };

    Ok(ApiResponse::success(exported))
}

pub(crate) fn import_wallet_from_request(
    identity_id: Uuid,
    request: &WalletImportRequest,
) -> std::result::Result<CryptoWallet, String> {
    if request.password.len() < 8 {
        return Err("Wallet password must be at least 8 characters".to_string());
    }

    let address_count = request.address_count.unwrap_or(5);
    match request.import_type.to_lowercase().as_str() {
        "mnemonic" | "phrase" | "seed" => {
            let network = parse_network(&request.network)?;
            persona_core::crypto::wallet_import_export::import_from_mnemonic(
                identity_id,
                request.name.clone(),
                request.data.trim(),
                "",
                network,
                None,
                address_count,
                &request.password,
            )
            .map_err(|e| e.to_string())
        }
        "private_key" | "privatekey" | "key" => {
            let network = parse_network(&request.network)?;
            persona_core::crypto::wallet_import_export::import_from_private_key(
                identity_id,
                request.name.clone(),
                request.data.trim(),
                network,
                &request.password,
            )
            .map_err(|e| e.to_string())
        }
        "wif" => persona_core::crypto::wallet_import_export::import_from_wif(
            identity_id,
            request.name.clone(),
            request.data.trim(),
            &request.password,
        )
        .map_err(|e| e.to_string()),
        "keystore" => {
            // Keystore JSON is defined over Ethereum-style secp256k1 keys;
            // the format itself carries no network hint.
            let secret = persona_core::crypto::wallet_encryption::import_from_keystore(
                request.data.trim(),
                &request.password,
            )
            .map_err(|e| e.to_string())?;
            persona_core::crypto::wallet_import_export::import_from_private_key(
                identity_id,
                request.name.clone(),
                &hex::encode(secret),
                BlockchainNetwork::Ethereum,
                &request.password,
            )
            .map_err(|e| e.to_string())
        }
        other => Err(format!(
            "Unsupported import_type '{}'. Use 'mnemonic', 'private_key', 'wif', or 'keystore'.",
            other
        )),
    }
}

pub(crate) fn export_wallet_from_request(
    wallet: &CryptoWallet,
    request: &WalletExportRequest,
) -> std::result::Result<String, String> {
    let format = persona_core::crypto::wallet_import_export::parse_export_format(&request.format)
        .map_err(|e| e.to_string())?;

    match format {
        persona_core::crypto::wallet_import_export::ExportFormat::Json => {
            persona_core::crypto::wallet_import_export::export_to_json(
                wallet,
                request.include_private,
                request.password.as_deref(),
            )
            .map_err(|e| e.to_string())
        }
        persona_core::crypto::wallet_import_export::ExportFormat::Mnemonic => {
            persona_core::crypto::wallet_import_export::export_mnemonic(
                wallet,
                request
                    .password
                    .as_deref()
                    .ok_or_else(|| "Password required for mnemonic export".to_string())?,
            )
            .map_err(|e| e.to_string())
        }
        persona_core::crypto::wallet_import_export::ExportFormat::Xpub => {
            persona_core::crypto::wallet_import_export::export_xpub(wallet)
                .map_err(|e| e.to_string())
        }
        persona_core::crypto::wallet_import_export::ExportFormat::PrivateKey => {
            persona_core::crypto::wallet_import_export::export_private_key(
                wallet,
                request
                    .password
                    .as_deref()
                    .ok_or_else(|| "Password required for private key export".to_string())?,
            )
            .map_err(|e| e.to_string())
        }
        persona_core::crypto::wallet_import_export::ExportFormat::Wif => {
            persona_core::crypto::wallet_import_export::export_to_wif(
                wallet,
                request
                    .password
                    .as_deref()
                    .ok_or_else(|| "Password required for WIF export".to_string())?,
            )
            .map_err(|e| e.to_string())
        }
        persona_core::crypto::wallet_import_export::ExportFormat::Keystore => {
            persona_core::crypto::wallet_import_export::export_keystore(
                wallet,
                request
                    .password
                    .as_deref()
                    .ok_or_else(|| "Password required for keystore export".to_string())?,
            )
            .map_err(|e| e.to_string())
        }
    }
}
