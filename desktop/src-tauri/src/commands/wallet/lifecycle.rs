use super::*;

/// Mnemonic validation result: word count and (on failure) the specific
/// error, for real-time form feedback
#[derive(serde::Serialize)]
pub struct MnemonicValidation {
    pub valid: bool,
    pub word_count: Option<usize>,
    pub error: Option<String>,
}

/// Validate a mnemonic (BIP-39 wordlist + checksum): pure computation, no
/// DB access, nothing persisted.
#[command(rename_all = "snake_case")]
pub async fn wallet_validate_mnemonic(
    phrase: String,
) -> std::result::Result<ApiResponse<MnemonicValidation>, String> {
    let trimmed = phrase.trim().to_string();
    if trimmed.is_empty() {
        return Ok(ApiResponse::success(MnemonicValidation {
            valid: false,
            word_count: Some(0),
            error: Some("Mnemonic phrase is empty".to_string()),
        }));
    }
    let words = trimmed.split_whitespace().count();
    match SecureMnemonic::from_phrase(&trimmed) {
        Ok(m) => Ok(ApiResponse::success(MnemonicValidation {
            valid: true,
            word_count: Some(m.word_count()),
            error: None,
        })),
        Err(e) => Ok(ApiResponse::success(MnemonicValidation {
            valid: false,
            word_count: Some(words),
            error: Some(e.to_string()),
        })),
    }
}

/// Generate a BIP-39 mnemonic (12/15/18/21/24 words): pure computation, no
/// DB access, nothing persisted.
#[command(rename_all = "snake_case")]
pub async fn wallet_generate_mnemonic(
    word_count: u32,
) -> std::result::Result<ApiResponse<String>, String> {
    let count = match word_count {
        12 => MnemonicWordCount::Words12,
        15 => MnemonicWordCount::Words15,
        18 => MnemonicWordCount::Words18,
        21 => MnemonicWordCount::Words21,
        24 => MnemonicWordCount::Words24,
        other => {
            return Ok(ApiResponse::error(format!(
                "Unsupported word count: {}. Use 12/15/18/21/24.",
                other
            )))
        }
    };
    match SecureMnemonic::generate(count) {
        Ok(m) => Ok(ApiResponse::success(m.phrase())),
        Err(e) => Ok(ApiResponse::error(e.to_string())),
    }
}

#[command(rename_all = "snake_case")]
pub async fn wallet_list(
    identity_id: Option<String>,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<WalletListResponse>, String> {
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

    let wallets = match identity_id {
        Some(identity_id) => {
            let uuid = ok_or_error_response!(Uuid::from_str(&identity_id)
                .map_err(|_| "Invalid identity UUID format".to_string()));
            ok_or_error_response!(repo.find_by_identity(&uuid).await)
        }
        None => ok_or_error_response!(repo.find_all().await),
    };

    let serializable = wallets
        .into_iter()
        .map(|wallet| SerializableWallet {
            id: wallet.id.to_string(),
            name: wallet.name,
            network: wallet.network.to_string(),
            wallet_type: format!("{:?}", wallet.wallet_type),
            balance: "-".to_string(),
            address_count: wallet.addresses.len(),
            watch_only: wallet.watch_only,
            security_level: wallet.security_level.to_string(),
            created_at: wallet.created_at.to_rfc3339(),
            updated_at: wallet.updated_at.to_rfc3339(),
        })
        .collect();

    Ok(ApiResponse::success(WalletListResponse {
        wallets: serializable,
    }))
}

#[command(rename_all = "snake_case")]
pub async fn wallet_generate(
    identity_id: String,
    request: WalletGenerateRequest,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<WalletGenerateResponse>, String> {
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
    let network = ok_or_error_response!(parse_network(&request.network));
    let address_count = request.address_count.unwrap_or(5);

    if request.password.len() < 8 {
        return Ok(ApiResponse::error(
            "Wallet password must be at least 8 characters".to_string(),
        ));
    }

    let mnemonic = ok_or_error_response!(
        persona_core::crypto::wallet_crypto::SecureMnemonic::generate(
            persona_core::crypto::wallet_crypto::MnemonicWordCount::Words24,
        )
    );
    let mnemonic_phrase = mnemonic.phrase();

    let derivation_path = match request.wallet_type.to_lowercase().as_str() {
        "hd" | "hierarchical" | "hierarchical_deterministic" => None,
        other => {
            return Ok(ApiResponse::error(format!(
                "Unsupported wallet_type '{}'. Use 'hd'.",
                other
            )))
        }
    };

    let wallet = ok_or_error_response!(
        persona_core::crypto::wallet_import_export::import_from_mnemonic(
            identity_id,
            request.name.clone(),
            &mnemonic_phrase,
            "",
            network,
            derivation_path,
            address_count,
            &request.password,
        )
    );

    let db_path = db_path_or_return!(state);

    let db = open_db_or_return!(db_path);
    let repo = CryptoWalletRepository::new(Arc::new(db));

    let created = ok_or_error_response!(repo.create(&wallet).await);
    let first_address = created
        .addresses
        .first()
        .map(|addr| addr.address.clone())
        .unwrap_or_else(|| "-".to_string());

    Ok(ApiResponse::success(WalletGenerateResponse {
        wallet_id: created.id.to_string(),
        name: created.name,
        network: created.network.to_string(),
        mnemonic: mnemonic_phrase,
        first_address,
    }))
}

#[command(rename_all = "snake_case")]
pub async fn wallet_delete(
    wallet_id: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<bool>, String> {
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
    let wallet_id = ok_or_error_response!(
        Uuid::from_str(&wallet_id).map_err(|_| "Invalid wallet UUID format".to_string())
    );

    let deleted = ok_or_error_response!(repo.delete(&wallet_id).await);
    if !deleted {
        return Ok(ApiResponse::error("Wallet not found".to_string()));
    }

    Ok(ApiResponse::success(true))
}
