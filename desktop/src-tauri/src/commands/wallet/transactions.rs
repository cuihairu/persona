use super::*;

#[derive(Debug, Deserialize)]
pub struct WalletCreateTransactionRequest {
    pub wallet_id: String,
    pub to_address: String,
    /// Amount as a string in the smallest unit (wei / satoshi / lamport)
    pub amount: String,
    pub fee: String,
    pub gas_price: Option<String>,
    pub gas_limit: Option<u64>,
    pub nonce: Option<u64>,
    pub memo: Option<String>,
    pub expires_in_minutes: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct WalletSignTransactionRequest {
    pub transaction_id: String,
    pub password: String,
    /// The user re-confirmed after the desktop dialog showed the
    /// transaction-poisoning warning; treated as unconfirmed by default
    /// (signature refused).
    #[serde(default)]
    pub confirm_poisoning_check: bool,
}

/// Load the wallet repository from the database.
///
/// Wallet commands bypass PersonaService and use `CryptoWalletRepository`
/// directly (an existing architectural decision).
pub(crate) async fn wallet_db(
    state: &State<'_, AppState>,
) -> std::result::Result<Database, String> {
    let service_unlocked = {
        let guard = state.service.lock().await;
        match guard.as_ref() {
            Some(service) => service.is_unlocked(),
            None => return Err("Service not initialized".to_string()),
        }
    };
    if !service_unlocked {
        return Err("Service is locked".to_string());
    }

    // Inside a helper: Err(String) does not cross the command boundary, so
    // use hand-written boilerplate (the macro returns at the ApiResponse
    // boundary, a type that does not hold here).
    let db_path = {
        let guard = state.db_path.lock().await;
        guard
            .clone()
            .ok_or_else(|| "Database path unavailable. Initialize the service first.".to_string())?
    };

    let db = Database::from_file(&db_path)
        .await
        .map_err(|e| format!("Database connection failed: {}", e))?;
    db.migrate()
        .await
        .map_err(|e| format!("Database migration failed: {}", e))?;
    Ok(db)
}

/// Create a pending transaction request for a wallet
#[command]
pub async fn wallet_create_transaction(
    request: WalletCreateTransactionRequest,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<serde_json::Value>, String> {
    use persona_core::models::wallet::TransactionRequest;

    let wallet_id = ok_or_error_response!(
        Uuid::from_str(&request.wallet_id).map_err(|_| "Invalid wallet_id".to_string())
    );
    let db = wallet_db_or_return!(state);
    let repo = CryptoWalletRepository::new(Arc::new(db));

    let wallet = match ok_or_error_response!(repo.find_by_id(&wallet_id).await) {
        Some(wallet) => wallet,
        None => return Ok(ApiResponse::error("Wallet not found".to_string())),
    };

    let from_address = ok_or_error_response!(wallet
        .addresses
        .first()
        .map(|a| a.address.clone())
        .ok_or_else(|| "Wallet has no addresses".to_string()));

    let transaction = TransactionRequest {
        id: Uuid::new_v4(),
        wallet_id: wallet.id,
        network: wallet.network.clone(),
        from_address,
        to_address: request.to_address,
        amount: request.amount,
        fee: request.fee,
        gas_price: request.gas_price,
        gas_limit: request.gas_limit,
        nonce: request.nonce,
        memo: request.memo,
        raw_transaction_data: None,
        required_signatures: 1,
        created_at: chrono::Utc::now(),
        expires_at: request
            .expires_in_minutes
            .map(|mins| chrono::Utc::now() + chrono::Duration::minutes(mins as i64)),
        metadata: HashMap::new(),
    };

    let created = ok_or_error_response_ctx!(
        repo.create_transaction_request(&transaction).await,
        "Failed to create transaction: {}"
    );
    let value = ok_or_error_response_ctx!(
        serde_json::to_value(&created),
        "Failed to serialize transaction: {}"
    );
    Ok(ApiResponse::success(value))
}

/// List pending (unsigned) transaction requests for a wallet
#[command(rename_all = "snake_case")]
pub async fn wallet_pending_transactions(
    wallet_id: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<Vec<serde_json::Value>>, String> {
    let wallet_id = ok_or_error_response!(
        Uuid::from_str(&wallet_id).map_err(|_| "Invalid wallet_id".to_string())
    );
    let db = wallet_db_or_return!(state);
    let repo = CryptoWalletRepository::new(Arc::new(db));

    let requests = ok_or_error_response_ctx!(
        repo.get_pending_requests(&wallet_id).await,
        "Failed to list pending transactions: {}"
    );
    let values = ok_or_error_response!(requests
        .into_iter()
        .map(|r| serde_json::to_value(&r).map_err(|e| e.to_string()))
        .collect::<std::result::Result<Vec<_>, _>>());
    Ok(ApiResponse::success(values))
}

/// Sign a pending transaction (derive key → sign → verify → persist).
///
/// Same flow as the CLI `wallet --sign`: after signing, verify locally
/// first, and refuse to persist when verification fails.
#[command]
pub async fn wallet_sign_transaction(
    request: WalletSignTransactionRequest,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<serde_json::Value>, String> {
    let request_id =
        ok_or_error_response!(Uuid::from_str(&request.transaction_id)
            .map_err(|_| "Invalid transaction_id".to_string()));
    let db = wallet_db_or_return!(state);
    let repo = CryptoWalletRepository::new(Arc::new(db));

    let transaction = match ok_or_error_response_ctx!(
        repo.get_request_by_id(&request_id).await,
        "Failed to load transaction: {}"
    ) {
        Some(tx) => tx,
        None => return Ok(ApiResponse::error("Transaction not found".to_string())),
    };

    let wallet = match ok_or_error_response_ctx!(
        repo.find_by_id(&transaction.wallet_id).await,
        "Failed to load wallet: {}"
    ) {
        Some(wallet) => wallet,
        None => return Ok(ApiResponse::error("Wallet not found".to_string())),
    };

    let signed = ok_or_error_response!(
        sign_wallet_transaction(
            &repo,
            &wallet,
            &transaction,
            &request.password,
            request.confirm_poisoning_check
        )
        .await
    );
    let value = ok_or_error_response_ctx!(
        serde_json::to_value(&signed),
        "Failed to serialize signed transaction: {}"
    );
    Ok(ApiResponse::success(value))
}

/// Derive the signing key for the address -> sign -> verify locally ->
/// persist.
///
/// Consistent with the CLI `CreateTransaction { sign: true }`; on a
/// verification failure we **refuse to persist** (no signed_transactions
/// record is created).
pub(crate) async fn sign_wallet_transaction(
    repo: &CryptoWalletRepository,
    wallet: &CryptoWallet,
    request: &persona_core::models::wallet::TransactionRequest,
    password: &str,
    confirmed_poisoning_check: bool,
) -> std::result::Result<persona_core::models::wallet::SignedTransaction, String> {
    use persona_core::crypto::transaction_signing::{
        build_raw_transaction, sign_transaction, verify_ethereum_transaction,
        verify_solana_transaction,
    };
    use persona_core::crypto::wallet_import_export::signing_key_for_address;
    use persona_core::crypto::{detect_address_poisoning, enforce_poisoning_check};
    use persona_core::models::wallet::{BroadcastStatus, SignedTransaction};
    use sha2::Digest;

    // Backend-enforced anti-poisoning check (WALLET_DESIGN.md §5, rule 3): do
    // not rely on the desktop dialog heuristic alone — the ack is only
    // carried when the user re-confirms after the warning was shown,
    // otherwise signing is refused.
    let known_addresses: Vec<String> = wallet.addresses.iter().map(|a| a.address.clone()).collect();
    if let Some(mimicked) = detect_address_poisoning(&request.to_address, &known_addresses) {
        tracing::warn!(
            to_address = %request.to_address,
            mimicked = %mimicked,
            confirmed = confirmed_poisoning_check,
            "backend address-poisoning heuristic hit on wallet sign path"
        );
    }
    enforce_poisoning_check(
        &request.to_address,
        &known_addresses,
        confirmed_poisoning_check,
    )
    .map_err(|e| e.to_string())?;

    let key = signing_key_for_address(wallet, password, &request.from_address)
        .map_err(|e| format!("Failed to derive signing key (wrong password?): {}", e))?;
    let signature = sign_transaction(request, &key)
        .map_err(|e| format!("Failed to sign transaction: {}", e))?;

    // Local verification: any failure means refusing to persist
    match request.network {
        BlockchainNetwork::Ethereum
        | BlockchainNetwork::Polygon
        | BlockchainNetwork::Arbitrum
        | BlockchainNetwork::Optimism
        | BlockchainNetwork::BinanceSmartChain => {
            let ok = verify_ethereum_transaction(request, &signature)
                .map_err(|e| format!("Verification error: {}", e))?;
            if !ok {
                return Err(
                    "Signature verification failed; refusing to store signed transaction"
                        .to_string(),
                );
            }
        }
        BlockchainNetwork::Solana => {
            let message = request
                .raw_transaction_data
                .clone()
                .ok_or_else(|| "Solana signing requires raw_transaction_data".to_string())?;
            let ok = verify_solana_transaction(&signature, &message)
                .map_err(|e| format!("Verification error: {}", e))?;
            if !ok {
                return Err(
                    "Signature verification failed; refusing to store signed transaction"
                        .to_string(),
                );
            }
        }
        _ => {}
    }

    // Networks that need a UTXO set (e.g. Bitcoin): when raw assembly fails,
    // only an audit signature record is stored
    let (raw_bytes, tx_hash) = match build_raw_transaction(request, &key) {
        Ok(raw) => (raw.raw, raw.hash),
        Err(e) => {
            tracing::warn!(
                "raw transaction not assembled ({}); storing audit-only record",
                e
            );
            let audit_hash = format!(
                "audit:{}",
                hex::encode(sha2::Sha256::digest(&signature.signature))
            );
            (Vec::new(), audit_hash)
        }
    };

    let signed = SignedTransaction {
        id: Uuid::new_v4(),
        request: request.clone(),
        signatures: vec![signature],
        raw_signed_transaction: raw_bytes,
        transaction_hash: tx_hash,
        signed_at: chrono::Utc::now(),
        broadcast_status: BroadcastStatus::NotBroadcast,
    };

    repo.create_signed_transaction(&signed)
        .await
        .map_err(|e| format!("Failed to store signed transaction: {}", e))
}
