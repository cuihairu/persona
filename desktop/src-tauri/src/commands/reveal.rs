use super::*;

/// Extract a named secret field from decrypted credential data.
///
/// Pure function so the full field×type matrix is unit-testable.
/// Returns `Err` on invalid field names and on field/type mismatches
/// (e.g. requesting "ssh_private_key" from a Password credential).
pub(crate) fn extract_secret_field(
    data: &CredentialData,
    field: &str,
) -> std::result::Result<String, String> {
    match (data, field) {
        (CredentialData::Password(p), "password") => Ok(p.password.clone()),
        (CredentialData::Password(p), "security_questions") => serde_json::to_string(
            &p.security_questions
                .iter()
                .map(|q| serde_json::json!({ "question": q.question, "answer": q.answer }))
                .collect::<Vec<_>>(),
        )
        .map_err(|e| e.to_string()),
        (CredentialData::CryptoWallet(w), "wallet_private_key") => w
            .private_key
            .clone()
            .ok_or_else(|| "This wallet has no stored private key".to_string()),
        (CredentialData::CryptoWallet(w), "wallet_mnemonic") => w
            .mnemonic_phrase
            .clone()
            .ok_or_else(|| "This wallet has no stored mnemonic phrase".to_string()),
        (CredentialData::CryptoWallet(w), "wallet_bip39_passphrase") => w
            .bip39_passphrase
            .clone()
            .ok_or_else(|| "This wallet has no BIP-39 passphrase".to_string()),
        (CredentialData::SshKey(k), "ssh_private_key") => Ok(k.private_key.clone()),
        (CredentialData::SshKey(k), "ssh_passphrase") => k
            .passphrase
            .clone()
            .ok_or_else(|| "This SSH key has no stored passphrase".to_string()),
        (CredentialData::ApiKey(a), "api_key") => Ok(a.api_key.clone()),
        (CredentialData::ApiKey(a), "api_secret") => a
            .api_secret
            .clone()
            .ok_or_else(|| "This API credential has no stored secret".to_string()),
        (CredentialData::ApiKey(a), "token") => a
            .token
            .clone()
            .ok_or_else(|| "This API credential has no stored token".to_string()),
        (CredentialData::BankCard(card), "card_number") => Ok(card.card_number.clone()),
        (CredentialData::BankCard(card), "cvv") => Ok(card.cvv.clone()),
        (CredentialData::ServerConfig(server), "server_password") => {
            server.password.clone().ok_or("No stored password".into())
        }
        (CredentialData::Raw(raw), name) if name.starts_with("template:") => {
            persona_core::credential_templates::Template::decode(raw)
                .and_then(|v| v.secret(&name[9..]).map(str::to_owned))
                .ok_or("Field unavailable".into())
        }
        (CredentialData::Raw(raw), "raw_data") => {
            if persona_core::credential_templates::Template::decode(raw).is_some() {
                return Err("Use a specific template field".into());
            }
            String::from_utf8(raw.clone()).map_err(|_| "Raw data is not valid UTF-8".to_string())
        }
        _ => Err(format!(
            "Field '{}' is not available for this credential type",
            field
        )),
    }
}

/// Wallet item-level independent-password guard: the three seed-material
/// fields (mnemonic / private key / 25th word) require an extra comparison
/// when the item has `item_password_hash` set (a second factor guarding
/// against casually peeking while unlocked).
/// Missing argument -> `ITEM_PASSWORD_REQUIRED`; mismatch -> `ITEM_PASSWORD_WRONG`.
/// Non-wallet fields / items without a password are unaffected.
/// `None` means allow; `Some((code, message))` means block, with an empty
/// code meaning there is no dedicated error code.
/// (`Result` is not used: the single-argument `Result` alias re-exported by
/// persona_core's wildcard export collides with E0107 in this signature.)
pub(crate) fn ensure_item_password_ok(
    data: &CredentialData,
    field: &str,
    item_password: Option<&str>,
) -> Option<(String, String)> {
    const GUARDED_FIELDS: [&str; 3] = [
        "wallet_mnemonic",
        "wallet_private_key",
        "wallet_bip39_passphrase",
    ];
    let (CredentialData::CryptoWallet(w), true) = (data, GUARDED_FIELDS.contains(&field)) else {
        return None;
    };
    let Some(hash) = &w.item_password_hash else {
        return None;
    };
    let Some(pwd) = item_password else {
        return Some((
            crate::error::CODE_ITEM_PASSWORD_REQUIRED.to_string(),
            "This wallet requires its item password to reveal seed material".to_string(),
        ));
    };
    match persona_core::crypto::hashing::PasswordHasher::new().verify_password(pwd, hash) {
        Ok(true) => None,
        Ok(false) => Some((
            crate::error::CODE_ITEM_PASSWORD_WRONG.to_string(),
            "Item password is incorrect".to_string(),
        )),
        Err(e) => Some((String::new(), format!("Item password check failed: {e}"))),
    }
}

/// Reveal a single secret field of a credential (sensitive; re-auth gated +
/// audited via the underlying decrypt)
#[command]
pub async fn reveal_credential_secret(
    request: RevealSecretRequest,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<SecretRevealResponse>, String> {
    let uuid = match Uuid::from_str(&request.credential_id) {
        Ok(u) => u,
        Err(_) => return Ok(ApiResponse::error("Invalid UUID format".to_string())),
    };
    let service_guard = state.service.lock().await;
    match service_guard.as_ref() {
        Some(service) => match service.get_credential_data(&uuid).await {
            Ok(Some(data)) => {
                if let Some((code, msg)) =
                    ensure_item_password_ok(&data, &request.field, request.item_password.as_deref())
                {
                    if code.is_empty() {
                        return Ok(ApiResponse::error(msg));
                    }
                    return Ok(ApiResponse::error_with_code(code, msg));
                }
                match extract_secret_field(&data, &request.field) {
                    Ok(value) => Ok(ApiResponse::success(SecretRevealResponse {
                        field: request.field,
                        value,
                    })),
                    Err(msg) => Ok(ApiResponse::error(msg)),
                }
            }
            Ok(None) => Ok(ApiResponse::error("Credential not found".to_string())),
            Err(e) => {
                let (code, msg) = map_persona_error(&e);
                match code {
                    Some(code) => Ok(ApiResponse::error_with_code(code, msg)),
                    None => Ok(ApiResponse::error(format!(
                        "Failed to reveal secret: {}",
                        msg
                    ))),
                }
            }
        },
        None => Ok(ApiResponse::error("Service not initialized".to_string())),
    }
}

/// Copy a single secret field of a credential (`V1-AUTHZ-006`).
///
/// Clipboard export is its own ruling: this command runs the same `Copy`
/// gate as the bridge `copy` command (`ensure_credential_copy_allowed_as`)
/// **before** any decryption, so a "reveal but do not copy" policy bites
/// both faces alike — a denied copy never yields the plaintext. The wallet
/// item-password guard mirrors `reveal_credential_secret`; the value comes
/// back so the frontend keeps its clipboard write + auto-clear UX.
#[command(rename_all = "snake_case")]
pub async fn copy_credential_secret(
    request: RevealSecretRequest,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<SecretRevealResponse>, String> {
    let uuid = match Uuid::from_str(&request.credential_id) {
        Ok(u) => u,
        Err(_) => return Ok(ApiResponse::error("Invalid UUID format".to_string())),
    };
    let service_guard = state.service.lock().await;
    let Some(service) = service_guard.as_ref() else {
        return Ok(ApiResponse::error("Service not initialized".to_string()));
    };
    // The Copy ruling fires before the Read-gated disclosure.
    if let Err(e) = service
        .ensure_credential_copy_allowed_as(
            &persona_core::authz::AuthzPrincipal::LocalSession,
            persona_core::authz::AuthzContext::LOCAL,
            &uuid,
        )
        .await
    {
        let (code, msg) = map_persona_error(&e);
        return Ok(match code {
            Some(code) => ApiResponse::error_with_code(code, msg),
            None => ApiResponse::error(format!("Copy denied: {}", msg)),
        });
    }
    match service.get_credential_data(&uuid).await {
        Ok(Some(data)) => {
            if let Some((code, msg)) =
                ensure_item_password_ok(&data, &request.field, request.item_password.as_deref())
            {
                if code.is_empty() {
                    return Ok(ApiResponse::error(msg));
                }
                return Ok(ApiResponse::error_with_code(code, msg));
            }
            match extract_secret_field(&data, &request.field) {
                Ok(value) => Ok(ApiResponse::success(SecretRevealResponse {
                    field: request.field,
                    value,
                })),
                Err(msg) => Ok(ApiResponse::error(msg)),
            }
        }
        Ok(None) => Ok(ApiResponse::error("Credential not found".to_string())),
        Err(e) => {
            let (code, msg) = map_persona_error(&e);
            match code {
                Some(code) => Ok(ApiResponse::error_with_code(code, msg)),
                None => Ok(ApiResponse::error(format!(
                    "Failed to copy secret: {}",
                    msg
                ))),
            }
        }
    }
}

/// Set/replace an independent password for a wallet item (CryptoWallet only).
/// The password is Argon2id-hashed and stored alongside the item ciphertext;
/// the hint is a plaintext low-sensitivity field. Once set, revealing the
/// seed material must carry this password (second factor).
#[command(rename_all = "snake_case")]
pub async fn wallet_set_item_password(
    credential_id: String,
    password: String,
    hint: Option<String>,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<bool>, String> {
    let uuid = match Uuid::from_str(&credential_id) {
        Ok(u) => u,
        Err(_) => return Ok(ApiResponse::error("Invalid UUID format".to_string())),
    };
    let trimmed = password.trim();
    if trimmed.chars().count() < 4 {
        return Ok(ApiResponse::error(
            "Item password must be at least 4 characters".to_string(),
        ));
    }
    let hash = match persona_core::crypto::hashing::PasswordHasher::new().hash_password(trimmed) {
        Ok(h) => h,
        Err(e) => {
            return Ok(ApiResponse::error(format!(
                "Failed to hash item password: {e}"
            )))
        }
    };
    let service_guard = state.service.lock().await;
    let Some(service) = service_guard.as_ref() else {
        return Ok(ApiResponse::error("Service not initialized".to_string()));
    };
    let mut data = match service.get_credential_data(&uuid).await {
        Ok(Some(d)) => d,
        Ok(None) => return Ok(ApiResponse::error("Credential not found".to_string())),
        Err(e) => {
            let (code, msg) = map_persona_error(&e);
            return Ok(match code {
                Some(code) => ApiResponse::error_with_code(code, msg),
                None => ApiResponse::error(format!("Failed to load credential: {msg}")),
            });
        }
    };
    let CredentialData::CryptoWallet(ref mut w) = data else {
        return Ok(ApiResponse::error(
            "Item password is only supported for CryptoWallet credentials".to_string(),
        ));
    };
    w.item_password_hash = Some(hash);
    w.item_password_hint = hint.map(|h| h.trim().to_string()).filter(|h| !h.is_empty());
    match service.update_credential_data(&uuid, &data).await {
        Ok(_) => Ok(ApiResponse::success(true)),
        Err(e) => {
            let (code, msg) = map_persona_error(&e);
            Ok(match code {
                Some(code) => ApiResponse::error_with_code(code, msg),
                None => ApiResponse::error(format!("Failed to save item password: {msg}")),
            })
        }
    }
}

/// Clear a wallet item's independent password: requires the current item
/// password to verify (to prevent simply stripping the protection while
/// unlocked). Idempotent success when none is set.
#[command(rename_all = "snake_case")]
pub async fn wallet_clear_item_password(
    credential_id: String,
    item_password: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<bool>, String> {
    let uuid = match Uuid::from_str(&credential_id) {
        Ok(u) => u,
        Err(_) => return Ok(ApiResponse::error("Invalid UUID format".to_string())),
    };
    let service_guard = state.service.lock().await;
    let Some(service) = service_guard.as_ref() else {
        return Ok(ApiResponse::error("Service not initialized".to_string()));
    };
    let mut data = match service.get_credential_data(&uuid).await {
        Ok(Some(d)) => d,
        Ok(None) => return Ok(ApiResponse::error("Credential not found".to_string())),
        Err(e) => {
            let (code, msg) = map_persona_error(&e);
            return Ok(match code {
                Some(code) => ApiResponse::error_with_code(code, msg),
                None => ApiResponse::error(format!("Failed to load credential: {msg}")),
            });
        }
    };
    let CredentialData::CryptoWallet(ref mut w) = data else {
        return Ok(ApiResponse::error(
            "Item password is only supported for CryptoWallet credentials".to_string(),
        ));
    };
    if let Some(hash) = w.item_password_hash.clone() {
        match persona_core::crypto::hashing::PasswordHasher::new()
            .verify_password(item_password.trim(), &hash)
        {
            Ok(true) => {}
            Ok(false) => {
                return Ok(ApiResponse::error_with_code(
                    crate::error::CODE_ITEM_PASSWORD_WRONG.to_string(),
                    "Item password is incorrect".to_string(),
                ))
            }
            Err(e) => {
                return Ok(ApiResponse::error(format!(
                    "Item password check failed: {e}"
                )))
            }
        }
    }
    w.item_password_hash = None;
    w.item_password_hint = None;
    match service.update_credential_data(&uuid, &data).await {
        Ok(_) => Ok(ApiResponse::success(true)),
        Err(e) => {
            let (code, msg) = map_persona_error(&e);
            Ok(match code {
                Some(code) => ApiResponse::error_with_code(code, msg),
                None => ApiResponse::error(format!("Failed to save credential: {msg}")),
            })
        }
    }
}

/// The re-auth action a request names (`V1-AUDIT-003`): the same label
/// parsing the grant path uses, so a rejected attempt and a later accepted
/// verification for the same request carry one and the same original-action
/// label. An un-named or misspelled label has no operation to correlate to
/// and parses to `None`.
fn reauth_action(action: Option<&str>) -> Option<persona_core::authz::AuthzAction> {
    match action
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("copy") => Some(persona_core::authz::AuthzAction::Copy),
        Some("fill") | Some("use") => Some(persona_core::authz::AuthzAction::Use),
        _ => None,
    }
}

/// Record a rejected verification attempt (`V1-AUDIT-003`): the denial
/// outcome of the re-auth lifecycle, correlated to the action the caller is
/// re-authorizing. Skipped when the request names no action — an unnamed
/// verification has no original operation, and a row is better absent than
/// mislabeled.
async fn log_reauth_denied(
    service: &persona_core::PersonaService,
    action: Option<&str>,
    reason: &str,
) {
    let Some(action) = reauth_action(action) else {
        return;
    };
    service.log_reauth_denied(action, reason).await;
}

/// Verify the master password to re-authorize sensitive operations
#[command]
pub async fn reauth_verify(
    request: ReauthRequest,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<bool>, String> {
    let mut service_guard = state.service.lock().await;
    match service_guard.as_mut() {
        Some(service) => match service.authenticate_user(&request.master_password).await {
            Ok(persona_core::AuthResult::Success) => {
                // Restore the session and refresh activity time so subsequent
                // sensitive operations are allowed directly
                if let Err(e) = service.unlock_session().await {
                    tracing::warn!("unlock_session after re-auth failed: {}", e);
                }
                service.touch_activity();
                // Root-secret independent unlock (`V1-SEC-005`): this edge
                // is a deliberate second password presentation after the
                // session exists, so it lifts the root-secret layer — the
                // main login path never does. The existing retry loop then
                // converges on the previously refused face.
                service.record_root_secret_unlock();
                // Tier re-auth window (`V1-SEC-003`): a successful
                // master-password verification doubles as the fresh
                // operation verification for the action the caller is
                // re-authorizing ("copy" / "fill"). An unknown label is
                // rejected so a typo can never mint a silent no-op grant.
                if let Some(action) = request.action.as_deref() {
                    let parsed = match action.trim().to_ascii_lowercase().as_str() {
                        "copy" => Some(persona_core::authz::AuthzAction::Copy),
                        "fill" | "use" => Some(persona_core::authz::AuthzAction::Use),
                        _ => None,
                    };
                    match parsed {
                        Some(action) => service.record_operation_verification(action).await,
                        None => {
                            return Ok(ApiResponse::error(format!(
                                "unknown re-auth action: {action}"
                            )));
                        }
                    }
                }
                Ok(ApiResponse::success(true))
            }
            Ok(persona_core::AuthResult::PasswordChangeRequired) => {
                log_reauth_denied(
                    service,
                    request.action.as_deref(),
                    "password change required",
                )
                .await;
                Ok(ApiResponse::error_with_code(
                    crate::error::CODE_PASSWORD_CHANGE_REQUIRED.to_string(),
                    "Master password change required".to_string(),
                ))
            }
            Ok(persona_core::AuthResult::AccountLocked) => {
                log_reauth_denied(service, request.action.as_deref(), "account locked").await;
                Ok(ApiResponse::error(
                    "Account is locked due to too many failed attempts".to_string(),
                ))
            }
            Ok(_) => {
                log_reauth_denied(
                    service,
                    request.action.as_deref(),
                    "invalid master password",
                )
                .await;
                Ok(ApiResponse::error("Invalid master password".to_string()))
            }
            Err(e) => {
                let reason = format!("verification failed: {e}");
                log_reauth_denied(service, request.action.as_deref(), &reason).await;
                let (code, msg) = map_persona_error(&e);
                match code {
                    Some(code) => Ok(ApiResponse::error_with_code(code, msg)),
                    None => Ok(ApiResponse::error(format!(
                        "Re-authentication failed: {}",
                        msg
                    ))),
                }
            }
        },
        None => Ok(ApiResponse::error("Service not initialized".to_string())),
    }
}
