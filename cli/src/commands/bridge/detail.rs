use super::*;

pub(super) async fn handle_get_item_detail(
    db_path: &Path,
    state_dir: &Path,
    req: BridgeRequest,
) -> Result<BridgeResponse<serde_json::Value>> {
    require_authenticated_session(state_dir, &req)?;
    let parsed: GetItemDetailPayload =
        serde_json::from_value(req.payload).context("invalid payload for get_item_detail")?;

    let item_id =
        uuid::Uuid::parse_str(&parsed.item_id).map_err(|e| anyhow!("invalid item_id uuid: {e}"))?;
    let (service, active_identity_id) = open_unlocked_service(db_path).await?;

    let cred = service
        .get_credential(&item_id)
        .await?
        .ok_or_else(|| anyhow!("not_found"))?;
    if let Some(active) = active_identity_id {
        if cred.identity_id != active {
            return Err(anyhow!(
                "wrong_identity: switch active identity to access this credential"
            ));
        }
    }

    // Bank-card display fields only; the CVV never leaves the copy
    // path (see the copy arm). Non-card items carry no card block.
    let card = if cred.credential_type == CredentialType::BankCard {
        let data = service
            .get_credential_data(&item_id)
            .await?
            .ok_or_else(|| anyhow!("not_found"))?;
        match data {
            CredentialData::BankCard(c) => {
                let non_empty = |s: String| Some(s).filter(|v| !v.trim().is_empty());
                Some(GetItemDetailCard {
                    card_number: c.card_number,
                    cardholder_name: c.cardholder_name,
                    expiry_date: c.expiry_date,
                    bank_name: non_empty(c.bank_name),
                    card_type: non_empty(c.card_type),
                })
            }
            _ => None,
        }
    } else {
        None
    };

    // Identity display face (1Password Identity, EXT-1P-028): the
    // whole structured block renders in the pane (ID documents
    // included — session-gated read, same trust line as the card
    // number); no copy roles ride it.
    let identity = if cred.credential_type == CredentialType::Identity {
        let data = service
            .get_credential_data(&item_id)
            .await?
            .ok_or_else(|| anyhow!("not_found"))?;
        match data {
            CredentialData::Identity(p) => {
                let non_empty = |s: String| Some(s).filter(|v| !v.trim().is_empty());
                Some(GetItemDetailIdentity {
                    first_name: p.first_name,
                    last_name: p.last_name,
                    username: p.username.and_then(non_empty),
                    email: p.email.and_then(non_empty),
                    phone: p.phone.and_then(non_empty),
                    birthday: p.birthday.and_then(non_empty),
                    address: p.address.and_then(non_empty),
                    id_number: p.id_number.and_then(non_empty),
                    passport_number: p.passport_number.and_then(non_empty),
                    driver_license: p.driver_license.and_then(non_empty),
                    tax_id: p.tax_id.and_then(non_empty),
                    organization: p.organization.and_then(non_empty),
                    job_title: p.job_title.and_then(non_empty),
                })
            }
            _ => None,
        }
    } else {
        None
    };

    // Secure-note body (EXT-1P-028): the per-item-key encrypted
    // payload renders read-only; blank bodies omit the whole block.
    // No copy role rides it (copy whitelist has no note arm).
    let secure_note = if cred.credential_type == CredentialType::SecureNote {
        let data = service
            .get_credential_data(&item_id)
            .await?
            .ok_or_else(|| anyhow!("not_found"))?;
        match data {
            CredentialData::SecureNote(p) => {
                let body = p.note.trim().to_string();
                if body.is_empty() {
                    None
                } else {
                    Some(GetItemDetailSecureNote { note: body })
                }
            }
            _ => None,
        }
    } else {
        None
    };

    // API credential face (EXT-1P-028): key/secret/token ride the
    // copy path (see the copy arm); permissions/expiry are
    // display-only. Blank optionals are omitted.
    let api_key = if cred.credential_type == CredentialType::ApiKey {
        let data = service
            .get_credential_data(&item_id)
            .await?
            .ok_or_else(|| anyhow!("not_found"))?;
        match data {
            CredentialData::ApiKey(p) => {
                let non_empty = |s: String| Some(s).filter(|v| !v.trim().is_empty());
                Some(GetItemDetailApiKey {
                    api_key: p.api_key,
                    api_secret: p.api_secret.and_then(non_empty),
                    token: p.token.and_then(non_empty),
                    permissions: p.permissions,
                    expires_at: p.expires_at.map(|t| t.to_rfc3339()),
                })
            }
            _ => None,
        }
    } else {
        None
    };

    // SSH key face (EXT-1P-049): public material only. The
    // private key never leaves this block's sight — the agent
    // signs with it in-process; the pane gets key type, public
    // key line, and the OpenSSH fingerprint. An unparseable
    // public line omits the fingerprint but keeps the face.
    let ssh_key = if cred.credential_type == CredentialType::SshKey {
        let data = service
            .get_credential_data(&item_id)
            .await?
            .ok_or_else(|| anyhow!("not_found"))?;
        match data {
            CredentialData::SshKey(p) => {
                let fingerprint = ssh_key::PublicKey::from_openssh(p.public_key.trim())
                    .ok()
                    .map(|k| k.fingerprint(ssh_key::HashAlg::default()).to_string());
                Some(GetItemDetailSshKey {
                    key_type: p.key_type,
                    public_key: p.public_key,
                    fingerprint,
                })
            }
            _ => None,
        }
    } else {
        None
    };

    // Structured custom fields: concealed values stay copy-only —
    // the payload carries no value for them (same philosophy as
    // the CVV); copies go through the `custom:<id>` field below.
    let fields: Vec<GetItemDetailField> = service
        .custom_fields(&item_id)
        .await?
        .into_iter()
        .map(|f| GetItemDetailField {
            id: f.id,
            label: f.label,
            value: match f.field_type {
                CustomFieldType::Concealed => None,
                _ => Some(f.value),
            },
            field_type: f.field_type,
            section: f.section,
        })
        .collect();

    let kind = match &cred.credential_type {
        CredentialType::Password => "password",
        CredentialType::CryptoWallet => "crypto_wallet",
        CredentialType::SshKey => "ssh_key",
        CredentialType::ApiKey => "api_key",
        CredentialType::BankCard => "bank_card",
        CredentialType::GameAccount => "game_account",
        CredentialType::ServerConfig => "server_config",
        CredentialType::Certificate => "certificate",
        CredentialType::TwoFactor => "totp",
        CredentialType::SecureNote => "secure_note",
        CredentialType::Identity => "identity",
        CredentialType::SoftwareLicense => "software_license",
        CredentialType::Custom(name) => name.as_str(),
    };

    Ok(ok(
        req.request_id,
        "item_detail_response",
        serde_json::to_value(GetItemDetailResponse {
            item_id: cred.id.to_string(),
            name: cred.name,
            credential_type: kind.to_string(),
            username: cred.username,
            url: cred.url,
            is_favorite: cred.is_favorite,
            has_totp: cred.credential_type == CredentialType::TwoFactor,
            created_at: cred.created_at.to_rfc3339(),
            updated_at: cred.updated_at.to_rfc3339(),
            last_used_at: cred.last_accessed.map(|t| t.to_rfc3339()),
            fields,
            card,
            identity,
            secure_note,
            api_key,
            ssh_key,
        })?,
    ))
}

pub(super) async fn handle_set_favorite(
    db_path: &Path,
    state_dir: &Path,
    req: BridgeRequest,
) -> Result<BridgeResponse<serde_json::Value>> {
    require_authenticated_session(state_dir, &req)?;
    let parsed: SetFavoritePayload =
        serde_json::from_value(req.payload).context("invalid payload for set_favorite")?;

    let require_gesture = gesture_required();
    if require_gesture && !parsed.user_gesture {
        warn!(
            item_id = %parsed.item_id,
            "set_favorite rejected: user_gesture required but not provided"
        );
        return Err(anyhow!(
            "user_gesture_required: set_favorite must be triggered by explicit user action"
        ));
    }

    let item_id =
        uuid::Uuid::parse_str(&parsed.item_id).map_err(|e| anyhow!("invalid item_id uuid: {e}"))?;
    let (service, active_identity_id) = open_unlocked_service(db_path).await?;

    let mut cred = service
        .get_credential(&item_id)
        .await?
        .ok_or_else(|| anyhow!("not_found"))?;
    if let Some(active) = active_identity_id {
        if cred.identity_id != active {
            return Err(anyhow!(
                "wrong_identity: switch active identity to access this credential"
            ));
        }
    }

    cred.is_favorite = parsed.favorite;
    service.update_credential(&cred).await?;

    Ok(ok(
        req.request_id,
        "set_favorite_response",
        serde_json::to_value(SetFavoriteResponse {
            item_id: cred.id.to_string(),
            favorite: cred.is_favorite,
        })?,
    ))
}
