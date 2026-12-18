use super::*;

/// Body of `update_item` (EXT-1P-051): full-field edit of one existing
/// item. Gate order mirrors save_credential (gesture → desktop approval →
/// unlocked service → identity) minus the origin binding: edits are issued
/// from the popup's detail pane for a user-picked item, not from page
/// context, so the attribution guard save_credential needs does not apply.
/// The desktop approval op is "credential_edit" (not "credential_save")
/// so the approval prompt states what is actually happening — the desktop
/// whitelists the op explicitly. Metadata edits ride update_credential,
/// payload edits ride update_credential_data; both record item history and
/// capture a sync op, so every edit shows in the item's history and
/// propagates to sync-group devices.
///
/// Every block is validated before the first write: metadata and no-op
/// checks run before the approval dialog, and the password/data blocks are
/// checked against the stored item right after the identity gate — a
/// rejected block must never leave an earlier block applied, and a no-op
/// request must not spend a desktop approval click. When `password` and
/// `data` are both present, `password` merges first and `data` then
/// replaces the whole payload (data wins); the shipped popup never sends
/// both. A BankCard data block with a blank cvv keeps the stored cvv
/// (the popup never holds it — the same zero-knowledge line as the
/// detail/copy paths), and an SshKey data block keeps the stored private
/// key when its field is blank and the stored passphrase when the field
/// is absent (049: that material never reaches the popup).
pub(super) async fn run_update_item(
    db_path: &Path,
    request_id: Option<String>,
    parsed: UpdateItemPayload,
) -> Result<BridgeResponse<serde_json::Value>> {
    if gesture_required() && !parsed.user_gesture {
        warn!(
            item_id = %parsed.item_id,
            "update_item rejected: user_gesture required"
        );
        return Err(anyhow!(
            "user_gesture_required: edits must be confirmed by explicit user action"
        ));
    }
    let item_id = uuid::Uuid::parse_str(&parsed.item_id)
        .map_err(|e| anyhow!("invalid_payload: item_id uuid: {e}"))?;

    // ---- cheap validation, before the approval dialog: nothing that can
    // be judged without touching the vault should spend a desktop click.
    let wants_metadata = parsed.title.is_some()
        || parsed.username.is_some()
        || parsed.url.is_some()
        || parsed.tags.is_some();
    if !wants_metadata && parsed.password.is_none() && parsed.data.is_none() {
        return Err(anyhow!("invalid_payload: nothing to update"));
    }
    if let Some(title) = parsed.title.as_deref() {
        if title.trim().is_empty() {
            return Err(anyhow!("invalid_payload: title must not be empty"));
        }
    }
    if let Some(u) = parsed.url.as_deref() {
        validate_url_block(u)?;
    }

    // Second consent line, same class as saves: a running desktop gets to
    // approve before the vault changes. Auto mode falls back to the
    // gesture gate when no desktop is around.
    match desktop_approval_gate(
        "credential_edit",
        None,
        "persona://popup/edit",
        None,
        Some(&parsed.item_id),
    )
    .await?
    {
        #[cfg(unix)]
        DesktopApproval::Approved => {}
        #[cfg(unix)]
        DesktopApproval::Denied(reason) => {
            warn!(%reason, item_id = %parsed.item_id, "update_item denied by desktop");
            return Err(anyhow!(
                "edit_desktop_denied: edit rejected by desktop approval ({reason})"
            ));
        }
        DesktopApproval::Unavailable => {}
    }

    let (service, active_identity_id) = open_unlocked_service(db_path).await?;
    let cred = service
        .get_credential(&item_id)
        .await?
        .ok_or_else(|| anyhow!("not_found"))?;
    if let Some(active) = active_identity_id {
        if cred.identity_id != active {
            return Err(anyhow!(
                "wrong_identity: switch active identity to edit this credential"
            ));
        }
    }

    // ---- validate the vault-dependent blocks before any write: a rejected
    // block must not leave earlier blocks applied (they share one approval
    // and one history trail).
    if let Some(password) = parsed.password.as_deref() {
        if cred.credential_type != CredentialType::Password {
            return Err(anyhow!("unsupported_credential_type"));
        }
        if password.is_empty() {
            return Err(anyhow!("invalid_payload: password must not be empty"));
        }
        match service.get_credential_data(&item_id).await? {
            Some(CredentialData::Password(_)) => {}
            Some(_) => return Err(anyhow!("unsupported_credential_type")),
            None => return Err(anyhow!("not_found")),
        }
    }
    if let Some(data) = parsed.data.as_ref() {
        if !data_matches_type(&cred.credential_type, data) {
            return Err(anyhow!("unsupported_credential_type"));
        }
    }

    let mut updated: Vec<String> = Vec::new();

    // ---- metadata: one update_credential for every present field ----
    if wants_metadata {
        let mut meta = cred.clone();
        if let Some(title) = parsed.title.as_deref() {
            meta.name = title.trim().to_string();
            updated.push("title".to_string());
        }
        if let Some(u) = parsed.username.as_deref() {
            meta.username = trim_or_none(u);
            updated.push("username".to_string());
        }
        if let Some(u) = parsed.url.as_deref() {
            meta.url = trim_or_none(u);
            updated.push("url".to_string());
        }
        if let Some(tags) = parsed.tags.clone() {
            meta.tags = tags;
            updated.push("tags".to_string());
        }
        service.update_credential(&meta).await?;
    }

    // ---- password: merge into the existing Password payload ----
    if let Some(password) = parsed.password {
        let existing = match service.get_credential_data(&item_id).await? {
            Some(CredentialData::Password(p)) => p,
            _ => return Err(anyhow!("unsupported_credential_type")),
        };
        let merged = CredentialData::Password(PasswordCredentialData {
            password,
            email: existing.email,
            security_questions: existing.security_questions,
        });
        service.update_credential_data(&item_id, &merged).await?;
        updated.push("password".to_string());
    }

    // ---- payload: the variant must match the item's kind (checked above).
    // For BankCard items a blank cvv means "keep the stored one": the
    // detail/copy doctrine keeps the CVV out of the popup entirely (copy
    // path only), so the edit pane cannot prefill it — the same
    // leave-blank-to-keep line the password block takes. There is no way
    // to clear the cvv through this face; clearing is a vault-resident
    // operation on purpose.
    if let Some(data) = parsed.data {
        let data = match data {
            CredentialData::BankCard(mut incoming) if incoming.cvv.trim().is_empty() => {
                if let Some(CredentialData::BankCard(existing)) =
                    service.get_credential_data(&item_id).await?
                {
                    incoming.cvv = existing.cvv;
                }
                CredentialData::BankCard(incoming)
            }
            // SSH keys (EXT-1P-049 doctrine): the private key and the
            // passphrase never reach the popup (the detail block carries
            // public material only), so blank/absent fields keep their
            // stored values. There is no way to clear or rotate the
            // private half through this face — that stays vault-resident.
            CredentialData::SshKey(mut incoming) => {
                if let Some(CredentialData::SshKey(existing)) =
                    service.get_credential_data(&item_id).await?
                {
                    if incoming.private_key.trim().is_empty() {
                        incoming.private_key = existing.private_key;
                    }
                    if incoming.passphrase.is_none() {
                        incoming.passphrase = existing.passphrase;
                    }
                }
                CredentialData::SshKey(incoming)
            }
            other => other,
        };
        service.update_credential_data(&item_id, &data).await?;
        updated.push("data".to_string());
    }

    info!(
        event = "bridge_update_item",
        item_id = %item_id,
        updated = ?updated,
        "item edited via bridge"
    );

    Ok(ok(
        request_id,
        "update_item_response",
        serde_json::to_value(UpdateItemResponse {
            item_id: item_id.to_string(),
            updated,
        })?,
    ))
}

/// The url block is free text from the popup's edit pane, not a page origin
/// like save_credential's, so it carries its own scheme gate: only http(s)
/// web addresses are accepted (the same shape the popup's save path
/// enforces), and anything else is refused instead of stored raw.
pub(super) fn validate_url_block(u: &str) -> Result<()> {
    if let Some(t) = trim_or_none(u) {
        let lower = t.to_ascii_lowercase();
        if !(lower.starts_with("http://") || lower.starts_with("https://")) {
            return Err(anyhow!(
                "invalid_payload: url must be an http(s) web address"
            ));
        }
    }
    Ok(())
}

/// Edit semantics: present-and-blank clears the field, present-with-content
/// replaces it.
pub(super) fn trim_or_none(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

/// Edits never change an item's kind: the payload variant must match the
/// row's credential type. Certificate/Custom rows have no structured
/// payload and refuse data edits (Raw likewise never matches).
fn data_matches_type(t: &CredentialType, d: &CredentialData) -> bool {
    matches!(
        (t, d),
        (CredentialType::Password, CredentialData::Password(_))
            | (
                CredentialType::CryptoWallet,
                CredentialData::CryptoWallet(_)
            )
            | (CredentialType::SshKey, CredentialData::SshKey(_))
            | (CredentialType::ApiKey, CredentialData::ApiKey(_))
            | (CredentialType::BankCard, CredentialData::BankCard(_))
            | (
                CredentialType::GameAccount | CredentialType::TwoFactor,
                CredentialData::GameToken(_)
            )
            | (
                CredentialType::ServerConfig,
                CredentialData::ServerConfig(_)
            )
            | (CredentialType::TwoFactor, CredentialData::TwoFactor(_))
            | (CredentialType::SecureNote, CredentialData::SecureNote(_))
            | (CredentialType::Identity, CredentialData::Identity(_))
            | (
                CredentialType::SoftwareLicense,
                CredentialData::SoftwareLicense(_)
            )
    )
}
