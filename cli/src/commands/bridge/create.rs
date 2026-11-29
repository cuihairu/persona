use super::*;

/// Body of `create_item` (EXT-1P-052, parity 5.4): create one new vault
/// item of any kind that has a structured payload. The externally-tagged
/// `data` variant IS the kind — a create picks the kind once, and edits
/// (update_item) can never change it afterwards. Gates mirror update_item
/// minus the per-item identity check (there is no item yet): session →
/// gesture → desktop approval (op "credential_create", whitelisted by the
/// desktop so the prompt names the real action) → unlocked → active
/// identity. No origin binding: creates come from the popup's own pane,
/// not from page context — page-context saves keep using save_credential.
/// New items land on the active identity and default to SecurityLevel::High
/// (same default as save_credential's create branch).
pub(super) async fn run_create_item(
    db_path: &Path,
    request_id: Option<String>,
    parsed: CreateItemPayload,
) -> Result<BridgeResponse<serde_json::Value>> {
    if gesture_required() && !parsed.user_gesture {
        warn!("create_item rejected: user_gesture required");
        return Err(anyhow!(
            "user_gesture_required: creates must be confirmed by explicit user action"
        ));
    }

    // ---- cheap validation before the approval dialog ----
    let title = parsed.title.trim().to_string();
    if title.is_empty() {
        return Err(anyhow!("invalid_payload: title must not be empty"));
    }
    let kind = type_for_data(&parsed.data)
        .ok_or_else(|| anyhow!("unsupported_credential_type: this kind has no create face"))?;
    if let Some(u) = parsed.url.as_deref() {
        crate::commands::bridge::edit::validate_url_block(u)?;
    }

    // Second consent line: a running desktop approves before the vault
    // gains an item. Auto mode falls back to the gesture gate.
    match desktop_approval_gate(
        "credential_create",
        None,
        "persona://popup/create",
        None,
        None,
    )
    .await?
    {
        #[cfg(unix)]
        DesktopApproval::Approved => {}
        #[cfg(unix)]
        DesktopApproval::Denied(reason) => {
            warn!(%reason, "create_item denied by desktop");
            return Err(anyhow!(
                "create_desktop_denied: create rejected by desktop approval ({reason})"
            ));
        }
        DesktopApproval::Unavailable => {}
    }

    let (service, active_identity_id) = open_unlocked_service(db_path).await?;
    let identity_id = active_identity_id.ok_or_else(|| {
        anyhow!("no_active_identity: switch to an identity before creating an item")
    })?;

    // create_credential fills the encrypted payload; username/url/tags are
    // presentation fields patched on afterwards (same pattern as the
    // save_credential create branch).
    let kind_debug = format!("{kind:?}");
    let mut credential = service
        .create_credential(
            identity_id,
            title,
            kind,
            persona_core::models::SecurityLevel::High,
            &parsed.data,
        )
        .await?;
    let mut patched = false;
    if let Some(u) = parsed.username.as_deref() {
        credential.username = crate::commands::bridge::edit::trim_or_none(u);
        patched = true;
    }
    if let Some(u) = parsed.url.as_deref() {
        credential.url = crate::commands::bridge::edit::trim_or_none(u);
        patched = true;
    }
    if let Some(tags) = parsed.tags.clone() {
        credential.tags = tags;
        patched = true;
    }
    let credential = if patched {
        service.update_credential(&credential).await?
    } else {
        credential
    };

    info!(
        event = "bridge_create_item",
        item_id = %credential.id,
        kind = %kind_debug,
        "item created via bridge"
    );

    Ok(ok(
        request_id,
        "create_item_response",
        serde_json::to_value(CreateItemResponse {
            item_id: credential.id.to_string(),
            name: credential.name,
        })?,
    ))
}

/// The kind a payload variant creates. Certificate/Custom/Raw have no
/// structured create face (same refusal philosophy as update_item's data
/// gate) → None.
fn type_for_data(d: &CredentialData) -> Option<CredentialType> {
    Some(match d {
        CredentialData::Password(_) => CredentialType::Password,
        CredentialData::CryptoWallet(_) => CredentialType::CryptoWallet,
        CredentialData::SshKey(_) => CredentialType::SshKey,
        CredentialData::ApiKey(_) => CredentialType::ApiKey,
        CredentialData::BankCard(_) => CredentialType::BankCard,
        CredentialData::GameToken(_) => CredentialType::GameAccount,
        CredentialData::ServerConfig(_) => CredentialType::ServerConfig,
        CredentialData::TwoFactor(_) => CredentialType::TwoFactor,
        CredentialData::SecureNote(_) => CredentialType::SecureNote,
        CredentialData::Identity(_) => CredentialType::Identity,
        CredentialData::SoftwareLicense(_) => CredentialType::SoftwareLicense,
        _ => return None,
    })
}
