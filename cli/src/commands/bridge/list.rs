use super::*;

/// Hard cap on rows in one `list_items` reply. Metadata rows run ~200 B on
/// the wire and Chrome caps native-messaging messages to the extension at
/// 1 MB (≈4k rows); 500 keeps an order of magnitude of headroom. `query`
/// is the intended large-vault navigation and `total` reports the real
/// size — pagination stays deferred until a real vault hits this.
const LIST_ITEMS_CAP: usize = 500;

/// Wire string for a credential kind, same mapping as the detail pane.
/// Shared by `list_items` and the Trash listing (`trash.rs`).
pub(super) fn kind_str(credential_type: &CredentialType) -> &str {
    match credential_type {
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
    }
}

/// Body of `list_items` (protocol v11): the popup's local vault face. The
/// bridge already reads the local vault for suggestions / detail / edits —
/// a metadata-only listing is the same trust class, so like
/// `get_suggestions` this is session-authenticated and not gesture-gated,
/// but unlike the suggestion path it is locked-gated (same error class as
/// `get_item_detail`): the popup routes the reply to the lock CTA.
///
/// Scoped to the active identity (mirroring `find_credentials_for_save`'s
/// fallback: with no active identity at all, everything is listed).
pub(super) async fn run_list_items(
    db_path: &Path,
    request_id: Option<String>,
    query: Option<String>,
) -> Result<BridgeResponse<serde_json::Value>> {
    let (_service, active_identity_id) = open_unlocked_service(db_path).await?;
    let db = open_db(db_path).await?;
    let repo = CredentialRepository::new(db);
    let all = match active_identity_id {
        Some(identity_id) => repo.find_by_identity(&identity_id).await?,
        None => repo.find_all().await?,
    };

    let needle = query
        .as_deref()
        .map(str::trim)
        .filter(|q| !q.is_empty())
        .map(str::to_lowercase);
    let mut filtered: Vec<_> = all
        .into_iter()
        .filter(|cred| cred.is_active)
        .filter(|cred| match &needle {
            None => true,
            Some(q) => {
                cred.name.to_lowercase().contains(q)
                    || cred
                        .username
                        .as_deref()
                        .unwrap_or("")
                        .to_lowercase()
                        .contains(q)
            }
        })
        .collect();
    // Newest first — the popup's list face is a recency view; the client
    // re-sorts for its own groupings if it ever wants to.
    filtered.sort_by_key(|b| std::cmp::Reverse(b.updated_at));

    let total = filtered.len();
    let truncated = total > LIST_ITEMS_CAP;
    let items: Vec<ListItemEntry> = filtered
        .into_iter()
        .take(LIST_ITEMS_CAP)
        .map(|cred| ListItemEntry {
            item_id: cred.id.to_string(),
            name: cred.name,
            credential_type: kind_str(&cred.credential_type).to_string(),
            username_hint: cred.username.filter(|u| !u.trim().is_empty()),
            url: cred.url.filter(|u| !u.trim().is_empty()),
            is_favorite: cred.is_favorite,
            has_totp: cred.credential_type == CredentialType::TwoFactor,
            updated_at: cred.updated_at.to_rfc3339(),
            tags: cred.tags,
        })
        .collect();

    debug!(total, truncated, "list_items served");
    Ok(ok(
        request_id,
        "list_items_response",
        serde_json::to_value(ListItemsResponse {
            items,
            total,
            truncated,
        })?,
    ))
}
