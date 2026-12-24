use super::*;

/// `restore_trashed` entry point (protocol v12): the session and gesture
/// gates live here, mirroring `set_favorite` — restoring is a vault write
/// (it also emits a higher-lamport op to the sync group), so it must come
/// from an explicit user action.
pub(super) async fn handle_restore_trashed(
    db_path: &Path,
    state_dir: &Path,
    req: BridgeRequest,
) -> Result<BridgeResponse<serde_json::Value>> {
    require_authenticated_session(state_dir, &req)?;
    let parsed: RestoreTrashedPayload =
        serde_json::from_value(req.payload).context("invalid payload for restore_trashed")?;

    if gesture_required() && !parsed.user_gesture {
        warn!(
            item_id = %parsed.item_id,
            "restore_trashed rejected: user_gesture required but not provided"
        );
        return Err(anyhow!(
            "user_gesture_required: restore_trashed revives a credential and must be triggered by explicit user action"
        ));
    }

    run_restore_trashed(db_path, req.request_id, &parsed.item_id).await
}

/// `purge_trashed` entry point (protocol v12): the destructive counterpart of
/// `restore_trashed`. Same session + gesture gates — this is an irreversible
/// delete that also discards the retained ciphertext, so it must be an
/// explicit user action, and the popup shows its own confirmation first.
pub(super) async fn handle_purge_trashed(
    db_path: &Path,
    state_dir: &Path,
    req: BridgeRequest,
) -> Result<BridgeResponse<serde_json::Value>> {
    require_authenticated_session(state_dir, &req)?;
    let parsed: PurgeTrashedPayload =
        serde_json::from_value(req.payload).context("invalid payload for purge_trashed")?;

    if gesture_required() && !parsed.user_gesture {
        warn!(
            item_id = %parsed.item_id,
            "purge_trashed rejected: user_gesture required but not provided"
        );
        return Err(anyhow!(
            "user_gesture_required: purge_trashed permanently deletes a credential and must be triggered by explicit user action"
        ));
    }

    run_purge_trashed(db_path, req.request_id, &parsed.item_id).await
}

/// Hard cap on rows in one `list_deleted` reply (the same 1 MB native-messaging
/// ceiling that caps `list_items` at 500 rows; the Trash is expected to hold
/// orders of magnitude fewer items, but the cap keeps the frame contract
/// identical in the degenerate case of a vault used as a delete target).
const LIST_DELETED_CAP: usize = 500;

/// Body of `list_deleted` (protocol v12): the Trash rail's local face.
///
/// Metadata only — the same trust class as `list_items`, so like it this is
/// session-authenticated and not gesture-gated, and locked-gated (the popup
/// routes the refusal to the lock CTA). The rows carry name / kind /
/// `deleted_at` / `updated_at` and **nothing secret**: the encrypted payload
/// stays in the vault row and is only ever re-sent to the sync group (the
/// put-with-marker op), never to the extension.
///
/// Scoped to the active identity, mirroring `list_items`: a trashed item that
/// belongs to another identity is not readable from this workspace, and an
/// item that a *purge* removed is not in the Trash at all (its row is
/// physically gone) — only soft-deleted rows are listed.
pub(super) async fn run_list_deleted(
    db_path: &Path,
    request_id: Option<String>,
    query: Option<String>,
) -> Result<BridgeResponse<serde_json::Value>> {
    let (service, active_identity_id) = open_unlocked_service(db_path).await?;

    let mut all = service.list_trashed_credentials().await?;
    // Active-identity scoping (mirrors `list_items`: with no active identity at
    // all, everything is listed).
    all.retain(|cred| match active_identity_id {
        Some(identity_id) => cred.identity_id == identity_id,
        None => true,
    });

    let needle = query
        .as_deref()
        .map(str::trim)
        .filter(|q| !q.is_empty())
        .map(str::to_lowercase);
    let mut filtered: Vec<_> = all
        .into_iter()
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
    // Most recently trashed first — the Trash is a recency view.
    filtered.sort_by_key(|b| std::cmp::Reverse(b.deleted_at.unwrap_or(b.updated_at)));

    let total = filtered.len();
    let truncated = total > LIST_DELETED_CAP;
    let items: Vec<ListDeletedEntry> = filtered
        .into_iter()
        .take(LIST_DELETED_CAP)
        .map(|cred| ListDeletedEntry {
            item_id: cred.id.to_string(),
            name: cred.name,
            credential_type: list::kind_str(&cred.credential_type).to_string(),
            // A row only reaches the Trash listing with the marker set; the
            // fallback keeps the row shape total for a marker that was
            // never written (a direct-DB repair case) rather than dropping it.
            deleted_at: cred
                .deleted_at
                .map(|at| at.to_rfc3339())
                .unwrap_or_else(|| cred.updated_at.to_rfc3339()),
            updated_at: cred.updated_at.to_rfc3339(),
        })
        .collect();

    debug!(total, truncated, "list_deleted served");
    Ok(ok(
        request_id,
        "list_deleted_response",
        serde_json::to_value(ListDeletedResponse {
            items,
            total,
            truncated,
        })?,
    ))
}

/// Body of `restore_trashed` (protocol v12): revive one trashed item.
///
/// Session- and gesture-gated like `set_favorite` — this is the write path, so
/// it must come from an explicit user action. The marker is cleared and a
/// `put` with a higher lamport and no `deleted_at` is captured, which revives
/// the item on every device, including ones that never saw the deletion.
pub(super) async fn run_restore_trashed(
    db_path: &Path,
    request_id: Option<String>,
    item_id: &str,
) -> Result<BridgeResponse<serde_json::Value>> {
    let id = uuid::Uuid::parse_str(item_id).map_err(|e| anyhow!("invalid item_id uuid: {e}"))?;
    let (service, active_identity_id) = open_unlocked_service(db_path).await?;

    // Existence oracle discipline matches `set_favorite`: nothing is written
    // before the scoping checks, and a missing / already-restored / foreign
    // item each gets its own refusal.
    let in_trash = service
        .get_credential(&id)
        .await?
        .filter(|cred| cred.deleted_at.is_some());
    let Some(cred) = in_trash else {
        return Err(anyhow!(
            "not_in_trash: credential {} is missing or already restored",
            id
        ));
    };
    if let Some(active) = active_identity_id {
        if cred.identity_id != active {
            return Err(anyhow!(
                "wrong_identity: switch active identity to access this credential"
            ));
        }
    }

    let restored = service.restore_trashed_credential(&id).await?;

    info!(
        event = "bridge_restore_trashed",
        item_id = %restored.id,
        "credential restored from the trash"
    );

    Ok(ok(
        request_id,
        "restore_trashed_response",
        serde_json::to_value(RestoreTrashedResponse {
            item_id: restored.id.to_string(),
            restored: true,
        })?,
    ))
}

/// Body of `purge_trashed` (protocol v12): remove one trashed item for good.
///
/// The credential row, its attachments and the locally retained payload ops
/// are all gone (the tombstone is kept so an offline old version cannot revive
/// it), so this is the irreversible path — the popup confirms first and the
/// gesture gate is the host-side second line.
pub(super) async fn run_purge_trashed(
    db_path: &Path,
    request_id: Option<String>,
    item_id: &str,
) -> Result<BridgeResponse<serde_json::Value>> {
    let id = uuid::Uuid::parse_str(item_id).map_err(|e| anyhow!("invalid item_id uuid: {e}"))?;
    let (service, active_identity_id) = open_unlocked_service(db_path).await?;

    let in_trash = service
        .get_credential(&id)
        .await?
        .filter(|cred| cred.deleted_at.is_some());
    let Some(cred) = in_trash else {
        return Err(anyhow!(
            "not_in_trash: credential {} is missing or already purged",
            id
        ));
    };
    if let Some(active) = active_identity_id {
        if cred.identity_id != active {
            return Err(anyhow!(
                "wrong_identity: switch active identity to access this credential"
            ));
        }
    }

    let purged = service.purge_trashed_credential(&id).await?;
    if !purged {
        return Err(anyhow!(
            "not_in_trash: credential {} could not be purged",
            id
        ));
    }

    info!(
        event = "bridge_purge_trashed",
        item_id = %id,
        "credential purged from the trash"
    );

    Ok(ok(
        request_id,
        "purge_trashed_response",
        serde_json::to_value(PurgeTrashedResponse {
            item_id: id.to_string(),
            purged: true,
        })?,
    ))
}
