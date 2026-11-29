use super::*;

/// Bridge cap on a single download: the NMH JSON channel is not a bulk
/// transfer path, and a runaway base64 blob would stall the host and the
/// popup alike. Override with PERSONA_BRIDGE_MAX_ATTACHMENT_MB.
fn max_attachment_bytes() -> u64 {
    const DEFAULT_MB: u64 = 25;
    std::env::var("PERSONA_BRIDGE_MAX_ATTACHMENT_MB")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_MB)
        .saturating_mul(1024 * 1024)
}

/// The owning credential of an attachment, with the same identity gate
/// every other per-item arm applies (wrong_identity refuses cross-identity
/// reads — attachments are item content, not vault metadata).
async fn gated_credential_for_attachment(
    service: &mut persona_core::PersonaService,
    attachment_id: &uuid::Uuid,
) -> Result<(
    persona_core::models::Attachment,
    persona_core::models::Credential,
)> {
    let attachment = service
        .get_attachment(attachment_id)
        .await?
        .ok_or_else(|| anyhow!("not_found"))?;
    let cred = service
        .get_credential(&attachment.credential_id)
        .await?
        .ok_or_else(|| anyhow!("not_found"))?;
    Ok((attachment, cred))
}

/// Body of `list_attachments` (EXT-1P-048): metadata rows for the pane's
/// Attachments section. No bytes ever ride this arm — file content is a
/// separate, gesture-gated download.
pub(super) async fn run_list_attachments(
    db_path: &Path,
    request_id: Option<String>,
    item_id: String,
) -> Result<BridgeResponse<serde_json::Value>> {
    let item_id =
        uuid::Uuid::parse_str(&item_id).map_err(|e| anyhow!("invalid item_id uuid: {e}"))?;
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

    let attachments = service
        .get_attachments(&item_id)
        .await?
        .into_iter()
        .map(|a| BridgeAttachment {
            id: a.id.to_string(),
            filename: a.filename,
            mime_type: a.mime_type,
            size: a.size,
            is_encrypted: a.is_encrypted,
            created_at: a.created_at.to_rfc3339(),
        })
        .collect();

    Ok(ok(
        request_id,
        "list_attachments_response",
        serde_json::to_value(ListAttachmentsResponse {
            item_id: item_id.to_string(),
            attachments,
        })?,
    ))
}

/// Body of `download_attachment` (EXT-1P-048): the decrypted file as
/// base64. Copy-class read — gesture-gated like clipboard copies, and
/// refused above the size cap instead of stalling the channel.
pub(super) async fn run_download_attachment(
    db_path: &Path,
    request_id: Option<String>,
    attachment_id: String,
) -> Result<BridgeResponse<serde_json::Value>> {
    let attachment_id = uuid::Uuid::parse_str(&attachment_id)
        .map_err(|e| anyhow!("invalid attachment_id uuid: {e}"))?;
    let (mut service, active_identity_id) = open_unlocked_service(db_path).await?;

    let (attachment, cred) = gated_credential_for_attachment(&mut service, &attachment_id).await?;
    if let Some(active) = active_identity_id {
        if cred.identity_id != active {
            return Err(anyhow!(
                "wrong_identity: switch active identity to access this credential"
            ));
        }
    }
    if attachment.size > max_attachment_bytes() {
        return Err(anyhow!(
            "too_large: attachment is {} bytes (cap {} — adjust PERSONA_BRIDGE_MAX_ATTACHMENT_MB)",
            attachment.size,
            max_attachment_bytes()
        ));
    }

    let content = service.retrieve_attachment(&attachment_id, true).await?;
    Ok(ok(
        request_id,
        "download_attachment_response",
        serde_json::to_value(DownloadAttachmentResponse {
            attachment_id: attachment_id.to_string(),
            filename: attachment.filename,
            mime_type: attachment.mime_type,
            size: attachment.size,
            data_b64: base64::engine::general_purpose::STANDARD.encode(content),
        })?,
    ))
}

/// Body of `delete_attachment` (EXT-1P-048): blob + metadata, desktop
/// semantics. Write path — gesture-gated like save_credential, and the
/// identity gate refuses cross-identity deletes.
pub(super) async fn run_delete_attachment(
    db_path: &Path,
    request_id: Option<String>,
    attachment_id: String,
) -> Result<BridgeResponse<serde_json::Value>> {
    let attachment_id = uuid::Uuid::parse_str(&attachment_id)
        .map_err(|e| anyhow!("invalid attachment_id uuid: {e}"))?;
    let (mut service, active_identity_id) = open_unlocked_service(db_path).await?;

    let (_attachment, cred) = gated_credential_for_attachment(&mut service, &attachment_id).await?;
    if let Some(active) = active_identity_id {
        if cred.identity_id != active {
            return Err(anyhow!(
                "wrong_identity: switch active identity to access this credential"
            ));
        }
    }

    service.delete_attachment(&attachment_id).await?;
    Ok(ok(
        request_id,
        "delete_attachment_response",
        serde_json::json!({ "deleted": true, "attachment_id": attachment_id.to_string() }),
    ))
}

/// Body of `list_attachment_items` (EXT-1P-048 step 2): the item ids that
/// carry at least one active attachment on THIS device — the popup
/// Documents sidebar bucket counts these. Deliberately device-local:
/// attachment blobs do not ride the sync oplog (v1), so the snapshot
/// contract must not claim them; the chip is the local vault's view. The
/// list is scoped to the active identity, matching the wrong_identity
/// gate on the other attachment commands — other identities' item ids do
/// not leave the vault.
pub(super) async fn run_list_attachment_items(
    db_path: &Path,
    request_id: Option<String>,
) -> Result<BridgeResponse<serde_json::Value>> {
    let (service, active_identity_id) = open_unlocked_service(db_path).await?;

    let item_ids = service
        .list_attachment_item_ids(active_identity_id.as_ref())
        .await?
        .into_iter()
        .map(|id| id.to_string())
        .collect();

    Ok(ok(
        request_id,
        "list_attachment_items_response",
        serde_json::to_value(ListAttachmentItemsResponse { item_ids })?,
    ))
}
