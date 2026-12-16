use super::*;

pub(super) async fn run_list_deleted_items(
    db_path: &Path,
    request_id: Option<String>,
) -> Result<BridgeResponse<serde_json::Value>> {
    let (service, active_identity_id) = open_unlocked_service(db_path).await?;
    let items = service.list_deleted_credentials(active_identity_id).await?
        .into_iter().map(|item| DeletedItemEntry {
            item_id: item.id.to_string(),
            identity_id: item.identity_id.to_string(),
            name: item.name,
            credential_type: format!("{}", item.credential_type).to_lowercase(),
            deleted_at: item.deleted_at.to_rfc3339(),
            expires_at: item.expires_at.to_rfc3339(),
        }).collect();
    Ok(ok(request_id, "list_deleted_items_response", serde_json::to_value(ListDeletedItemsResponse { items })?))
}

pub(super) async fn run_restore_item(
    db_path: &Path,
    request_id: Option<String>,
    payload: RestoreItemPayload,
) -> Result<BridgeResponse<serde_json::Value>> {
    let (service, active_identity_id) = open_unlocked_service(db_path).await?;
    let id = uuid::Uuid::parse_str(&payload.item_id).context("invalid item_id")?;
    // The bridge's active identity is a hard scope boundary, even if Core grants
    // the local session broader access to other identities.
    if let Some(scope) = active_identity_id {
        let db = open_db(db_path).await?;
        let credential = CredentialRepository::new(db).find_by_id(&id).await?
            .ok_or_else(|| anyhow!("credential_not_found"))?;
        if credential.identity_id != scope { return Err(anyhow!("credential_not_found")); }
    }
    let restored = service.restore_deleted_credential(&id).await?;
    Ok(ok(request_id, "restore_item_response", serde_json::json!({"restored": restored})))
}
