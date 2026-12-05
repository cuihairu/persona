use super::*;
use base64::Engine as _;
use persona_core::sync::remote::GroupKeyStore as _;

/// Authorize the target device: open the local envelope to obtain the group key
/// -> seal a new envelope with the target's public key and upload it.
/// An unauthorized local device (envelope cannot be opened) fails closed — an
/// unauthorized device cannot authorize others; the target must be another
/// registered device.
///
/// Cloud-drive transport: read `registry.json` for the target public key
/// (X25519) and write `env-<target>.bin` (target absent from the registry =
/// error, same semantics as a server 404).
#[command]
pub async fn sync_authorize(
    target_device_id: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<bool>, String> {
    if let Some(msg) = sync_ruling_denial(persona_core::authz::AuthzAction::Create) {
        return Ok(ApiResponse::error(format!("Sync authorize denied: {msg}")));
    }
    if let Some(message) = require_unlocked(&state).await {
        return Ok(ApiResponse::error(message));
    }
    let db_path = match require_db_path(&state).await {
        Some(db_path) => db_path,
        None => {
            return Ok(ApiResponse::error(
                "Database path unavailable. Initialize the service first.".to_string(),
            ))
        }
    };
    let identity = match local_device(&state, &db_path).await {
        LocalDevice::Joined(identity) => identity,
        LocalDevice::NotJoined | LocalDevice::Corrupted => {
            return Ok(ApiResponse::error(
                "This vault has not joined sync".to_string(),
            ))
        }
    };
    let target_id = match uuid::Uuid::parse_str(target_device_id.trim()) {
        Ok(target_id) => target_id,
        Err(_) => return Ok(ApiResponse::error("Malformed target device id".to_string())),
    };
    if target_id == identity.device_id {
        return Ok(ApiResponse::error(
            "This device is already authorized; use leave to remove it".to_string(),
        ));
    }
    let (transport, cloud_dir) = sync_transport_config(&state).await;
    match transport {
        persona_core::SyncTransport::Cloud => {
            let dir = match cloud_dir {
                Some(dir) if !dir.trim().is_empty() => dir,
                _ => {
                    return Ok(ApiResponse::error(
                        "Cloud drive folder is not configured; pick one in sync settings"
                            .to_string(),
                    ))
                }
            };
            let store = persona_core::sync::remote::CloudGroupKeyStore::new(&dir);
            // Open the local envelope to obtain the group key (fail-closed:
            // unauthorized cannot authorize others)
            let keys = match store.group_keys().await {
                Ok(keys) => keys,
                Err(e) => {
                    return Ok(ApiResponse::error(format!(
                        "Failed to fetch group keys: {e}"
                    )))
                }
            };
            let group_key_bytes = match keys.iter().find(|k| k.device_id == identity.device_id) {
                Some(own) => {
                    match persona_core::sync::envelope::open_group_key(
                        &own.envelope,
                        identity.key_pair.secret_bytes(),
                    ) {
                        Ok(group_key) => group_key,
                        Err(_) => {
                            return Ok(ApiResponse::error(
                                "This device is not authorized yet; it cannot authorize others"
                                    .to_string(),
                            ))
                        }
                    }
                }
                None => {
                    return Ok(ApiResponse::error(
                        "This device is not authorized yet; it cannot authorize others".to_string(),
                    ))
                }
            };
            let devices = match store.list_devices().await {
                Ok(devices) => devices,
                Err(e) => return Ok(ApiResponse::error(format!("Failed to list devices: {e}"))),
            };
            let target = match devices
                .iter()
                .find(|d| d.device_id == target_id.to_string())
            {
                Some(device) => device,
                None => {
                    return Ok(ApiResponse::error(
                        "Target device not found in the cloud sync registry".to_string(),
                    ))
                }
            };
            let target_public = match base64::engine::general_purpose::STANDARD
                .decode(target.public_key.trim())
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            {
                Some(public) => public,
                None => {
                    return Ok(ApiResponse::error(
                        "Target device public key is malformed in the registry".to_string(),
                    ))
                }
            };
            let envelope = match persona_core::sync::envelope::seal_group_key(
                &group_key_bytes,
                &target_public,
            ) {
                Ok(envelope) => envelope,
                Err(e) => return Ok(ApiResponse::error(format!("Failed to seal group key: {e}"))),
            };
            match store.put_group_key(target_id, &envelope).await {
                Ok(()) => Ok(ApiResponse::success(true)),
                Err(e) => Ok(ApiResponse::error(format!(
                    "Failed to write group key envelope: {e}"
                ))),
            }
        }
        persona_core::SyncTransport::Server => {
            let api = match sync_admin_api_for(&state).await {
                Ok(api) => api,
                Err(message) => return Ok(ApiResponse::error(message)),
            };
            let keys = match api.group_keys().await {
                Ok(keys) => keys,
                Err(e) => {
                    return Ok(ApiResponse::error(format!(
                        "Failed to fetch group keys: {e}"
                    )))
                }
            };
            // The local envelope cannot be opened = local device is unauthorized
            // (fail-closed); it cannot authorize others
            let group_key_bytes = match keys.iter().find(|k| k.device_id == identity.device_id) {
                Some(own) => {
                    match persona_core::sync::envelope::open_group_key(
                        &own.envelope,
                        identity.key_pair.secret_bytes(),
                    ) {
                        Ok(group_key) => group_key,
                        Err(_) => {
                            return Ok(ApiResponse::error(
                                "This device is not authorized yet; it cannot authorize others"
                                    .to_string(),
                            ))
                        }
                    }
                }
                None => {
                    return Ok(ApiResponse::error(
                        "This device is not authorized yet; it cannot authorize others".to_string(),
                    ))
                }
            };
            let target = match api.list_devices().await {
                Ok(devices) => match devices.into_iter().find(|d| d.id == target_id) {
                    Some(device) => device,
                    None => {
                        return Ok(ApiResponse::error(
                            "Target device not found on the server".to_string(),
                        ))
                    }
                },
                Err(e) => return Ok(ApiResponse::error(format!("Failed to list devices: {e}"))),
            };
            let envelope = match persona_core::sync::envelope::seal_group_key(
                &group_key_bytes,
                &target.public_key,
            ) {
                Ok(envelope) => envelope,
                Err(e) => return Ok(ApiResponse::error(format!("Failed to seal group key: {e}"))),
            };
            match api.put_group_key(target_id, &envelope).await {
                Ok(()) => Ok(ApiResponse::success(true)),
                Err(e) => Ok(ApiResponse::error(format!(
                    "Failed to upload group key: {e}"
                ))),
            }
        }
    }
}

/// Revoke a device (delete registration + envelope; idempotent; on the server
/// side the row is deleted, on the cloud drive the registry entry and files).
/// To revoke yourself, use sync_leave. A known group key cannot be revoked
/// retroactively (the DR-3 honesty boundary) — the wording is the frontend's
/// business.
#[command]
pub async fn sync_revoke(
    target_device_id: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<bool>, String> {
    if let Some(msg) = sync_ruling_denial(persona_core::authz::AuthzAction::Delete) {
        return Ok(ApiResponse::error(format!("Sync revoke denied: {msg}")));
    }
    if let Some(message) = require_unlocked(&state).await {
        return Ok(ApiResponse::error(message));
    }
    let db_path = match require_db_path(&state).await {
        Some(db_path) => db_path,
        None => {
            return Ok(ApiResponse::error(
                "Database path unavailable. Initialize the service first.".to_string(),
            ))
        }
    };
    let identity = match local_device(&state, &db_path).await {
        LocalDevice::Joined(identity) => identity,
        LocalDevice::NotJoined | LocalDevice::Corrupted => {
            return Ok(ApiResponse::error(
                "This vault has not joined sync".to_string(),
            ))
        }
    };
    let target_id = match uuid::Uuid::parse_str(target_device_id.trim()) {
        Ok(target_id) => target_id,
        Err(_) => return Ok(ApiResponse::error("Malformed target device id".to_string())),
    };
    if target_id == identity.device_id {
        return Ok(ApiResponse::error(
            "Use leave to remove this device from sync".to_string(),
        ));
    }
    let (transport, cloud_dir) = sync_transport_config(&state).await;
    match transport {
        persona_core::SyncTransport::Cloud => {
            let dir = match cloud_dir {
                Some(dir) if !dir.trim().is_empty() => dir,
                _ => {
                    return Ok(ApiResponse::error(
                        "Cloud drive folder is not configured; pick one in sync settings"
                            .to_string(),
                    ))
                }
            };
            let store = persona_core::sync::remote::CloudGroupKeyStore::new(&dir);
            match store.remove_device(target_id).await {
                // Idempotent: absent from the registry = already revoked (or never
                // registered), return success
                Ok(_) => Ok(ApiResponse::success(true)),
                Err(e) => Ok(ApiResponse::error(format!("Failed to revoke device: {e}"))),
            }
        }
        persona_core::SyncTransport::Server => {
            let api = match sync_admin_api_for(&state).await {
                Ok(api) => api,
                Err(message) => return Ok(ApiResponse::error(message)),
            };
            match api.delete_device(target_id).await {
                Ok(()) => Ok(ApiResponse::success(true)),
                Err(e) => Ok(ApiResponse::error(format!("Failed to revoke device: {e}"))),
            }
        }
    }
}
