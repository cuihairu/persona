use super::*;
use persona_core::sync::remote::GroupKeyStore as _;

/// The three states of the local device identity (keyring -> DeviceIdentity).
pub(crate) enum LocalDevice {
    NotJoined,
    /// The record exists but fails to parse — do not guess and do not run in
    /// a degraded state; the UI steers the user to re-join.
    Corrupted,
    Joined(persona_core::sync::device::DeviceIdentity),
}

pub(crate) async fn require_db_path(state: &State<'_, AppState>) -> Option<String> {
    let guard = state.db_path.lock().await;
    guard.clone()
}

/// Gate: must be unlocked. `None` = pass; `Some(message)` = not initialized
/// or locked (the caller converts it to `ApiResponse::error` — the data types
/// of the sync commands differ, so the messages are consolidated here).
pub(crate) async fn require_unlocked(state: &State<'_, AppState>) -> Option<String> {
    let guard = state.service.lock().await;
    match guard.as_ref() {
        None => Some("Service not initialized".to_string()),
        Some(service) if service.is_unlocked() => None,
        Some(_) => Some("Service is locked".to_string()),
    }
}

pub(crate) async fn local_device(state: &State<'_, AppState>, db_path: &str) -> LocalDevice {
    match state.device_store.get(db_path) {
        Ok(Some(raw)) => match persona_core::sync::device::DeviceIdentity::from_stored_json(&raw) {
            Ok(identity) => LocalDevice::Joined(identity),
            Err(_) => LocalDevice::Corrupted,
        },
        Ok(None) => LocalDevice::NotJoined,
        Err(_) => LocalDevice::NotJoined, // A keyring read failure counts as not joined (join reports the specific error)
    }
}

/// settings.sync.server_url + keyring sync token (shared environment lookup for
/// sync_now and the admin commands; a missing value or environment failure
/// returns a user-readable message).
pub(crate) async fn sync_server_creds_for(
    state: &State<'_, AppState>,
) -> std::result::Result<(String, String), String> {
    let db_path = require_db_path(state)
        .await
        .ok_or_else(|| "Database path unavailable. Initialize the service first.".to_string())?;
    // A fresh vault's sync section is None — equivalent to a blank URL: no server configured
    let sync_config = match read_sync_config(state, &db_path).await {
        Some(config) => config,
        None => return Err("Sync server URL is not configured".to_string()),
    };
    let server_url = sync_config.server_url.trim().to_string();
    if server_url.is_empty() {
        return Err("Sync server URL is not configured".to_string());
    }
    let token = state
        .token_store
        .get(&db_path)
        .map_err(|e| format!("OS keyring read failed: {e}"))?
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| "Sync server token is not configured".to_string())?;
    Ok((server_url, token))
}

/// Build the admin client when both settings.sync.server_url and the keyring
/// sync token are present.
pub(crate) async fn sync_admin_api_for(
    state: &State<'_, AppState>,
) -> std::result::Result<persona_core::sync::remote::SyncAdminApi, String> {
    let (server_url, token) = sync_server_creds_for(state).await?;
    persona_core::sync::remote::SyncAdminApi::new(&server_url, &token)
        .map_err(|e| format!("Invalid sync server configuration: {e}"))
}

/// Read-only: whether this vault has joined E2EE sync (purely local keyring,
/// no unlock needed). `corrupted = true` means an entry exists but failed to
/// parse — steer the user to re-join.
#[command]
pub async fn sync_device_status(
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<SyncDeviceStatus>, String> {
    let db_path = match require_db_path(&state).await {
        Some(db_path) => db_path,
        None => {
            return Ok(ApiResponse::error(
                "Database path unavailable. Initialize the service first.".to_string(),
            ))
        }
    };
    let status = match local_device(&state, &db_path).await {
        LocalDevice::NotJoined => SyncDeviceStatus {
            joined: false,
            corrupted: false,
            device_id: None,
            device_name: None,
        },
        LocalDevice::Corrupted => SyncDeviceStatus {
            joined: false,
            corrupted: true,
            device_id: None,
            device_name: None,
        },
        LocalDevice::Joined(identity) => SyncDeviceStatus {
            joined: true,
            corrupted: false,
            device_id: Some(identity.device_id.to_string()),
            device_name: Some(identity.device_name),
        },
    };
    Ok(ApiResponse::success(status))
}

/// Join E2EE sync: generate the local device key pair -> register via the
/// current transport (server API / cloud-drive `registry.json`) -> persist the
/// identity to the keyring. On a keyring write failure, best-effort revoke the
/// registration just written (leave no half-state; fail-closed). Gate: must be
/// unlocked; device_name 1..=128 bytes.
#[command]
pub async fn sync_join(
    device_name: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<SyncJoinOutcome>, String> {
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
    let device_name = device_name.trim().to_string();
    if device_name.is_empty() || device_name.len() > 128 {
        return Ok(ApiResponse::error(
            "Device name must be 1..=128 bytes".to_string(),
        ));
    }
    match local_device(&state, &db_path).await {
        LocalDevice::Joined(_) | LocalDevice::Corrupted => {
            return Ok(ApiResponse::error(
                "This vault already joined sync; leave first".to_string(),
            ))
        }
        LocalDevice::NotJoined => {}
    }
    let (transport, cloud_dir) = sync_transport_config(&state).await;
    match transport {
        // Cloud-drive registration: device_id is generated locally (no
        // server-assigned step); if the keyring write fails, roll back the
        // registration (delete the registry entry; the envelope has not been
        // written yet, so it needs no cleanup).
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
            let identity = match persona_core::sync::device::DeviceIdentity::generate(&device_name)
            {
                Ok(identity) => identity.with_device_id(uuid::Uuid::new_v4()),
                Err(e) => return Ok(ApiResponse::error(format!("Key generation failed: {e}"))),
            };
            let store = persona_core::sync::remote::CloudGroupKeyStore::new(&dir);
            if let Err(e) = store.register_device(&identity).await {
                return Ok(ApiResponse::error(format!(
                    "Cloud sync registry rejected device registration: {e}"
                )));
            }
            if let Err(e) = state.device_store.set(&db_path, &identity.to_stored_json()) {
                tracing::warn!(%e, "keyring write failed after cloud registration; removing the registry entry");
                if let Err(remove_error) = store.remove_device(identity.device_id).await {
                    tracing::error!(
                        %remove_error,
                        device_id = %identity.device_id,
                        "registry rollback failed; a stray cloud registry entry remains"
                    );
                }
                return Ok(ApiResponse::error(format!(
                    "Cannot store device identity in OS keyring: {e}"
                )));
            }
            // Empty-group bootstrap (the first device seals its own envelope =
            // authorized); a non-empty group = waiting for authorization. A
            // failed query is conservatively treated as "waiting for
            // authorization" (fail-closed, same as the server path).
            let pending = match store
                .bootstrap_group_if_empty(identity.device_id, identity.key_pair.public_bytes())
                .await
            {
                Ok(bootstrapped) => !bootstrapped,
                Err(_) => true,
            };
            Ok(ApiResponse::success(SyncJoinOutcome {
                device_id: identity.device_id.to_string(),
                device_name,
                pending,
            }))
        }
        persona_core::SyncTransport::Server => {
            let api = match sync_admin_api_for(&state).await {
                Ok(api) => api,
                Err(message) => return Ok(ApiResponse::error(message)),
            };
            let identity = match persona_core::sync::device::DeviceIdentity::generate(&device_name)
            {
                Ok(identity) => identity,
                Err(e) => return Ok(ApiResponse::error(format!("Key generation failed: {e}"))),
            };
            let device_id = match api
                .register_device(&device_name, identity.key_pair.public_bytes())
                .await
            {
                Ok(device_id) => device_id,
                Err(e) => {
                    return Ok(ApiResponse::error(format!(
                        "Server rejected device registration: {e}"
                    )))
                }
            };
            let identity = identity.with_device_id(device_id);
            if let Err(e) = state.device_store.set(&db_path, &identity.to_stored_json()) {
                tracing::warn!(%e, "keyring write failed after registration; revoking the just-registered device");
                if let Err(revoke_error) = api.delete_device(device_id).await {
                    tracing::error!(
                        %revoke_error,
                        device_id = %device_id,
                        "rollback revoke failed; a stray device record remains on the server"
                    );
                }
                return Ok(ApiResponse::error(format!(
                    "Cannot store device identity in OS keyring: {e}"
                )));
            }
            // pending = group-keys has no envelope for this device yet; a failed
            // query is conservatively treated as "waiting for authorization"
            // (fail-closed: better to show unauthorized than to misreport). On an
            // empty group this device bootstraps itself: a brand-new server has no
            // existing device to authorize on its behalf, so the first device
            // generates the group key, seals its own envelope, and uploads it —
            // otherwise the first device would wait for authorization forever
            // (nobody can authorize it).
            let pending = match api
                .bootstrap_group_if_empty(device_id, identity.key_pair.public_bytes())
                .await
            {
                Ok(bootstrapped) => !bootstrapped,
                Err(_) => true,
            };
            Ok(ApiResponse::success(SyncJoinOutcome {
                device_id: device_id.to_string(),
                device_name,
                pending,
            }))
        }
    }
}

/// Leave sync: best-effort revoke the server-side record (unreachable/
/// unconfigured only warns — local cleanup takes priority and leftovers can be
/// revoked by another device), then unconditionally clear the keyring identity.
/// The private key is deleted with the entry and cannot be recovered; data
/// already synced into this vault remains usable (the main vault's ciphertext
/// belongs to the master-password system).
///
/// Cloud-drive transport: best-effort remove self from `registry.json` and
/// delete the local envelope file; failure does not block (local cleanup takes
/// priority, and leftover registrations can be revoked by another device with
/// the same semantics).
#[command]
pub async fn sync_leave(
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<bool>, String> {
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
    let (transport, cloud_dir) = sync_transport_config(&state).await;
    match local_device(&state, &db_path).await {
        LocalDevice::NotJoined => {
            return Ok(ApiResponse::error(
                "This vault has not joined sync".to_string(),
            ))
        }
        LocalDevice::Joined(identity) => match transport {
            persona_core::SyncTransport::Cloud => {
                if let Some(dir) = cloud_dir {
                    let store = persona_core::sync::remote::CloudGroupKeyStore::new(&dir);
                    if let Err(e) = store.remove_device(identity.device_id).await {
                        tracing::warn!(%e, device_id = %identity.device_id, "cloud registry removal failed during leave; the entry may remain");
                    }
                } else {
                    tracing::warn!(
                        "cloud drive dir unconfigured during leave; skipping registry removal"
                    );
                }
            }
            persona_core::SyncTransport::Server => {
                if let Ok(api) = sync_admin_api_for(&state).await {
                    if let Err(e) = api.delete_device(identity.device_id).await {
                        // A failed server-side revoke does not block leaving: local cleanup
                        // takes priority, and the leftover record can be revoked by another
                        // device (or cleaned up by an admin)
                        tracing::warn!(%e, device_id = %identity.device_id, "server-side device revoke failed during leave; the record may remain");
                    }
                } else {
                    tracing::warn!(
                        "sync admin client unavailable during leave; skipping server-side revoke"
                    );
                }
            }
        },
        LocalDevice::Corrupted => {
            tracing::warn!(
                "corrupted device record during leave; clearing keyring without server-side revoke"
            );
        }
    }
    if let Err(e) = state.device_store.delete(&db_path) {
        return Ok(ApiResponse::error(format!(
            "Cannot remove device identity from OS keyring: {e}"
        )));
    }
    Ok(ApiResponse::success(true))
}

/// List all devices in the sync group (with authorization status and a
/// this-device flag). Requires having joined and being unlocked.
///
/// Cloud-drive transport: reads `registry.json` plus `env-<device>.bin`
/// existence (unauthorized = registered but the envelope was never uploaded).
/// A failed listing / missing registry = report the error honestly.
#[command]
pub async fn sync_list_devices(
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<Vec<SyncDeviceView>>, String> {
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
            let devices = match store.list_devices().await {
                Ok(devices) => devices,
                Err(e) => return Ok(ApiResponse::error(format!("Failed to list devices: {e}"))),
            };
            let keys = match store.group_keys().await {
                Ok(keys) => keys,
                Err(e) => {
                    return Ok(ApiResponse::error(format!(
                        "Failed to list group keys: {e}"
                    )))
                }
            };
            let views = devices
                .into_iter()
                .map(|device| {
                    let id = device.device_id.clone();
                    SyncDeviceView {
                        id: id.clone(),
                        device_name: device.device_name,
                        created_at: device.created_at,
                        remark: device.remark,
                        authorized: keys.iter().any(|k| k.device_id.to_string() == id),
                        this_device: id == identity.device_id.to_string(),
                    }
                })
                .collect();
            Ok(ApiResponse::success(views))
        }
        persona_core::SyncTransport::Server => {
            let api = match sync_admin_api_for(&state).await {
                Ok(api) => api,
                Err(message) => return Ok(ApiResponse::error(message)),
            };
            let devices = match api.list_devices().await {
                Ok(devices) => devices,
                Err(e) => return Ok(ApiResponse::error(format!("Failed to list devices: {e}"))),
            };
            let keys = match api.group_keys().await {
                Ok(keys) => keys,
                Err(e) => {
                    return Ok(ApiResponse::error(format!(
                        "Failed to list group keys: {e}"
                    )))
                }
            };
            let views = devices
                .into_iter()
                .map(|device| SyncDeviceView {
                    id: device.id.to_string(),
                    device_name: device.device_name,
                    created_at: device.created_at,
                    remark: device.remark,
                    authorized: keys.iter().any(|k| k.device_id == device.id),
                    this_device: device.id == identity.device_id,
                })
                .collect();
            Ok(ApiResponse::success(views))
        }
    }
}

/// Set the free-form remark for this device (S4): the server pins the device
/// row to the token's owner, so there is no cross-device path — whose remark
/// is written is decided by the token. Empty string / whitespace only = clear.
/// Returns the remark as normalized (trimmed) by the server.
#[command]
pub async fn sync_set_device_remark(
    remark: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<String>, String> {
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
    let (transport, cloud_dir) = sync_transport_config(&state).await;
    match transport {
        // Cloud-drive remarks: the registry is a cooperative trust surface (no
        // server-side token pinning), so the command layer forces writes to the
        // local device's entry only — writing someone else's remark is
        // meaningless and would overwrite each other.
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
            match store.set_device_remark(identity.device_id, &remark).await {
                Ok(stored) => Ok(ApiResponse::success(stored)),
                Err(e) => Ok(ApiResponse::error(format!(
                    "Failed to set device remark: {e}"
                ))),
            }
        }
        persona_core::SyncTransport::Server => {
            let api = match sync_admin_api_for(&state).await {
                Ok(api) => api,
                Err(message) => return Ok(ApiResponse::error(message)),
            };
            match api.set_device_remark(&remark).await {
                Ok(stored) => Ok(ApiResponse::success(stored)),
                Err(e) => Ok(ApiResponse::error(format!(
                    "Failed to set device remark: {e}"
                ))),
            }
        }
    }
}
