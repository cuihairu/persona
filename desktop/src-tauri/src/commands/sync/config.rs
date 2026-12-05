use super::*;

/// Read the sync-server config section of the current vault (a vault that
/// cannot be opened or a missing row yields None — attach is a best-effort
/// side path and must not block the unlock main path).
///
/// Also performs a one-off legacy migration: before the keyring change the DB
/// stored the token in plaintext; a non-empty value is moved into the keyring
/// and the DB is narrow-written with an empty string. If the keyring write
/// fails the plaintext is kept rather than destroying data (the next attach
/// retries the migration), and reporting naturally falls back to fail-closed
/// because the keyring cannot be read.
pub(crate) async fn read_sync_config(
    state: &State<'_, AppState>,
    db_path: &str,
) -> Option<persona_core::SyncConfig> {
    let db = Database::from_file(db_path).await.ok()?;
    db.migrate().await.ok()?;
    let workspace_path = workspace_path_for_db_path(db_path);
    let mut ws = ensure_workspace_for_path(&db, &workspace_path).await.ok()?;
    let mut sync = ws.settings.sync.clone()?;

    if !sync.server_token.is_empty() {
        match state.token_store.set(db_path, &sync.server_token) {
            Ok(()) => {
                sync.server_token = String::new();
                ws.settings.sync = Some(sync.clone());
                ws.touch();
                let repo = WorkspaceRepository::new(db);
                if let Err(e) = repo.update(&ws).await {
                    tracing::warn!(error = %e, "failed to clear legacy sync token from vault settings; will retry next attach");
                }
            }
            Err(error) => {
                tracing::warn!(%error, "OS keyring unavailable; legacy sync token stays in vault settings and event reporting stays disabled");
            }
        }
    }
    Some(sync)
}

/// Build or replace the reporter in the AppState slot from the sync section of
/// the current vault settings, and inject it into (or detach it from) the
/// current service. When sync is disabled or the config is incomplete it is
/// always detached (`set_event_emitter(None)`), matching the env-based
/// decision semantics of the CLI host.
///
/// The real token is read from the OS keyring (the vault JSON always holds an
/// empty string): unreadable/empty/errored all keep reporting disabled
/// (fail-closed) — it is only attached when all three hold: enabled, a
/// non-empty url, and a token in the keyring.
///
/// Lock order is fixed at sync_emitter -> service; the old emitter is stopped
/// after the slot is replaced, outside the lock (flush may hit the network, so
/// it must not be awaited while holding the lock).
pub(crate) async fn attach_sync_emitter(state: &State<'_, AppState>) {
    let db_path = {
        let guard = state.db_path.lock().await;
        guard.clone()
    };
    let sync_config = match db_path.as_deref() {
        Some(path) => read_sync_config(state, path).await,
        None => None,
    };
    let new_emitter = match db_path.as_deref() {
        Some(path) => match sync_config {
            Some(config) if config.enabled && !config.server_url.trim().is_empty() => {
                let token = match state.token_store.get(path) {
                    Ok(Some(token)) if !token.is_empty() => Some(token),
                    Ok(_) => {
                        tracing::warn!(
                            "sync token not found in OS keyring; event reporting disabled"
                        );
                        None
                    }
                    Err(error) => {
                        tracing::warn!(%error, "OS keyring read failed; event reporting disabled");
                        None
                    }
                };
                match token {
                    Some(token) => {
                        match persona_core::ServerEventSink::new(&config.server_url, token) {
                            Ok(sink) => {
                                let emitter =
                                    persona_core::events::Emitter::new(std::sync::Arc::new(sink));
                                emitter.start();
                                Some(emitter)
                            }
                            Err(error) => {
                                tracing::warn!(%error, "invalid sync server_url; event reporting disabled");
                                None
                            }
                        }
                    }
                    None => None,
                }
            }
            _ => None,
        },
        None => None,
    };

    let old = {
        let mut slot = state.sync_emitter.lock().await;
        let old = slot.take();
        *slot = new_emitter.clone();
        old
    };
    if let Some(old) = old {
        old.stop().await;
    }

    let mut guard = state.service.lock().await;
    if let Some(service) = guard.as_mut() {
        service.set_event_emitter(new_emitter);
    }
}

/// Narrow-write the sync server config (the `settings.sync` section) and
/// return the updated full settings as the source of truth for the server.
/// Requires unlocked state (same gate as `set_feature_flags`); on save
/// success the reporter is immediately re-attached (stop old, start new)
/// without re-unlocking.
///
/// The real token lives in the OS keyring (via `AppState.token_store`); the
/// vault JSON's `server_token` is always written as an empty string: an empty
/// `server_token` means **keep the existing token in the keyring** (so the
/// token is not held resident in frontend memory); a non-empty value
/// overwrites the keyring, and an unavailable keyring rejects the save
/// (fail-closed, never falls back to plaintext). When `enabled=false` the
/// keyring token is removed on a best-effort basis (failure only warns and
/// does not block disable). Errors when `enabled` is set and `server_url` is
/// blank.
#[command(rename_all = "snake_case")]
pub async fn set_sync_config(
    enabled: bool,
    server_url: String,
    server_token: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<WorkspaceSettings>, String> {
    let service_unlocked = {
        let guard = state.service.lock().await;
        match guard.as_ref() {
            Some(service) => service.is_unlocked(),
            None => return Ok(ApiResponse::error("Service not initialized".to_string())),
        }
    };
    if !service_unlocked {
        return Ok(ApiResponse::error("Service is locked".to_string()));
    }

    let server_url = server_url.trim().to_string();
    if enabled && server_url.is_empty() {
        return Ok(ApiResponse::error(
            "Server URL is required when sync is enabled".to_string(),
        ));
    }

    let db_path = db_path_or_return!(state);

    let db = open_db_or_return!(db_path);

    let workspace_path = workspace_path_for_db_path(&db_path);
    let repo = WorkspaceRepository::new(db.clone());
    let mut ws = workspace_or_return!(db, workspace_path);

    // Token handling precedes the DB write: a keyring failure rejects the
    // save outright so no half-configured state is left behind.
    let trimmed_token = server_token.trim();
    if enabled {
        if !trimmed_token.is_empty() {
            if let Err(error) = state.token_store.set(&db_path, trimmed_token) {
                return Ok(ApiResponse::error(format!(
                    "Cannot store sync token in OS keyring: {}",
                    error
                )));
            }
        } else if let Some(old) = ws.settings.sync.as_ref() {
            // Empty string = keep the old value. A legacy vault's DB may still
            // hold a plaintext token from before the keyring change — move it
            // into the keyring before clearing the DB, or the real value is lost.
            if !old.server_token.is_empty() {
                if let Err(error) = state.token_store.set(&db_path, &old.server_token) {
                    return Ok(ApiResponse::error(format!(
                        "Cannot store sync token in OS keyring: {}",
                        error
                    )));
                }
            }
        }
    } else if let Err(error) = state.token_store.delete(&db_path) {
        tracing::warn!(%error, "failed to remove sync token from OS keyring; it stays available for a later re-enable");
    }

    // The vault JSON always stores an empty-string placeholder — the real
    // value only lives in the OS keyring. The cloud-drive fields (Phase 2)
    // are separate transport configuration and are not touched by this
    // command: the old values are read back and preserved as-is so that
    // "change server config" does not silently wipe the cloud transport choice.
    let (old_cloud_dir, old_transport) = ws
        .settings
        .sync
        .as_ref()
        .map(|s| (s.cloud_drive_dir.clone(), s.sync_transport))
        .unwrap_or((None, persona_core::SyncTransport::default()));
    ws.settings.sync = Some(persona_core::SyncConfig {
        enabled,
        server_url,
        server_token: String::new(),
        cloud_drive_dir: old_cloud_dir,
        sync_transport: old_transport,
    });
    ws.touch();
    let updated = ok_or_error_response!(repo.update(&ws).await);
    let settings = updated.settings;

    attach_sync_emitter(&state).await;
    Ok(ApiResponse::success(settings))
}

/// Narrow-write the sync method toggles (the `settings.sync_methods`
/// section) and return the updated full settings as the source of truth for
/// the server. Requires unlocked state (same gate as `set_sync_config`).
///
/// **Writes the preference toggles only** — never deletes keyring entries,
/// never touches the network: turning off cross-device sync disables the
/// settings-page entry point but does not leave the sync group (the group key
/// stays in the keyring under `persona-sync-group`, and the data stays in the
/// group). The desktop app has no leave-sync-group entry yet (`sync_group_store`
/// only has get/set, no delete command); to stop participating, another
/// authorized device must revoke this one (`sync_revoke`). This is a separate
/// semantics from `SyncConfig.enabled` (audit event reporting); never merge
/// the two.
#[command(rename_all = "snake_case")]
pub async fn set_sync_methods(
    cross_device_sync: bool,
    account_sync: bool,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<WorkspaceSettings>, String> {
    let service_unlocked = {
        let guard = state.service.lock().await;
        match guard.as_ref() {
            Some(service) => service.is_unlocked(),
            None => return Ok(ApiResponse::error("Service not initialized".to_string())),
        }
    };
    if !service_unlocked {
        return Ok(ApiResponse::error("Service is locked".to_string()));
    }

    let db_path = db_path_or_return!(state);

    let db = open_db_or_return!(db_path);

    let workspace_path = workspace_path_for_db_path(&db_path);
    let repo = WorkspaceRepository::new(db.clone());
    let mut ws = workspace_or_return!(db, workspace_path);

    ws.settings.sync_methods = persona_core::SyncMethods {
        cross_device_sync,
        account_sync,
    };
    ws.touch();
    let updated = ok_or_error_response!(repo.update(&ws).await);
    Ok(ApiResponse::success(updated.settings))
}

/// Narrow-write the sync transport choice (`settings.sync.sync_transport` +
/// `cloud_drive_dir`) and return the updated full settings. Requires unlocked
/// state (same gate as `set_sync_methods`).
///
/// **Writes the transport preference only** — never touches the keyring,
/// never triggers network or cloud-drive I/O; the cloud-drive folder is only
/// required to be non-empty when `transport=cloud` (fail-closed: no folder
/// given means no config is written; the frontend picks the folder in the
/// settings page). With `transport=server`, `cloud_drive_dir` may keep the
/// previous value (so switching back to cloud does not lose it) or be cleared
/// by passing empty — this command keeps the old value when empty is passed,
/// avoiding silently losing the folder on "switch to server".
#[command(rename_all = "snake_case")]
pub async fn set_sync_transport(
    sync_transport: String,
    cloud_drive_dir: Option<String>,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<WorkspaceSettings>, String> {
    if let Some(message) = require_unlocked(&state).await {
        return Ok(ApiResponse::error(message));
    }
    let transport = match sync_transport.trim() {
        "server" => persona_core::SyncTransport::Server,
        "cloud" => persona_core::SyncTransport::Cloud,
        _ => {
            return Ok(ApiResponse::error(format!(
                "Unknown sync transport: {sync_transport}"
            )))
        }
    };
    let dir = cloud_drive_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if transport == persona_core::SyncTransport::Cloud && dir.is_none() {
        return Ok(ApiResponse::error(
            "Cloud drive folder is required for the cloud transport".to_string(),
        ));
    }

    let db_path = db_path_or_return!(state);
    let db = open_db_or_return!(db_path);
    let workspace_path = workspace_path_for_db_path(&db_path);
    let repo = WorkspaceRepository::new(db.clone());
    let mut ws = workspace_or_return!(db, workspace_path);

    let old = ws.settings.sync.clone();
    let (enabled, server_url, old_dir) = match &old {
        Some(config) => (
            config.enabled,
            config.server_url.clone(),
            config.cloud_drive_dir.clone(),
        ),
        None => (false, String::new(), None),
    };
    ws.settings.sync = Some(persona_core::SyncConfig {
        enabled,
        server_url,
        server_token: String::new(),
        // An empty string (frontend switched to server / untouched) keeps the
        // old folder to avoid losing the config
        cloud_drive_dir: dir.map(String::from).or(old_dir),
        sync_transport: transport,
    });
    ws.touch();
    let updated = ok_or_error_response!(repo.update(&ws).await);
    Ok(ApiResponse::success(updated.settings))
}

/// Read-only: whether a sync token is stored in the OS keyring (no unlock
/// needed — the settings page uses it to choose the placeholder hint). Only
/// leaks the single bit of "was configured" metadata (same level as
/// `get_workspace_settings` exposing `sync.enabled`); the real token never
/// leaves the keyring and never travels over IPC.
#[command]
pub async fn sync_token_present(
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<bool>, String> {
    let db_path = {
        let guard = state.db_path.lock().await;
        match guard.clone() {
            Some(db_path) => db_path,
            None => {
                return Ok(ApiResponse::error(
                    "Database path unavailable. Initialize the service first.".to_string(),
                ))
            }
        }
    };
    let present = match state.token_store.get(&db_path) {
        Ok(Some(token)) => !token.is_empty(),
        Ok(None) => false,
        Err(error) => return Ok(ApiResponse::error(error)),
    };
    Ok(ApiResponse::success(present))
}
