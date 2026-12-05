use super::*;

/// Group key hex encoding/decoding (32 bytes <-> 64 chars; the keyring value format).
pub(crate) fn group_key_to_hex(key: &[u8; 32]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn group_key_from_hex(value: &str) -> Option<[u8; 32]> {
    let value = value.trim();
    if value.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in value.as_bytes().chunks(2).enumerate() {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

/// Whether this vault has joined the sync group (the keyring group-key
/// entry; a read failure fails closed and is treated as not joined — the
/// host pairing code generates a new group key, and a guest joining is
/// unaffected).
pub(crate) fn sync_group_joined(state: &State<'_, AppState>, db_path: &str) -> bool {
    state
        .sync_group_store
        .get(db_path)
        .ok()
        .and_then(|v| v)
        .is_some()
}

/// Sync group status (read-only, no unlock needed — same convention as
/// sync_device_status).
#[command]
pub async fn sync_group_status(
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<bool>, String> {
    let db_path = match require_db_path(&state).await {
        Some(db_path) => db_path,
        None => {
            return Ok(ApiResponse::error(
                "Database path unavailable. Initialize the service first.".to_string(),
            ))
        }
    };
    Ok(ApiResponse::success(sync_group_joined(&state, &db_path)))
}

/// Host code generation: create a pairing session and relay mailbox, return the
/// dynamic code and invite string.
/// Group key: if this device is already in the group, reuse it; on first use,
/// generate one randomly (persisted to the keyring when the poll completes).
#[command]
pub async fn sync_group_pairing_create(
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<SyncPairingCreateOutcome>, String> {
    if let Some(message) = require_unlocked(&state).await {
        return Ok(ApiResponse::error(message));
    }
    let db_path = db_path_or_return!(state);
    let relay_url = match account_server_for(&state).await {
        Ok(url) => url,
        Err(message) => return Ok(ApiResponse::error(message)),
    };
    let (host, invite) = match persona_core::sync::pairing::PairingHost::new_invite() {
        Ok(pair) => pair,
        Err(e) => return Ok(ApiResponse::error(format!("{e}"))),
    };
    let group_key = match state.sync_group_store.get(&db_path) {
        Ok(Some(hex)) => match group_key_from_hex(&hex) {
            Some(key) => persona_core::sync::keys::GroupKey::from_bytes(key),
            None => {
                return Ok(ApiResponse::error(
                    "Existing sync-group key entry is corrupted; refuse to start pairing"
                        .to_string(),
                ))
            }
        },
        Ok(None) => match persona_core::sync::keys::GroupKey::generate() {
            Ok(key) => key,
            Err(e) => {
                return Ok(ApiResponse::error(format!(
                    "Group key generation failed: {e}"
                )))
            }
        },
        Err(e) => {
            return Ok(ApiResponse::error(format!(
                "Cannot read sync-group key from OS keyring: {e}"
            )))
        }
    };
    let relay = match persona_core::sync::pairing::relay::PairingRelayClient::new(&relay_url) {
        Ok(relay) => relay,
        Err(e) => return Ok(ApiResponse::error(format!("{e}"))),
    };
    let (session_id, expires_in_secs) = match relay.create_session(&invite.salt).await {
        Ok(pair) => pair,
        Err(e) => return Ok(ApiResponse::error(format!("{e}"))),
    };
    let code = invite.code.clone();
    let invite_link = persona_core::sync::pairing::PairingInviteLink {
        code: code.clone(),
        relay_url: relay_url.clone(),
        session_id: session_id.clone(),
    }
    .encode();
    state
        .pairing_sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(
            session_id.clone(),
            PairingSession::Host {
                host,
                group_key,
                relay_url,
            },
        );
    Ok(ApiResponse::success(SyncPairingCreateOutcome {
        code,
        invite_link,
        session_id,
        expires_in_secs,
    }))
}

/// Host waits for the guest to join: blocks driving the handshake until
/// completion (a 90s window, cancellable during that time — once cancel deletes
/// the relay mailbox this command errors out). On completion the group key is
/// persisted to the keyring.
#[command]
pub async fn sync_group_pairing_poll(
    session_id: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<SyncPairingPollOutcome>, String> {
    if let Some(message) = require_unlocked(&state).await {
        return Ok(ApiResponse::error(message));
    }
    let db_path = db_path_or_return!(state);
    let taken = state
        .pairing_sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(&session_id);
    let (mut host, group_key, relay_url) = match taken {
        Some(PairingSession::Host {
            host,
            group_key,
            relay_url,
        }) => (host, group_key, relay_url),
        Some(session @ PairingSession::Guest { .. }) => {
            state
                .pairing_sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(session_id, session);
            return Ok(ApiResponse::error(
                "Session is a guest join, not a pairing host".to_string(),
            ));
        }
        None => {
            return Ok(ApiResponse::error(
                "No active pairing session; create one first".to_string(),
            ))
        }
    };
    let relay = match persona_core::sync::pairing::relay::PairingRelayClient::new(&relay_url) {
        Ok(relay) => relay,
        Err(e) => {
            state
                .pairing_sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(
                    session_id,
                    PairingSession::Host {
                        host,
                        group_key,
                        relay_url,
                    },
                );
            return Ok(ApiResponse::error(format!("{e}")));
        }
    };
    match relay
        .drive_host(&mut host, group_key.as_bytes(), &session_id)
        .await
    {
        Ok(fingerprint) => {
            if let Err(e) = state
                .sync_group_store
                .set(&db_path, &group_key_to_hex(group_key.as_bytes()))
            {
                return Ok(ApiResponse::error(format!(
                    "Pairing completed but cannot persist the group key: {e}"
                )));
            }
            Ok(ApiResponse::success(SyncPairingPollOutcome {
                completed: true,
                fingerprint: Some(fingerprint),
            }))
        }
        Err(e) => {
            // Guest not seen (90s timeout) or relay failure: put the session back
            // for retry (within the TTL)
            state
                .pairing_sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(
                    session_id,
                    PairingSession::Host {
                        host,
                        group_key,
                        relay_url,
                    },
                );
            Ok(ApiResponse::error(format!("{e}")))
        }
    }
}

/// Cancel a pairing/join session (works for both roles): remove the local
/// session and best-effort clean up the relay mailbox.
/// Idempotent: succeeds even when the session does not exist (a stale page can
/// be clicked again).
#[command]
pub async fn sync_group_pairing_cancel(
    session_id: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<bool>, String> {
    let relay_url = state
        .pairing_sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(&session_id)
        .map(|session| match session {
            PairingSession::Host { relay_url, .. } | PairingSession::Guest { relay_url, .. } => {
                relay_url
            }
        });
    if let Some(relay_url) = relay_url {
        if let Ok(relay) = persona_core::sync::pairing::relay::PairingRelayClient::new(&relay_url) {
            // Mailbox cleanup is best-effort: if the relay is unreachable the local
            // side is already clean, and the TTL will reclaim it naturally
            if let Err(e) = relay.delete_session(&session_id).await {
                tracing::warn!(%e, "pairing relay mailbox cleanup failed; TTL will reclaim it");
            }
        }
    }
    Ok(ApiResponse::success(true))
}

/// Guest step 1 of entering the code: decode the invite string, start pairing,
/// send client_public to the host, and wait for the host's reply before
/// returning the short fingerprint (the UI compares it against the host side;
/// only on a match is confirm called).
#[command]
pub async fn sync_group_join_begin(
    invite_link: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<SyncJoinBeginOutcome>, String> {
    if let Some(message) = require_unlocked(&state).await {
        return Ok(ApiResponse::error(message));
    }
    let db_path = db_path_or_return!(state);
    if sync_group_joined(&state, &db_path) {
        return Ok(ApiResponse::error(
            "This vault already joined a sync group; leave it before joining another".to_string(),
        ));
    }
    let link = match persona_core::sync::pairing::PairingInviteLink::decode(invite_link.trim()) {
        Ok(link) => link,
        Err(e) => return Ok(ApiResponse::error(format!("{e}"))),
    };
    let relay = match persona_core::sync::pairing::relay::PairingRelayClient::new(&link.relay_url) {
        Ok(relay) => relay,
        Err(e) => return Ok(ApiResponse::error(format!("{e}"))),
    };
    let (guest, fingerprint) = match relay.join_begin(&link).await {
        Ok(pair) => pair,
        Err(e) => return Ok(ApiResponse::error(format!("{e}"))),
    };
    state
        .pairing_sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(
            link.session_id.clone(),
            PairingSession::Guest {
                guest,
                relay_url: link.relay_url.clone(),
            },
        );
    Ok(ApiResponse::success(SyncJoinBeginOutcome {
        fingerprint,
        code: link.code,
        session_id: link.session_id,
    }))
}

/// Guest step 2: after the fingerprint matches, confirm joining — send M1,
/// receive the group-key handover, and decode the group key into the keyring.
/// On failure the local session is discarded (the code must be re-entered to
/// restart pairing).
#[command]
pub async fn sync_group_join_confirm(
    session_id: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<bool>, String> {
    if let Some(message) = require_unlocked(&state).await {
        return Ok(ApiResponse::error(message));
    }
    let db_path = db_path_or_return!(state);
    if sync_group_joined(&state, &db_path) {
        state
            .pairing_sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&session_id);
        return Ok(ApiResponse::error(
            "This vault already joined a sync group".to_string(),
        ));
    }
    let taken = state
        .pairing_sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(&session_id);
    let (mut guest, relay_url) = match taken {
        Some(PairingSession::Guest { guest, relay_url }) => (guest, relay_url),
        Some(session @ PairingSession::Host { .. }) => {
            state
                .pairing_sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(session_id, session);
            return Ok(ApiResponse::error(
                "Session is a pairing host, not a guest join".to_string(),
            ));
        }
        None => {
            return Ok(ApiResponse::error(
                "No active join session; scan the invite again".to_string(),
            ))
        }
    };
    let relay = match persona_core::sync::pairing::relay::PairingRelayClient::new(&relay_url) {
        Ok(relay) => relay,
        Err(e) => return Ok(ApiResponse::error(format!("{e}"))),
    };
    if let Err(e) = relay.join_confirm(&mut guest, &session_id).await {
        // M1 already sent or the handover timed out: the session state is no longer
        // reliable, discard it (re-enter the code to restart pairing)
        return Ok(ApiResponse::error(format!("{e}")));
    }
    let group_key = match guest.group_key() {
        Some(key) => persona_core::sync::keys::GroupKey::from_bytes(*key),
        None => {
            return Ok(ApiResponse::error(
                "Pairing completed without a group key (unexpected)".to_string(),
            ))
        }
    };
    if let Err(e) = state
        .sync_group_store
        .set(&db_path, &group_key_to_hex(group_key.as_bytes()))
    {
        return Ok(ApiResponse::error(format!(
            "Joined the sync group but cannot persist the group key: {e}"
        )));
    }
    Ok(ApiResponse::success(true))
}

/// Guest cancels joining (fingerprint mismatch / given up): remove the local
/// session + clean up the relay mailbox.
/// This is the guest-side alias of pairing_cancel, with the same idempotent
/// semantics.
#[command]
pub async fn sync_group_join_cancel(
    session_id: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<bool>, String> {
    sync_group_pairing_cancel(session_id, state).await
}
