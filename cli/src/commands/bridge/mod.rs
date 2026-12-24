use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use clap::Args;
use hmac::{Hmac, KeyInit, Mac};
use rand::Rng;
use reqwest;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, info, warn};
use url::Url;

use persona_core::context::{
    discover_git_repo, suggest as context_suggest, ContextMapFile, ContextSignals,
};
use persona_core::crypto::{parse_creation_options, validate_origin_matches_rp_id};
use persona_core::models::{
    CredentialData, CredentialType, CustomFieldType, PasswordCredentialData,
};
use persona_core::password::{PasswordGenerator, PasswordGeneratorOptions};
use persona_core::storage::{CredentialRepository, IdentityRepository, WorkspaceRepository};
use persona_core::{Database, PersonaError, PersonaService, Repository};

mod account;
mod approval;
mod attachments;
mod autolock;
mod breach;
mod clipboard;
mod create;
mod detail;
mod edit;
mod fill;
mod health;
mod list;
mod lock;
mod pairing;
mod passkey;
mod paths;
mod protocol;
mod save;
mod status;
mod sync;
mod sync_connect;
mod totp;
mod trash;
mod vault_fill;

use self::account::*;
use self::approval::*;
#[cfg(test)]
use self::clipboard::*;
use self::health::*;
use self::pairing::*;
use self::passkey::*;
use self::paths::*;
pub use self::protocol::BridgeArgs;
use self::protocol::*;
use self::save::*;
use self::status::*;
use self::sync::*;
use self::sync_connect::*;
use self::totp::generate_bridge_otp;

pub async fn execute(args: BridgeArgs) -> Result<()> {
    let db_path = resolve_db_path(args.db_path);
    let state_dir = resolve_state_dir(args.state_dir);

    if let Some(code) = args.approve_code {
        approve_pairing(&state_dir, &code)?;
        return Ok(());
    }

    // Read/write raw protocol frames over stdio.
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();

    run_bridge(&db_path, &state_dir, &mut stdin, &mut stdout).await
}

/// The frame loop, split from `execute` so tests can drive it over
/// in-memory pipes instead of the process stdio.
pub(super) async fn run_bridge<R, W>(
    db_path: &Path,
    state_dir: &Path,
    reader: &mut R,
    writer: &mut W,
) -> Result<()>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    loop {
        let frame = match read_frame(reader).await {
            Ok(Some(frame)) => frame,
            Ok(None) => break, // EOF
            Err(e) => {
                // If stdin is malformed, there's not much to do besides exit.
                return Err(e);
            }
        };

        let req: BridgeRequest = match serde_json::from_slice(&frame) {
            Ok(req) => req,
            Err(e) => {
                let resp = BridgeResponse::<serde_json::Value> {
                    request_id: None,
                    kind: "error".to_string(),
                    ok: false,
                    error: Some(format!("invalid_json: {e}")),
                    payload: None,
                };
                write_frame(writer, &resp).await?;
                continue;
            }
        };

        let request_id = req.request_id.clone();
        let resp = handle_request(db_path, state_dir, req)
            .await
            .unwrap_or_else(|e| BridgeResponse::<serde_json::Value> {
                request_id,
                kind: "error".to_string(),
                ok: false,
                error: Some(e.to_string()),
                payload: None,
            });

        write_frame(writer, &resp).await?;
    }

    Ok(())
}

async fn handle_request(
    db_path: &Path,
    state_dir: &Path,
    req: BridgeRequest,
) -> Result<BridgeResponse<serde_json::Value>> {
    match req.kind.as_str() {
        "hello" => status::handle_hello(state_dir, req).await,
        "status" => status::handle_status(db_path, req).await,
        "pairing_request" => pairing::handle_pairing_request(state_dir, req).await,
        "pairing_finalize" => pairing::handle_pairing_finalize(state_dir, req).await,
        "get_suggestions" => fill::handle_get_suggestions(db_path, state_dir, req).await,
        "request_fill" => fill::handle_request_fill(db_path, state_dir, req).await,
        "get_totp" => totp::handle_get_totp(db_path, state_dir, req).await,
        "copy" => clipboard::handle_copy(db_path, state_dir, req).await,
        "get_item_detail" => detail::handle_get_item_detail(db_path, state_dir, req).await,
        "set_favorite" => detail::handle_set_favorite(db_path, state_dir, req).await,
        "find_for_save" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: FindForSavePayload =
                serde_json::from_value(req.payload).context("invalid payload for find_for_save")?;
            let host = origin_to_site_host(&parsed.origin)?;
            let matches =
                find_credentials_for_save(db_path, &host, parsed.username.as_deref()).await?;
            Ok(ok(
                req.request_id,
                "find_for_save_response",
                serde_json::to_value(FindForSaveResponse { matches })?,
            ))
        }
        "list_items" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: ListItemsPayload =
                serde_json::from_value(req.payload).context("invalid payload for list_items")?;
            list::run_list_items(db_path, req.request_id, parsed.query).await
        }
        // Trash rail (protocol v12, EXT-1P-066/067): metadata-only listing is
        // a vault read (session-gated, locked-gated like list_items); restore
        // and purge are vault writes (session + gesture-gated like
        // set_favorite — the destructive path must be an explicit user action).
        "list_deleted" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: ListDeletedPayload =
                serde_json::from_value(req.payload).context("invalid payload for list_deleted")?;
            trash::run_list_deleted(db_path, req.request_id, parsed.query).await
        }
        "restore_trashed" => trash::handle_restore_trashed(db_path, state_dir, req).await,
        "purge_trashed" => trash::handle_purge_trashed(db_path, state_dir, req).await,
        "save_credential" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: SaveCredentialPayload = serde_json::from_value(req.payload)
                .context("invalid payload for save_credential")?;
            run_save_credential(db_path, req.request_id, parsed).await
        }
        // update_item (EXT-1P-051): full-field edit of one existing item.
        // Session + gesture gated like saves; the desktop approval uses
        // its own "credential_edit" op so the prompt names the action.
        "update_item" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: UpdateItemPayload =
                serde_json::from_value(req.payload).context("invalid payload for update_item")?;
            edit::run_update_item(db_path, req.request_id, parsed).await
        }
        "create_item" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: CreateItemPayload =
                serde_json::from_value(req.payload).context("invalid payload for create_item")?;
            create::run_create_item(db_path, req.request_id, parsed).await
        }
        "generate_password" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: GeneratePasswordPayload = serde_json::from_value(req.payload)
                .context("invalid payload for generate_password")?;
            run_generate_password(db_path, req.request_id, parsed).await
        }
        "health_scan" => {
            require_authenticated_session(state_dir, &req)?;
            let _: HealthScanPayload =
                serde_json::from_value(req.payload).context("invalid payload for health_scan")?;
            run_health_scan(db_path, req.request_id).await
        }
        // Auto-lock settings (config metadata): read needs no session (same
        // class as hello/status); write is session-authenticated because it
        // changes the daemon's security posture. Neither touches the vault.
        "get_autolock" => autolock::run_get_autolock(req.request_id).await,
        "set_autolock" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: SetAutolockPayload =
                serde_json::from_value(req.payload).context("invalid payload for set_autolock")?;
            autolock::run_set_autolock(req.request_id, parsed).await
        }
        // Lock now (1Password topbar lock parity): session-authenticated —
        // flipping the daemon's security posture requires the paired,
        // signed session even though locking itself leaks no secret.
        "lock_now" => {
            require_authenticated_session(state_dir, &req)?;
            lock::run_lock_now(req.request_id).await
        }
        // Breach check (Watchtower parity, explicit opt-in like the CLI
        // `--check-breaches` flag): session-authenticated because it reruns
        // the health scan over the vault; the k-anonymity checker only ever
        // sends 5-char SHA-1 prefixes off-machine, never secret material.
        "check_breaches" => {
            require_authenticated_session(state_dir, &req)?;
            breach::run_check_breaches(db_path, req.request_id).await
        }
        // Attachments (EXT-1P-048): metadata listing is a vault read
        // (session-gated); download is a copy-class read (the plaintext
        // file leaves the machine — gesture-gated, size-capped); delete
        // is a write (gesture-gated like save_credential). All three
        // apply the per-item identity gate inside.
        "list_attachments" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: ListAttachmentsPayload = serde_json::from_value(req.payload)
                .context("invalid payload for list_attachments")?;
            attachments::run_list_attachments(db_path, req.request_id, parsed.item_id).await
        }
        "download_attachment" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: DownloadAttachmentPayload = serde_json::from_value(req.payload)
                .context("invalid payload for download_attachment")?;
            if gesture_required() && !parsed.user_gesture {
                return Err(anyhow!(
                    "user_gesture_required: download_attachment must be triggered by explicit user action"
                ));
            }
            attachments::run_download_attachment(db_path, req.request_id, parsed.attachment_id)
                .await
        }
        "delete_attachment" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: DeleteAttachmentPayload = serde_json::from_value(req.payload)
                .context("invalid payload for delete_attachment")?;
            if gesture_required() && !parsed.user_gesture {
                return Err(anyhow!(
                    "user_gesture_required: delete_attachment must be triggered by explicit user action"
                ));
            }
            attachments::run_delete_attachment(db_path, req.request_id, parsed.attachment_id).await
        }
        // Documents sidebar bucket (EXT-1P-048 step 2): which items carry
        // active attachments on this device. Read-only, session-gated —
        // the set is device-local (blobs do not sync in v1).
        "list_attachment_items" => {
            require_authenticated_session(state_dir, &req)?;
            attachments::run_list_attachment_items(db_path, req.request_id).await
        }
        "passkey_list" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: PasskeyListPayload =
                serde_json::from_value(req.payload).context("invalid payload for passkey_list")?;
            run_passkey_list(db_path, req.request_id, parsed, "passkey_list").await
        }
        // OS passkey provider data source (P4.1): the same semantics and validation chain as
        // passkey_list, differing only in message name and the provenance terms of audit/logs.
        "passkey_credential_provider_list" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: PasskeyListPayload = serde_json::from_value(req.payload)
                .context("invalid payload for passkey_credential_provider_list")?;
            run_passkey_list(
                db_path,
                req.request_id,
                parsed,
                "passkey_credential_provider_list",
            )
            .await
        }
        "passkey_create" => passkey::handle_passkey_create(db_path, state_dir, req).await,
        "passkey_assert" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: PasskeyAssertPayload = serde_json::from_value(req.payload)
                .context("invalid payload for passkey_assert")?;
            run_passkey_assert(
                db_path,
                req.request_id,
                parsed,
                "passkey_assert",
                "extension",
            )
            .await
        }
        // OS passkey provider assertion on behalf of the page (P4.1/P4.4): the same trust
        // chain (gesture + desktop approval + core origin↔rp_id + the sensitive-operation
        // gate), with the audit's via=os_provider distinguishing the provider source; the
        // desktop approval dialog's op name is passed through so the UI can tell it apart.
        "passkey_credential_provider_assert" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: PasskeyAssertPayload = serde_json::from_value(req.payload)
                .context("invalid payload for passkey_credential_provider_assert")?;
            run_passkey_assert(
                db_path,
                req.request_id,
                parsed,
                "passkey_credential_provider_assert",
                "os_provider",
            )
            .await
        }
        // Cloud sync parameter handout (protocol v6, M5 batch 1): the trio the extension
        // needs for its direct HTTP data plane (server_url / bearer / group key) is sent to
        // the extension over the HMAC session — from here on the bridge only does
        // authentication and key handover, and the data plane leaves the local bridge (see
        // BRIDGE_PROTOCOL.md §17 for the protocol design). Sensitivity: the group key leaves
        // the bridge, so a user gesture is additionally required on top of the pairing session.
        "sync_connect" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: SyncConnectRequest =
                serde_json::from_value(req.payload).context("invalid payload for sync_connect")?;
            if gesture_required() && !parsed.user_gesture {
                warn!("sync_connect rejected: user_gesture required but not provided");
                return Err(anyhow!(
                    "user_gesture_required: sync_connect hands out vault decryption keys and must be triggered by explicit user action"
                ));
            }
            let payload = run_sync_connect(db_path).await?;
            info!(
                event = "bridge_sync_connect",
                device_id = %payload.device_id,
                "sync connect parameters issued to extension"
            );
            Ok(ok(
                req.request_id,
                "sync_connect_response",
                serde_json::to_value(payload)?,
            ))
        }
        // Account-domain trio (protocol v7, M5 batch 2): SRP login / session status / sign-out.
        // The token lands only in the OS keyring (the persona-account entry) and is never
        // delivered over the bridge protocol.
        "account_login" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: AccountLoginRequest =
                serde_json::from_value(req.payload).context("invalid payload for account_login")?;
            if gesture_required() && !parsed.user_gesture {
                warn!("account_login rejected: user_gesture required but not provided");
                return Err(anyhow!(
                    "user_gesture_required: account_login exchanges the vault password for a session token and must be triggered by explicit user action"
                ));
            }
            let payload = run_account_login(
                db_path,
                &parsed.account_id,
                &parsed.password,
                &parsed.device_name,
                &KeyringAccountTokenStore,
            )
            .await?;
            info!(event = "bridge_account_login", "account login via bridge");
            Ok(ok(
                req.request_id,
                "account_login_response",
                serde_json::to_value(payload)?,
            ))
        }
        "account_status" => {
            require_authenticated_session(state_dir, &req)?;
            let payload = run_account_status(db_path, &KeyringAccountTokenStore).await?;
            Ok(ok(
                req.request_id,
                "account_status_response",
                serde_json::to_value(payload)?,
            ))
        }
        // Cloud write path (protocol v7, M5 batch 3): push the primary vault (including
        // extension-side writes that came in through save_credential) up to the cloud. A write
        // operation, additionally requiring a user gesture on top of the pairing session.
        "sync_push_now" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: SyncPushNowRequest =
                serde_json::from_value(req.payload).context("invalid payload for sync_push_now")?;
            if gesture_required() && !parsed.user_gesture {
                warn!("sync_push_now rejected: user_gesture required but not provided");
                return Err(anyhow!(
                    "user_gesture_required: sync_push_now uploads vault data to the sync server and must be triggered by explicit user action"
                ));
            }
            let payload = run_sync_push_now(db_path).await?;
            info!(
                event = "bridge_sync_push_now",
                pulled = payload.pulled,
                pushed = payload.pushed,
                materialized = payload.materialized,
                "sync cycle completed via bridge"
            );
            Ok(ok(
                req.request_id,
                "sync_push_now_response",
                serde_json::to_value(payload)?,
            ))
        }
        // Conflict resolution (protocol v7, M5 batch 4): adopt one of the two concurrent versions; a write operation.
        "sync_resolve_conflict" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: SyncResolveConflictRequest = serde_json::from_value(req.payload)
                .context("invalid payload for sync_resolve_conflict")?;
            if gesture_required() && !parsed.user_gesture {
                warn!("sync_resolve_conflict rejected: user_gesture required but not provided");
                return Err(anyhow!(
                    "user_gesture_required: sync_resolve_conflict overwrites the losing copy in the vault and must be triggered by explicit user action"
                ));
            }
            let payload =
                run_sync_resolve_conflict(db_path, &parsed.item_id, &parsed.adopt_op_id).await?;
            info!(
                event = "bridge_sync_resolve_conflict",
                item_id = %parsed.item_id,
                "conflict resolved via bridge"
            );
            Ok(ok(
                req.request_id,
                "sync_resolve_conflict_response",
                serde_json::to_value(payload)?,
            ))
        }
        "account_logout" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: AccountLogoutRequest = serde_json::from_value(req.payload)
                .context("invalid payload for account_logout")?;
            if gesture_required() && !parsed.user_gesture {
                warn!("account_logout rejected: user_gesture required but not provided");
                return Err(anyhow!(
                    "user_gesture_required: account_logout revokes the account session and must be triggered by explicit user action"
                ));
            }
            let payload =
                run_account_logout(db_path, &parsed.account_id, &KeyringAccountTokenStore).await?;
            info!(event = "bridge_account_logout", "account logout via bridge");
            Ok(ok(
                req.request_id,
                "account_logout_response",
                serde_json::to_value(payload)?,
            ))
        }
        other => Ok(err(
            req.request_id,
            "error",
            format!("unknown_type: {other}"),
        )),
    }
}

fn ok<T: Serialize>(request_id: Option<String>, kind: &str, payload: T) -> BridgeResponse<T> {
    BridgeResponse {
        request_id,
        kind: kind.to_string(),
        ok: true,
        error: None,
        payload: Some(payload),
    }
}

fn err<T: Serialize>(request_id: Option<String>, kind: &str, error: String) -> BridgeResponse<T> {
    BridgeResponse {
        request_id,
        kind: kind.to_string(),
        ok: false,
        error: Some(error),
        payload: None,
    }
}

pub(super) async fn read_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > 10 * 1024 * 1024 {
        return Err(anyhow!("invalid_frame_length: {len}"));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

pub(super) async fn write_frame<W: AsyncWriteExt + Unpin, T: Serialize>(
    writer: &mut W,
    msg: &T,
) -> Result<()> {
    let payload = serde_json::to_vec(msg)?;
    let len = payload.len() as u32;
    writer.write_all(&len.to_le_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
