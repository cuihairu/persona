use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use clap::Args;
use data_encoding::{BASE32, BASE32_NOPAD};
use hmac::{Hmac, KeyInit, Mac};
use rand::Rng;
use reqwest;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sha2::Sha512;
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
    CredentialData, CredentialType, CustomFieldType, PasswordCredentialData, TwoFactorData,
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
mod edit;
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

use self::account::*;
use self::approval::*;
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
use self::totp::*;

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
        "hello" => {
            let parsed: HelloPayload =
                serde_json::from_value(req.payload).context("invalid payload for hello")?;

            let require_pairing = std::env::var("PERSONA_BRIDGE_REQUIRE_PAIRING")
                .map(|v| v != "0" && v.to_lowercase() != "false")
                .unwrap_or(true);

            let client_instance_id = parsed.client_instance_id.clone().unwrap_or_default();

            let session = if require_pairing && !client_instance_id.is_empty() {
                ensure_session(state_dir, &parsed.extension_id, &client_instance_id)?
            } else {
                None
            };

            // Detect running desktop/cli Connect server for unlock linkage.
            let connect_port = detect_connect_server().await;

            let payload = serde_json::json!({
                "server_version": "0.1.0",
                "protocol_version": 11,
                "capabilities": ["status", "pairing_request", "pairing_finalize", "get_suggestions", "request_fill", "get_totp", "copy", "get_item_detail", "set_favorite", "passkey_list", "passkey_create", "passkey_assert", "passkey_credential_provider_list", "passkey_credential_provider_assert", "find_for_save", "save_credential", "update_item", "create_item", "generate_password", "sync_connect", "account_login", "account_status", "account_logout", "sync_push_now", "sync_resolve_conflict", "health_scan", "get_autolock", "set_autolock", "lock_now", "check_breaches", "list_attachments", "download_attachment", "delete_attachment", "list_attachment_items", "list_items"],
                "pairing_required": require_pairing && session.is_none(),
                "paired": session.is_some(),
                "session_id": session.as_ref().map(|s| s.session_id.clone()),
                "session_expires_at_ms": session.as_ref().map(|s| s.expires_at_ms),
                "connect_available": connect_port.is_some(),
                "connect_port": connect_port,
            });
            Ok(ok(req.request_id, "hello_response", payload))
        }
        "status" => {
            let (locked, active_identity) = compute_status(db_path).await?;
            let payload = serde_json::json!({
                "locked": locked,
                "active_identity": active_identity
            });
            Ok(ok(req.request_id, "status_response", payload))
        }
        "pairing_request" => {
            let parsed: PairingRequestPayload = serde_json::from_value(req.payload)
                .context("invalid payload for pairing_request")?;
            let pending = create_pairing_request(state_dir, parsed)?;
            let payload = serde_json::json!({
                "code": pending.code,
                "expires_at_ms": pending.expires_at_ms,
                "approval_command": format!("persona bridge --approve-code {}", pending.code),
            });
            Ok(ok(req.request_id, "pairing_response", payload))
        }
        "pairing_finalize" => {
            let parsed: PairingFinalizePayload = serde_json::from_value(req.payload)
                .context("invalid payload for pairing_finalize")?;
            let pairing = finalize_pairing(state_dir, parsed)?;
            let session = pairing
                .session
                .as_ref()
                .ok_or_else(|| anyhow!("internal_error: missing session after pairing"))?;
            let payload = serde_json::json!({
                "paired": true,
                "pairing_key_b64": pairing.key_b64,
                "session_id": session.session_id,
                "session_expires_at_ms": session.expires_at_ms,
            });
            Ok(ok(req.request_id, "pairing_finalize_response", payload))
        }
        "get_suggestions" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: SuggestionsPayload = serde_json::from_value(req.payload)
                .context("invalid payload for get_suggestions")?;
            let host = origin_to_host(&parsed.origin)?;
            let form_type = parsed.form_type.as_deref().unwrap_or("login");

            // Stage 4 (context-aware, bridge half): optional host/cwd signals
            // let the bridge rank the context-suggested identity's
            // credentials first and carry an identity-level `context` field.
            // Old extensions send neither and see byte-identical responses.
            // PERSONA_NO_CONTEXT opts the layer out (gate lives in the seam);
            // any load failure degrades to no suggestion (design §10).
            let context = context_suggestion_for_bridge(db_path, &host, &parsed).await;
            let items =
                get_credential_suggestions(db_path, &host, form_type, context.as_ref()).await?;
            let payload = serde_json::to_value(SuggestionsResponse {
                items,
                suggesting_for: host,
                context,
            })?;
            Ok(ok(req.request_id, "suggestions_response", payload))
        }
        "request_fill" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: FillPayload =
                serde_json::from_value(req.payload).context("invalid payload for request_fill")?;
            let host = origin_to_host(&parsed.origin)?;

            // Security: Require user gesture for fill operations.
            // This prevents malicious scripts from silently exfiltrating credentials.
            let require_gesture = gesture_required();

            if require_gesture && !parsed.user_gesture {
                warn!(
                    origin = %parsed.origin,
                    item_id = %parsed.item_id,
                    "fill request rejected: user_gesture required but not provided"
                );
                return Err(anyhow!("user_gesture_required: fill operations must be triggered by explicit user action"));
            }

            // For now, require a master password via environment variable for automation.
            // In the 1Password-like model, this step should be delegated to Desktop (UI + biometrics).
            let (service, active_identity_id) = open_unlocked_service(db_path).await?;

            // Fetch decrypted credential data.
            let item_id = uuid::Uuid::parse_str(&parsed.item_id)
                .map_err(|e| anyhow!("invalid item_id uuid: {e}"))?;

            // Fill is its own ruling (`V1-AUTHZ-007`): the same `Use` gate the
            // desktop fill command runs, so one resource policy constrains both
            // faces. Origin/target validation stays above and below. A ghost
            // item keeps the wire-facing `not_found` string. The gesture is
            // the user verification for the tier re-auth window
            // (`V1-SEC-003`), recorded ahead of the gate.
            use persona_core::authz::{AuthzContext, AuthzPrincipal};
            service
                .record_operation_verification(persona_core::authz::AuthzAction::Use)
                .await;
            if let Err(e) = service
                .ensure_credential_fill_allowed_as(
                    &AuthzPrincipal::LocalSession,
                    AuthzContext::LOCAL,
                    &item_id,
                )
                .await
            {
                if matches!(
                    e.downcast_ref::<PersonaError>(),
                    Some(PersonaError::NotFound(_))
                ) {
                    return Err(anyhow!("not_found"));
                }
                return Err(e);
            }

            let data = service
                .get_credential_data(&item_id)
                .await?
                .ok_or_else(|| anyhow!("not_found"))?;

            // Only allow filling password credentials.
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
            // Password and BankCard credentials are fillable. Bank cards
            // deliberately skip origin binding below: cred.url is None for
            // cards and validate_origin_binding already allows that.
            if cred.credential_type != CredentialType::Password
                && cred.credential_type != CredentialType::BankCard
            {
                return Err(anyhow!("unsupported_credential_type"));
            }

            // Security: Origin binding - verify the request origin matches the credential's URL.
            let origin_valid = validate_origin_binding(&host, cred.url.as_deref());
            if !origin_valid {
                warn!(
                    origin = %parsed.origin,
                    host = %host,
                    cred_url = ?cred.url,
                    item_id = %parsed.item_id,
                    "fill request rejected: origin mismatch"
                );
                return Err(anyhow!(
                    "origin_mismatch: request origin does not match credential URL"
                ));
            }

            let fill = match data {
                CredentialData::Password(p) => FillResponse {
                    username: cred.username.clone().or(p.email.clone()),
                    password: Some(p.password),
                    card: None,
                },
                // CVV is intentionally absent: fill targets page DOM inputs
                // readable by page scripts; CVV is copy-only (clipboard).
                CredentialData::BankCard(c) => FillResponse {
                    username: None,
                    password: None,
                    card: Some(CardFillData {
                        card_number: c.card_number,
                        cardholder_name: c.cardholder_name,
                        expiry_date: c.expiry_date,
                    }),
                },
                CredentialData::Raw(_) => FillResponse {
                    username: cred.username.clone(),
                    password: None,
                    card: None,
                },
                _ => FillResponse {
                    username: cred.username.clone(),
                    password: None,
                    card: None,
                },
            };

            // Audit log: successful fill
            info!(
                event = "bridge_fill_success",
                origin = %parsed.origin,
                host = %host,
                item_id = %parsed.item_id,
                item_name = %cred.name,
                user_gesture = parsed.user_gesture,
                "credential fill completed"
            );

            let payload = serde_json::to_value(fill)?;
            Ok(ok(req.request_id, "fill_response", payload))
        }
        "get_totp" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: TotpPayload =
                serde_json::from_value(req.payload).context("invalid payload for get_totp")?;
            let host = origin_to_host(&parsed.origin)?;

            let require_gesture = gesture_required();

            if require_gesture && !parsed.user_gesture {
                warn!(
                    origin = %parsed.origin,
                    item_id = %parsed.item_id,
                    "totp request rejected: user_gesture required but not provided"
                );
                return Err(anyhow!(
                    "user_gesture_required: totp must be triggered by explicit user action"
                ));
            }

            let (service, active_identity_id) = open_unlocked_service(db_path).await?;

            let item_id = uuid::Uuid::parse_str(&parsed.item_id)
                .map_err(|e| anyhow!("invalid item_id uuid: {e}"))?;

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
            if cred.credential_type != CredentialType::TwoFactor {
                return Err(anyhow!("unsupported_credential_type"));
            }

            if cred.url.is_none() {
                return Err(anyhow!(
                    "origin_binding_required: totp entries must have a URL set"
                ));
            }

            if !validate_origin_binding(&host, cred.url.as_deref()) {
                warn!(
                    origin = %parsed.origin,
                    host = %host,
                    cred_url = ?cred.url,
                    item_id = %parsed.item_id,
                    "totp request rejected: origin mismatch"
                );
                return Err(anyhow!(
                    "origin_mismatch: request origin does not match credential URL"
                ));
            }

            let data = service
                .get_credential_data(&item_id)
                .await?
                .ok_or_else(|| anyhow!("not_found"))?;

            // HOTP is counter-based and the browser autofill path has no counter concept:
            // report an error explicitly rather than return a code on a time window.
            if let CredentialData::TwoFactor(tf) = &data {
                if tf.hotp.unwrap_or(false) {
                    return Err(anyhow!(
                        "hotp_not_supported: HOTP entries need an explicit counter — use persona totp code <id> --counter N"
                    ));
                }
            }

            let (code, remaining_seconds, period) = match data {
                CredentialData::TwoFactor(tf) => generate_totp_code_from_data(&tf)?,
                // Game tokens go through core's unified scheduler (Steam Guard can be computed
                // offline; vendor-bound providers report unsupported here instead of producing a wrong code)
                CredentialData::GameToken(gt) => {
                    let c = persona_core::crypto::game_token::generate_game_token_code_now(&gt)?;
                    (c.code, c.remaining_seconds, c.period)
                }
                _ => return Err(anyhow!("unsupported_credential_type")),
            };

            info!(
                event = "bridge_totp_success",
                origin = %parsed.origin,
                host = %host,
                item_id = %parsed.item_id,
                item_name = %cred.name,
                "totp code generated"
            );

            Ok(ok(
                req.request_id,
                "totp_response",
                serde_json::to_value(TotpResponse {
                    code,
                    remaining_seconds,
                    period,
                })?,
            ))
        }
        "copy" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: CopyPayload =
                serde_json::from_value(req.payload).context("invalid payload for copy")?;

            let require_gesture = gesture_required();

            if require_gesture && !parsed.user_gesture {
                warn!(
                    origin = %parsed.origin,
                    item_id = %parsed.item_id,
                    field = %parsed.field,
                    "copy request rejected: user_gesture required but not provided"
                );
                return Err(anyhow!(
                    "user_gesture_required: copy must be triggered by explicit user action"
                ));
            }

            let host = origin_to_host(&parsed.origin)?;
            let field = parsed.field.trim().to_ascii_lowercase();

            let (service, active_identity_id) = open_unlocked_service(db_path).await?;

            let item_id = uuid::Uuid::parse_str(&parsed.item_id)
                .map_err(|e| anyhow!("invalid item_id uuid: {e}"))?;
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

            if !validate_origin_binding(&host, cred.url.as_deref()) {
                warn!(
                    origin = %parsed.origin,
                    host = %host,
                    cred_url = ?cred.url,
                    item_id = %parsed.item_id,
                    field = %field,
                    "copy request rejected: origin mismatch"
                );
                return Err(anyhow!(
                    "origin_mismatch: request origin does not match credential URL"
                ));
            }

            // Clipboard export is its own ruling (`V1-AUTHZ-006`): the copy
            // gate judges the row-matched credential before any field is
            // resolved or decrypted — the same decision the desktop copy
            // command runs, so a "reveal but do not copy" policy bites both
            // faces alike. The gesture above is the user verification for
            // the tier re-auth window (`V1-SEC-003`): record it so a
            // Sensitive-tier copy passes with exactly this request's proof.
            use persona_core::authz::{AuthzContext, AuthzPrincipal};
            service
                .record_operation_verification(persona_core::authz::AuthzAction::Copy)
                .await;
            service
                .ensure_credential_copy_allowed_as(
                    &AuthzPrincipal::LocalSession,
                    AuthzContext::LOCAL,
                    &item_id,
                )
                .await?;

            let text = match field.as_str() {
                // Custom fields are addressed as `custom:<field-id>` (ids
                // come from get_item_detail's fields[]). Concealed values
                // live only here: copy is their only way out.
                f if f.starts_with("custom:") => {
                    let custom_id = f.strip_prefix("custom:").unwrap_or_default();
                    let f = service
                        .custom_fields(&item_id)
                        .await?
                        .into_iter()
                        .find(|f| f.id == custom_id)
                        .ok_or_else(|| anyhow!("not_found: no custom field '{custom_id}'"))?;
                    if f.value.trim().is_empty() {
                        return Err(anyhow!("not_found: field '{field}' is empty"));
                    }
                    f.value
                }
                "username" => cred
                    .username
                    .clone()
                    .or_else(|| cred.metadata.get("email").cloned())
                    .ok_or_else(|| anyhow!("not_found: username not available"))?,
                "password" => {
                    if cred.credential_type != CredentialType::Password {
                        return Err(anyhow!("unsupported_credential_type"));
                    }
                    let data = service
                        .get_credential_data(&item_id)
                        .await?
                        .ok_or_else(|| anyhow!("not_found"))?;
                    match data {
                        CredentialData::Password(p) => p.password,
                        _ => return Err(anyhow!("unsupported_credential_type")),
                    }
                }
                "totp" => {
                    if cred.credential_type != CredentialType::TwoFactor {
                        return Err(anyhow!("unsupported_credential_type"));
                    }
                    let data = service
                        .get_credential_data(&item_id)
                        .await?
                        .ok_or_else(|| anyhow!("not_found"))?;
                    match data {
                        CredentialData::TwoFactor(tf) => generate_totp_code_from_data(&tf)?.0,
                        CredentialData::GameToken(gt) => {
                            persona_core::crypto::game_token::generate_game_token_code_now(&gt)?
                                .code
                        }
                        _ => return Err(anyhow!("unsupported_credential_type")),
                    }
                }
                // Card fields are copy-only. There is deliberately no card
                // branch under request_fill's `card` payload for CVV: fill
                // targets page DOM (readable by page scripts), copy targets
                // the clipboard — a 60s-window value the user pastes by hand.
                "card_number" | "cardholder_name" | "expiry_date" | "cvv" => {
                    if cred.credential_type != CredentialType::BankCard {
                        return Err(anyhow!("unsupported_credential_type"));
                    }
                    let data = service
                        .get_credential_data(&item_id)
                        .await?
                        .ok_or_else(|| anyhow!("not_found"))?;
                    let card = match data {
                        CredentialData::BankCard(c) => c,
                        _ => return Err(anyhow!("unsupported_credential_type")),
                    };
                    let text = match field.as_str() {
                        "card_number" => card.card_number,
                        "cardholder_name" => card.cardholder_name,
                        "expiry_date" => card.expiry_date,
                        _ => card.cvv,
                    };
                    if text.trim().is_empty() {
                        return Err(anyhow!("not_found: field '{field}' is empty"));
                    }
                    text
                }
                // API credential secrets are copy-only: machine secrets —
                // copy is their use, and there is no page shape to fill.
                "api_key" | "api_secret" | "token" => {
                    if cred.credential_type != CredentialType::ApiKey {
                        return Err(anyhow!("unsupported_credential_type"));
                    }
                    let data = service
                        .get_credential_data(&item_id)
                        .await?
                        .ok_or_else(|| anyhow!("not_found"))?;
                    let key = match data {
                        CredentialData::ApiKey(k) => k,
                        _ => return Err(anyhow!("unsupported_credential_type")),
                    };
                    let text = match field.as_str() {
                        "api_key" => key.api_key,
                        "api_secret" => key.api_secret.unwrap_or_default(),
                        _ => key.token.unwrap_or_default(),
                    };
                    if text.trim().is_empty() {
                        return Err(anyhow!("not_found: field '{field}' is empty"));
                    }
                    text
                }
                // SSH: public key is copy-only public material (1Password
                // parity — the thing you paste into authorized_keys).
                // There is deliberately NO private-key arm: the agent
                // signs with it in-process, and no browser workflow
                // should ever lift a private key through the clipboard.
                "ssh_public_key" => {
                    if cred.credential_type != CredentialType::SshKey {
                        return Err(anyhow!("unsupported_credential_type"));
                    }
                    let data = service
                        .get_credential_data(&item_id)
                        .await?
                        .ok_or_else(|| anyhow!("not_found"))?;
                    let key = match data {
                        CredentialData::SshKey(k) => k,
                        _ => return Err(anyhow!("unsupported_credential_type")),
                    };
                    if key.public_key.trim().is_empty() {
                        return Err(anyhow!("not_found: field '{field}' is empty"));
                    }
                    key.public_key
                }
                other => return Err(anyhow!("invalid_payload: unknown field '{other}'")),
            };

            copy_text_to_clipboard(&text)?;

            copy_success_response(
                req.request_id,
                &parsed.origin,
                &host,
                &parsed.item_id,
                &cred.name,
                &field,
            )
        }
        "get_item_detail" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: GetItemDetailPayload = serde_json::from_value(req.payload)
                .context("invalid payload for get_item_detail")?;

            let item_id = uuid::Uuid::parse_str(&parsed.item_id)
                .map_err(|e| anyhow!("invalid item_id uuid: {e}"))?;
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

            // Bank-card display fields only; the CVV never leaves the copy
            // path (see the copy arm). Non-card items carry no card block.
            let card = if cred.credential_type == CredentialType::BankCard {
                let data = service
                    .get_credential_data(&item_id)
                    .await?
                    .ok_or_else(|| anyhow!("not_found"))?;
                match data {
                    CredentialData::BankCard(c) => {
                        let non_empty = |s: String| Some(s).filter(|v| !v.trim().is_empty());
                        Some(GetItemDetailCard {
                            card_number: c.card_number,
                            cardholder_name: c.cardholder_name,
                            expiry_date: c.expiry_date,
                            bank_name: non_empty(c.bank_name),
                            card_type: non_empty(c.card_type),
                        })
                    }
                    _ => None,
                }
            } else {
                None
            };

            // Identity display face (1Password Identity, EXT-1P-028): the
            // whole structured block renders in the pane (ID documents
            // included — session-gated read, same trust line as the card
            // number); no copy roles ride it.
            let identity = if cred.credential_type == CredentialType::Identity {
                let data = service
                    .get_credential_data(&item_id)
                    .await?
                    .ok_or_else(|| anyhow!("not_found"))?;
                match data {
                    CredentialData::Identity(p) => {
                        let non_empty = |s: String| Some(s).filter(|v| !v.trim().is_empty());
                        Some(GetItemDetailIdentity {
                            first_name: p.first_name,
                            last_name: p.last_name,
                            username: p.username.and_then(non_empty),
                            email: p.email.and_then(non_empty),
                            phone: p.phone.and_then(non_empty),
                            birthday: p.birthday.and_then(non_empty),
                            address: p.address.and_then(non_empty),
                            id_number: p.id_number.and_then(non_empty),
                            passport_number: p.passport_number.and_then(non_empty),
                            driver_license: p.driver_license.and_then(non_empty),
                            tax_id: p.tax_id.and_then(non_empty),
                            organization: p.organization.and_then(non_empty),
                            job_title: p.job_title.and_then(non_empty),
                        })
                    }
                    _ => None,
                }
            } else {
                None
            };

            // Secure-note body (EXT-1P-028): the per-item-key encrypted
            // payload renders read-only; blank bodies omit the whole block.
            // No copy role rides it (copy whitelist has no note arm).
            let secure_note = if cred.credential_type == CredentialType::SecureNote {
                let data = service
                    .get_credential_data(&item_id)
                    .await?
                    .ok_or_else(|| anyhow!("not_found"))?;
                match data {
                    CredentialData::SecureNote(p) => {
                        let body = p.note.trim().to_string();
                        if body.is_empty() {
                            None
                        } else {
                            Some(GetItemDetailSecureNote { note: body })
                        }
                    }
                    _ => None,
                }
            } else {
                None
            };

            // API credential face (EXT-1P-028): key/secret/token ride the
            // copy path (see the copy arm); permissions/expiry are
            // display-only. Blank optionals are omitted.
            let api_key = if cred.credential_type == CredentialType::ApiKey {
                let data = service
                    .get_credential_data(&item_id)
                    .await?
                    .ok_or_else(|| anyhow!("not_found"))?;
                match data {
                    CredentialData::ApiKey(p) => {
                        let non_empty = |s: String| Some(s).filter(|v| !v.trim().is_empty());
                        Some(GetItemDetailApiKey {
                            api_key: p.api_key,
                            api_secret: p.api_secret.and_then(non_empty),
                            token: p.token.and_then(non_empty),
                            permissions: p.permissions,
                            expires_at: p.expires_at.map(|t| t.to_rfc3339()),
                        })
                    }
                    _ => None,
                }
            } else {
                None
            };

            // SSH key face (EXT-1P-049): public material only. The
            // private key never leaves this block's sight — the agent
            // signs with it in-process; the pane gets key type, public
            // key line, and the OpenSSH fingerprint. An unparseable
            // public line omits the fingerprint but keeps the face.
            let ssh_key = if cred.credential_type == CredentialType::SshKey {
                let data = service
                    .get_credential_data(&item_id)
                    .await?
                    .ok_or_else(|| anyhow!("not_found"))?;
                match data {
                    CredentialData::SshKey(p) => {
                        let fingerprint = ssh_key::PublicKey::from_openssh(p.public_key.trim())
                            .ok()
                            .map(|k| k.fingerprint(ssh_key::HashAlg::default()).to_string());
                        Some(GetItemDetailSshKey {
                            key_type: p.key_type,
                            public_key: p.public_key,
                            fingerprint,
                        })
                    }
                    _ => None,
                }
            } else {
                None
            };

            // Structured custom fields: concealed values stay copy-only —
            // the payload carries no value for them (same philosophy as
            // the CVV); copies go through the `custom:<id>` field below.
            let fields: Vec<GetItemDetailField> = service
                .custom_fields(&item_id)
                .await?
                .into_iter()
                .map(|f| GetItemDetailField {
                    id: f.id,
                    label: f.label,
                    value: match f.field_type {
                        CustomFieldType::Concealed => None,
                        _ => Some(f.value),
                    },
                    field_type: f.field_type,
                    section: f.section,
                })
                .collect();

            let kind = match &cred.credential_type {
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
            };

            Ok(ok(
                req.request_id,
                "item_detail_response",
                serde_json::to_value(GetItemDetailResponse {
                    item_id: cred.id.to_string(),
                    name: cred.name,
                    credential_type: kind.to_string(),
                    username: cred.username,
                    url: cred.url,
                    is_favorite: cred.is_favorite,
                    has_totp: cred.credential_type == CredentialType::TwoFactor,
                    created_at: cred.created_at.to_rfc3339(),
                    updated_at: cred.updated_at.to_rfc3339(),
                    last_used_at: cred.last_accessed.map(|t| t.to_rfc3339()),
                    fields,
                    card,
                    identity,
                    secure_note,
                    api_key,
                    ssh_key,
                })?,
            ))
        }
        "set_favorite" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: SetFavoritePayload =
                serde_json::from_value(req.payload).context("invalid payload for set_favorite")?;

            let require_gesture = gesture_required();
            if require_gesture && !parsed.user_gesture {
                warn!(
                    item_id = %parsed.item_id,
                    "set_favorite rejected: user_gesture required but not provided"
                );
                return Err(anyhow!(
                    "user_gesture_required: set_favorite must be triggered by explicit user action"
                ));
            }

            let item_id = uuid::Uuid::parse_str(&parsed.item_id)
                .map_err(|e| anyhow!("invalid item_id uuid: {e}"))?;
            let (service, active_identity_id) = open_unlocked_service(db_path).await?;

            let mut cred = service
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

            cred.is_favorite = parsed.favorite;
            service.update_credential(&cred).await?;

            Ok(ok(
                req.request_id,
                "set_favorite_response",
                serde_json::to_value(SetFavoriteResponse {
                    item_id: cred.id.to_string(),
                    favorite: cred.is_favorite,
                })?,
            ))
        }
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
        "passkey_create" => {
            require_authenticated_session(state_dir, &req)?;
            let parsed: PasskeyCreatePayload = serde_json::from_value(req.payload)
                .context("invalid payload for passkey_create")?;

            if gesture_required() && !parsed.user_gesture {
                warn!(origin = %parsed.origin, "passkey_create rejected: user_gesture required");
                return Err(anyhow!(
                    "user_gesture_required: passkey creation must be triggered by explicit user action"
                ));
            }

            let client_data_json = URL_SAFE_NO_PAD
                .decode(parsed.client_data_json_b64.as_bytes())
                .context("invalid_request: client_data_json_b64 must be base64url")?;
            let options = parse_creation_options(&parsed.request_json, &parsed.origin)
                .map_err(flat_persona_error)?;

            // Second consent line: a running desktop must approve before
            // anything is signed or stored.
            match desktop_approval_gate(
                "passkey_create",
                Some(&options.rp_id),
                &parsed.origin,
                options.user_name.as_deref(),
                None,
            )
            .await?
            {
                #[cfg(unix)]
                DesktopApproval::Approved => {}
                #[cfg(unix)]
                DesktopApproval::Denied(reason) => {
                    warn!(origin = %parsed.origin, %reason, "passkey_create denied by desktop");
                    return Err(anyhow!(
                        "passkey_desktop_denied: creation rejected by desktop approval ({reason})"
                    ));
                }
                DesktopApproval::Unavailable => {}
            }

            let (service, active_identity_id) = open_unlocked_service(db_path).await?;
            let identity_id = active_identity_id.ok_or_else(|| {
                anyhow!("no_active_identity: switch to an identity before creating a passkey")
            })?;

            // The bridge session just authenticated with the master password,
            // so the user-verification flag truthfully reflects local auth.
            let creation = service
                .create_passkey_full(
                    identity_id,
                    options.rp_id.clone(),
                    &parsed.origin,
                    &client_data_json,
                    Some(options.user_handle),
                    options.user_name,
                    options.user_display_name.or(options.rp_name),
                    true,
                )
                .await?;
            let item = &creation.item;

            info!(
                event = "bridge_passkey_create",
                rp_id = %item.rp_id,
                origin = %parsed.origin,
                item_id = %item.id,
                "passkey created via bridge"
            );

            Ok(ok(
                req.request_id,
                "passkey_create_response",
                serde_json::to_value(PasskeyCreateResponse {
                    item_id: item.id.to_string(),
                    credential_id_b64: URL_SAFE_NO_PAD.encode(&item.credential_id),
                    attestation_object_b64: URL_SAFE_NO_PAD.encode(&creation.attestation_object),
                    client_data_json_b64: parsed.client_data_json_b64,
                    transports: vec!["internal".to_string()],
                })?,
            ))
        }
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
