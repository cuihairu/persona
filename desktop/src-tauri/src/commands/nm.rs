//! Number-matching authorization commands (docs/design/number-matching.md).
//!
//! The desktop is primarily the *requester*: a sensitive operation (vault
//! export, new-device pairing, key-share change) generates a challenge, the
//! number is displayed on this screen, and the paired phone types it back.
//! The approver-side commands (`nm_open` / `nm_decide`) exist for the
//! same-device downgrade and for a desktop that itself approves another
//! device's challenge. All relay traffic goes through
//! [`persona_core::auth::nm_http::NmHttpClient`]; the number itself never
//! crosses the wire in the clear (the relay stores only its hash and the
//! E2EE-sealed envelope).
//!
//! Credentials never cross the command boundary: server URL + bearer come
//! from `sync_server_creds_for`, the group key from the OS keyring, and the
//! device name from the stored sync identity — the frontend passes intent
//! only (operation, decision, the typed number).

use base64::Engine as _;
use serde::Serialize;
use tauri::{command, Emitter, State};

use crate::types::*;
use persona_core::auth::nm_http::{NmCreateRequest, NmHttpClient, NmStatusView};
use persona_core::auth::number_matching as nm;

use super::{group_key_from_hex, require_db_path, require_unlocked, sync_server_creds_for};

/// Event emitted when `nm_open` finds pending challenges (any listener —
/// main window or popup — uses it to raise the approval UI).
pub const NM_CHALLENGE_EVENT: &str = "persona://nm-challenge";

/// Everything derived from app state that the NM flows need: relay client +
/// bearer, raw group key, and this device's sync name (the same string the
/// phone will use as `device_id` when deriving this device's verify key —
/// and vice versa; the server-side device identity and the HKDF `device_id`
/// are one and the same).
struct NmEnv {
    client: NmHttpClient,
    bearer: String,
    group_key: [u8; 32],
    device: String,
}

async fn nm_env(state: &State<'_, AppState>) -> Result<NmEnv, String> {
    let (server_url, bearer) = sync_server_creds_for(state).await?;
    let client = NmHttpClient::new(&server_url)
        .map_err(|e| format!("Invalid sync server configuration: {e}"))?;
    let db_path = require_db_path(state)
        .await
        .ok_or_else(|| "Database path unavailable. Initialize the service first.".to_string())?;
    let group_hex = state
        .sync_group_store
        .get(&db_path)
        .map_err(|e| format!("OS keyring read failed: {e}"))?
        .ok_or_else(|| "Vault has not joined a sync group".to_string())?;
    let group_key = group_key_from_hex(&group_hex)
        .ok_or_else(|| "Sync-group key entry is corrupted".to_string())?;
    let identity_raw = state
        .device_store
        .get(&db_path)
        .map_err(|e| format!("OS keyring read failed: {e}"))?
        .ok_or_else(|| "No sync device identity; join a sync group first".to_string())?;
    let identity = persona_core::sync::device::DeviceIdentity::from_stored_json(&identity_raw)
        .map_err(|e| format!("Sync device identity is corrupted: {e}"))?;
    Ok(NmEnv {
        client,
        bearer,
        group_key,
        device: identity.device_name,
    })
}

#[derive(Serialize)]
pub struct NmEnrollOutcome {
    pub device: String,
    pub verify_key: String,
}

/// Enroll this device's NM verify key (idempotent; replaces the previous
/// key). Derivation is local: HKDF(group key, device name) → Ed25519.
#[command]
pub async fn nm_enroll(
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<NmEnrollOutcome>, String> {
    if let Some(message) = require_unlocked(&state).await {
        return Ok(ApiResponse::error(message));
    }
    let env = ok_or_error_response!(nm_env(&state).await);
    let signing = nm::derive_signing_key(&env.group_key, &env.device);
    let verify_key = nm::verify_key_base64(&signing);
    ok_or_error_response_ctx!(
        env.client.enroll(&env.bearer, &verify_key).await,
        "Enroll failed: {}"
    );
    Ok(ApiResponse::success(NmEnrollOutcome {
        device: env.device,
        verify_key,
    }))
}

#[derive(Serialize)]
pub struct NmCreateOutcome {
    pub txid: String,
    /// The number the requester must display prominently — it is the whole
    /// point of number matching (the phone holder types what they see).
    pub number: String,
    pub digits: u8,
    pub expires_at: String,
    pub approver_device: String,
}

/// Create a challenge for a sensitive operation and show the number.
/// `approver_device` is the paired phone's sync device name; passing this
/// device's own name selects the same-device downgrade (plain Approve/Deny,
/// no number). `digits` defaults to 3 (3..=6 allowed). `relying_party` is
/// present only for OIDC authorizations — the approver screen shows the
/// client name + originating IP, and the context digest binds them.
#[command]
pub async fn nm_create(
    approver_device: String,
    operation: String,
    digits: Option<u8>,
    relying_party: Option<nm::NmRpContext>,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<NmCreateOutcome>, String> {
    if let Some(message) = require_unlocked(&state).await {
        return Ok(ApiResponse::error(message));
    }
    let env = ok_or_error_response!(nm_env(&state).await);
    let same_device = approver_device == env.device;
    let digits = if same_device {
        0
    } else {
        digits.unwrap_or(nm::DEFAULT_DIGITS)
    };
    if !same_device && !(nm::MIN_DIGITS..=nm::MAX_DIGITS).contains(&digits) {
        return Ok(ApiResponse::error(format!(
            "digits must be within {}..={}",
            nm::MIN_DIGITS,
            nm::MAX_DIGITS
        )));
    }
    let number = ok_or_error_response_ctx!(
        nm::generate_challenge(digits),
        "Challenge generation failed: {}"
    );
    let number_hash = if same_device {
        String::new()
    } else {
        nm::number_hash(&number)
    };
    let ctx = nm::NmContext {
        device_name: env.device.clone(),
        operation,
        initiated_at: chrono::Utc::now().to_rfc3339(),
        relying_party,
    };
    let txid = uuid::Uuid::new_v4().to_string();
    let expires_at =
        (chrono::Utc::now() + chrono::Duration::seconds(nm::NM_TTL_SECS as i64)).to_rfc3339();
    let sealed = ok_or_error_response_ctx!(
        nm::seal_challenge(
            &env.group_key,
            &nm::NmChallengePayload {
                txid: txid.clone(),
                number: number.clone(),
                digits,
                context: ctx.clone(),
                expires_at: expires_at_timestamp(&expires_at),
            }
        ),
        "Challenge sealing failed: {}"
    );
    ok_or_error_response_ctx!(
        env.client
            .create(
                &env.bearer,
                &NmCreateRequest {
                    txid: &txid,
                    approver_device: &approver_device,
                    number_hash: &number_hash,
                    context_digest: &nm::context_digest(&ctx),
                    context: &ctx,
                    digits,
                    sealed_challenge: &sealed,
                },
            )
            .await,
        "Challenge creation failed: {}"
    );
    Ok(ApiResponse::success(NmCreateOutcome {
        txid,
        number,
        digits,
        expires_at,
        approver_device,
    }))
}

fn expires_at_timestamp(rfc3339: &str) -> u64 {
    chrono::DateTime::parse_from_rfc3339(rfc3339)
        .map(|t| t.timestamp().max(0) as u64)
        .unwrap_or_default()
}

#[derive(Serialize)]
pub struct NmOpenItem {
    pub txid: String,
    pub digits: u8,
    pub expires_at: u64,
    /// The approval-screen payload: requesting device, operation, time.
    /// The UI must show this context next to the number input (CISA
    /// guidance: context binds the approval to the operation).
    pub context: nm::NmContext,
}

/// Poll the approver inbox and open every pending challenge (E2EE). Emits
/// [`NM_CHALLENGE_EVENT`] when at least one is pending so any listening
/// window can raise the approval UI.
#[command]
pub async fn nm_open<R: tauri::Runtime>(
    state: State<'_, AppState>,
    app: tauri::AppHandle<R>,
) -> std::result::Result<ApiResponse<Vec<NmOpenItem>>, String> {
    let env = ok_or_error_response!(nm_env(&state).await);
    let inbox =
        ok_or_error_response_ctx!(env.client.inbox(&env.bearer).await, "Inbox poll failed: {}");
    let mut items = Vec::with_capacity(inbox.len());
    for entry in inbox {
        // Fail closed per item: an unopenable envelope (wrong group — e.g.
        // the vault re-keyed) surfaces as an error item, not silent loss.
        let sealed = ok_or_error_response_ctx!(
            base64::engine::general_purpose::STANDARD
                .decode(entry.sealed_challenge.as_bytes())
                .map_err(|e| persona_core::PersonaError::InvalidInput(format!("base64: {e}"))),
            "Sealed challenge decode failed: {}"
        );
        let payload = ok_or_error_response_ctx!(
            nm::open_challenge(&env.group_key, &sealed),
            "Challenge open failed (wrong group key or corrupted envelope): {}"
        );
        items.push(NmOpenItem {
            txid: payload.txid,
            digits: payload.digits,
            expires_at: payload.expires_at,
            context: payload.context,
        });
    }
    if !items.is_empty() {
        let _ = app.emit(NM_CHALLENGE_EVENT, items.len());
    }
    Ok(ApiResponse::success(items))
}

#[derive(Serialize)]
pub struct NmDecideOutcome {
    /// The relay-recorded outcome (`approved` / `denied` / `panicked`).
    pub status: String,
}

/// Sign a decision locally and submit it. The `number` is what the user
/// typed against the displayed context; a cross-device mismatch is refused
/// by the relay (three strikes invalidate the challenge). `decision` is one
/// of `approve` / `deny` / `panic` (panic = "not me": broadcasts an alert
/// to every other device).
#[command]
pub async fn nm_decide(
    txid: String,
    number: String,
    context: nm::NmContext,
    decision: String,
    same_device: Option<bool>,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<NmDecideOutcome>, String> {
    let env = ok_or_error_response!(nm_env(&state).await);
    let decision = match decision.as_str() {
        "approve" => nm::NmDecision::Approve,
        "deny" => nm::NmDecision::Deny,
        "panic" => nm::NmDecision::Panic,
        other => return Ok(ApiResponse::error(format!("Unknown decision: {other}"))),
    };
    let same_device = same_device.unwrap_or(false);
    let signing = nm::derive_signing_key(&env.group_key, &env.device);
    let envelope = ok_or_error_response_ctx!(
        nm::sign_response(&signing, &txid, &number, &context, decision, same_device),
        "Signing failed: {}"
    );
    let status = ok_or_error_response_ctx!(
        env.client.respond(&env.bearer, &txid, &envelope).await,
        "Response submission failed: {}"
    );
    Ok(ApiResponse::success(NmDecideOutcome { status }))
}

#[derive(Serialize)]
pub struct NmStatusOutcome {
    pub txid: String,
    pub status: String,
    pub attempts_left: i64,
    /// True only when the terminal decision's signature verifies against
    /// the approver's locally derived key (two-layer verification: the
    /// requester never trusts the relay's verdict field alone).
    pub verified: bool,
    pub decided_at: Option<String>,
}

/// Poll a challenge the desktop created. On a terminal state the stored
/// signed response is re-verified with the approver's key derived locally
/// from the group key — a failed verification surfaces as an error so the
/// sensitive operation is never unlocked on a forged verdict.
#[command]
pub async fn nm_status(
    txid: String,
    approver_device: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<NmStatusOutcome>, String> {
    let env = ok_or_error_response!(nm_env(&state).await);
    let view: NmStatusView = ok_or_error_response_ctx!(
        env.client.status(&env.bearer, &txid).await,
        "Status poll failed: {}"
    );
    let mut verified = false;
    if let Some(response) = view.response.as_ref() {
        let approver_signing = nm::derive_signing_key(&env.group_key, &approver_device);
        let envelope = nm::NmResponseEnvelope {
            payload: response.payload.clone(),
            signature: response.signature.clone(),
        };
        match nm::verify_response(&approver_signing.verifying_key(), &envelope) {
            Ok(payload) => {
                let decision_matches = matches!(
                    (&payload.decision, view.status.as_str()),
                    (nm::NmDecision::Approve, "approved")
                        | (nm::NmDecision::Deny, "denied")
                        | (nm::NmDecision::Panic, "panicked")
                );
                verified = payload.txid == txid && decision_matches;
            }
            Err(_) => verified = false,
        }
        let terminal = matches!(
            view.status.as_str(),
            "approved" | "denied" | "panicked" | "failed"
        );
        if terminal && !verified {
            return Ok(ApiResponse::error(
                "Decision signature verification failed; refusing the verdict".to_string(),
            ));
        }
    }
    Ok(ApiResponse::success(NmStatusOutcome {
        txid: view.txid,
        status: view.status,
        attempts_left: view.attempts_left,
        verified,
        decided_at: view.decided_at,
    }))
}

/// Poll (and consume) panic alerts addressed to this device.
#[command]
pub async fn nm_alerts(
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<Vec<persona_core::auth::nm_http::NmAlert>>, String> {
    let env = ok_or_error_response!(nm_env(&state).await);
    let alerts = ok_or_error_response_ctx!(
        env.client.alerts(&env.bearer).await,
        "Alert poll failed: {}"
    );
    Ok(ApiResponse::success(alerts))
}
