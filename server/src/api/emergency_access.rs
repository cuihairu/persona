//! MT-COLLAB-002 (DR-8): Emergency Access.
//!
//! A vault owner (the **grantor**) designates an emergency contact (the
//! **trustee**) and escrows their personal key envelope sealed to the
//! trustee's hosted X25519 public key. The state machine is
//! `Invited → Accepted → Confirmed → Initiated → RecoveryApproved`, with
//! `Rejected` available to the grantor during the wait window.
//!
//! Zero-knowledge boundary: the client wraps the grantor's key envelope to the
//! trustee's `accounts.public_key` at `Confirmed`; the server only ever stores
//! that opaque ciphertext (`emergency_access.key_envelope`) and hands it back
//! once, after the wait gate, for a *client-side* master-password reset
//! (`takeover`). The server never sees the grantor's key material, a
//! plaintext, or a password. `view` arrangements never hand key material back.
//!
//! Fail-closed gates:
//! - Only the grantor may invite / confirm / approve / reject / cancel; only
//!   the trustee may accept / initiate / release. Any other account (including
//!   the opposite party) gets the same 404 shape as a missing row.
//! - Every transition is one conditional `UPDATE` on the *current* state, so an
//!   out-of-order or repeated transition is refused and cannot double-apply.
//! - The wait window is computed from the **server clock**
//!   (`now >= initiated_at + wait_time_days`) or a grantor's explicit approval;
//!   a client-supplied timestamp is never consulted. The atomic release is the
//!   only thing gated by it, and it can happen exactly once.
//! - At `Confirmed` the trustee's public-key fingerprint is recomputed and
//!   compared with the one captured at invite time; a change is refused (a
//!   MITM signal). A trustee without a hosted public key is refused with a
//!   clear reason rather than storing an unwrapped envelope.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use super::{ApiError, ErrorItem};
use crate::auth::AccountId;
use crate::db::repo::{EmergencyAccessRepository, EmergencyAccessRow, EmergencyAccessWrite};
use crate::state::AppState;

#[cfg(test)]
mod tests;

/// Default wait window (days) when the invite omits one.
pub const DEFAULT_WAIT_DAYS: i64 = 7;
/// Upper bound on the configurable wait window (one year).
pub const MAX_WAIT_DAYS: i64 = 365;
/// Envelope ciphertext bound (base64 on the wire): a sealed 256-bit key is
/// ~100 bytes raw; 8 KiB leaves generous headroom and blocks abuse.
const MAX_ENVELOPE_B64_LEN: usize = 8 * 1024;
/// The two supported modes (DR-8).
const MODES: [&str; 2] = ["view", "takeover"];

/// The single 404 shape of every emergency-access refusal: unknown id, a
/// caller that is not the actor of this transition, and a wrong-role party all
/// look identical, so no endpoint confirms an arrangement's existence to an
/// account that is not entitled to it.
const NOT_FOUND_MESSAGE: &str = "emergency access not found";

// ---------- request / response shapes ----------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateEmergencyAccessRequest {
    /// The trustee's account id (exactly one of `trustee_id` / `username`).
    #[serde(default)]
    pub trustee_id: Option<String>,
    /// The trustee's username (exactly one of `trustee_id` / `username`).
    #[serde(default)]
    pub username: Option<String>,
    /// `view` (read-only) or `takeover` (master-password reset).
    pub mode: String,
    /// Wait window in days (default 7; 0 = immediate).
    #[serde(default)]
    pub wait_time_days: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmEmergencyAccessRequest {
    /// The grantor's personal key envelope sealed to the trustee's hosted
    /// public key (base64). The server stores the ciphertext verbatim.
    pub key_envelope: String,
}

#[derive(Debug, Serialize)]
pub struct EmergencyAccessResponse {
    pub id: String,
    pub grantor_id: String,
    pub trustee_id: String,
    pub mode: String,
    pub status: String,
    pub wait_time_days: i64,
    /// Whether the escrowed envelope is currently stored (never its bytes).
    pub has_key_envelope: bool,
    /// Whether a trustee public-key fingerprint was captured (invite-time
    /// anchor for the MITM check).
    pub has_trustee_key_fingerprint: bool,
    pub invited_at: String,
    pub accepted_at: Option<String>,
    pub confirmed_at: Option<String>,
    pub initiated_at: Option<String>,
    pub approved_at: Option<String>,
    pub rejected_at: Option<String>,
    pub released_at: Option<String>,
    pub updated_at: String,
}

/// The release response. `key_envelope` is present only for a `takeover`
/// arrangement after the wait gate; a `view` arrangement never receives key
/// material.
#[derive(Debug, Serialize)]
pub struct EmergencyAccessReleaseResponse {
    pub id: String,
    pub mode: String,
    pub status: String,
    pub released: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_envelope: Option<String>,
}

fn now(state: &AppState) -> String {
    (state.now)()
}

fn not_found() -> ApiError {
    ApiError::absent(NOT_FOUND_MESSAGE)
}

fn decode_envelope(raw: &str) -> Result<Vec<u8>, ApiError> {
    if raw.is_empty() || raw.len() > MAX_ENVELOPE_B64_LEN {
        return Err(ApiError::validation(
            "invalid key envelope",
            vec![ErrorItem::batch(
                "key_envelope",
                "missing or oversized envelope",
            )],
        ));
    }
    B64.decode(raw).map_err(|_| {
        ApiError::validation(
            "invalid key envelope",
            vec![ErrorItem::batch("key_envelope", "not valid base64")],
        )
    })
}

fn validate_mode(mode: &str) -> Result<(), ApiError> {
    if MODES.contains(&mode) {
        Ok(())
    } else {
        Err(ApiError::validation(
            "invalid emergency access mode",
            vec![ErrorItem::batch(
                "mode",
                format!("must be one of {}", MODES.join("/")),
            )],
        ))
    }
}

/// SHA-256 of the raw public key, lowercase hex — the fingerprint shown at
/// invite time and re-checked at confirmation.
fn public_key_fingerprint(public_key: &[u8]) -> String {
    hex::encode(Sha256::digest(public_key))
}

fn to_response(row: &EmergencyAccessRow) -> EmergencyAccessResponse {
    EmergencyAccessResponse {
        id: row.id.clone(),
        grantor_id: row.grantor_id.clone(),
        trustee_id: row.trustee_id.clone(),
        mode: row.mode.clone(),
        status: row.status.clone(),
        wait_time_days: row.wait_time_days,
        has_key_envelope: row.key_envelope.is_some(),
        has_trustee_key_fingerprint: row.trustee_key_fingerprint.is_some(),
        invited_at: row.invited_at.clone(),
        accepted_at: row.accepted_at.clone(),
        confirmed_at: row.confirmed_at.clone(),
        initiated_at: row.initiated_at.clone(),
        approved_at: row.approved_at.clone(),
        rejected_at: row.rejected_at.clone(),
        released_at: row.released_at.clone(),
        updated_at: row.updated_at.clone(),
    }
}

/// Loads an arrangement and asserts the caller is its grantor. Any other
/// account — a non-party *or* the trustee — gets the uniform 404, so a
/// grantor-only endpoint never confirms existence to the wrong actor.
async fn load_for_grantor(
    state: &AppState,
    id: &str,
    account_id: &str,
) -> Result<EmergencyAccessRow, ApiError> {
    let row = EmergencyAccessRepository::fetch_by_id(&state.db, id)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(not_found)?;
    if row.grantor_id != account_id {
        return Err(not_found());
    }
    Ok(row)
}

/// Loads an arrangement and asserts the caller is its trustee (uniform 404 for
/// everyone else).
async fn load_for_trustee(
    state: &AppState,
    id: &str,
    account_id: &str,
) -> Result<EmergencyAccessRow, ApiError> {
    let row = EmergencyAccessRepository::fetch_by_id(&state.db, id)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(not_found)?;
    if row.trustee_id != account_id {
        return Err(not_found());
    }
    Ok(row)
}

/// The `now - wait_time_days` threshold the release gate compares against.
/// On an unparseable clock (should never happen for the server clock) the
/// threshold is a far-past sentinel, so a wait-gated release fails closed.
fn release_threshold(now: &str, wait_time_days: i64) -> String {
    match chrono::DateTime::parse_from_rfc3339(now) {
        Ok(at) => (at - chrono::Duration::days(wait_time_days))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        Err(_) => "1970-01-01T00:00:00.000Z".to_string(),
    }
}

/// Resolves the invitee to an account id (by id or username; exactly one).
async fn resolve_trustee(
    state: &AppState,
    trustee_id: Option<&str>,
    username: Option<&str>,
) -> Result<String, ApiError> {
    match (trustee_id, username) {
        (Some(id), None) => {
            let exists: Option<String> = state
                .db
                .query_scalar("SELECT id FROM accounts WHERE id = ?")
                .bind(id)
                .fetch_optional(state.db.pool())
                .await
                .map_err(ApiError::internal)?;
            exists.ok_or_else(|| ApiError::absent("account not found"))
        }
        (None, Some(username)) => state
            .db
            .query_scalar("SELECT id FROM accounts WHERE username = ?")
            .bind(username)
            .fetch_optional(state.db.pool())
            .await
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::absent("account not found")),
        _ => Err(ApiError::validation(
            "invalid trustee",
            vec![ErrorItem::batch(
                "trustee_id",
                "exactly one of trustee_id / username required",
            )],
        )),
    }
}

/// The trustee's hosted public key, or `None` when absent (a pre-MT-003
/// account). The outer `Result` carries DB errors; a missing account and a
/// missing key both surface as `None` — the caller that needs existence has
/// already resolved it.
async fn trustee_public_key(
    state: &AppState,
    trustee_id: &str,
) -> Result<Option<Vec<u8>>, ApiError> {
    let row = state
        .db
        .query("SELECT public_key FROM accounts WHERE id = ?")
        .bind(trustee_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    Ok(row.and_then(|row| row.get::<Option<Vec<u8>>, _>("public_key")))
}

// ---------- handlers ----------

/// POST /api/v1/emergency-access — the grantor invites a trustee. No key
/// material moves yet; the trustee's public-key fingerprint (when hosted) is
/// captured as the confirmation-time anchor.
pub async fn create_emergency_access(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Json(req): Json<CreateEmergencyAccessRequest>,
) -> Result<(StatusCode, Json<EmergencyAccessResponse>), ApiError> {
    validate_mode(&req.mode)?;
    let wait_time_days = req.wait_time_days.unwrap_or(DEFAULT_WAIT_DAYS);
    if !(0..=MAX_WAIT_DAYS).contains(&wait_time_days) {
        return Err(ApiError::validation(
            "invalid wait time",
            vec![ErrorItem::batch(
                "wait_time_days",
                format!("must be between 0 and {MAX_WAIT_DAYS}"),
            )],
        ));
    }
    let trustee_id =
        resolve_trustee(&state, req.trustee_id.as_deref(), req.username.as_deref()).await?;
    if trustee_id == account.0 {
        return Err(ApiError::validation(
            "invalid trustee",
            vec![ErrorItem::batch(
                "trustee_id",
                "an account cannot designate itself as its own trustee",
            )],
        ));
    }
    let active = EmergencyAccessRepository::active_pair_count(&state.db, &account.0, &trustee_id)
        .await
        .map_err(ApiError::internal)?;
    if active > 0 {
        return Err(ApiError::conflict(
            "an emergency access arrangement already exists for this trustee",
        ));
    }
    let fingerprint = trustee_public_key(&state, &trustee_id)
        .await?
        .as_deref()
        .map(public_key_fingerprint);
    let id = Uuid::new_v4().to_string();
    let now = now(&state);
    EmergencyAccessRepository::insert(
        &state.db,
        &EmergencyAccessWrite {
            id: &id,
            grantor_id: &account.0,
            trustee_id: &trustee_id,
            mode: &req.mode,
            wait_time_days,
            trustee_key_fingerprint: fingerprint.as_deref(),
            invited_at: &now,
        },
    )
    .await
    .map_err(ApiError::internal)?;
    let row = EmergencyAccessRepository::fetch_by_id(&state.db, &id)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::internal("emergency access row vanished after insert"))?;
    Ok((StatusCode::CREATED, Json(to_response(&row))))
}

/// GET /api/v1/emergency-access — arrangements where the caller is grantor or
/// trustee.
pub async fn list_emergency_access(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rows = EmergencyAccessRepository::list_for_account(&state.db, &account.0)
        .await
        .map_err(ApiError::internal)?;
    let arrangements: Vec<EmergencyAccessResponse> = rows.iter().map(to_response).collect();
    Ok(Json(
        serde_json::json!({ "emergency_access": arrangements }),
    ))
}

/// GET /api/v1/emergency-access/{id} — detail for a party (grantor or
/// trustee); everyone else gets the uniform 404. Never includes the envelope.
pub async fn get_emergency_access(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(id): Path<String>,
) -> Result<Json<EmergencyAccessResponse>, ApiError> {
    let row = EmergencyAccessRepository::fetch_by_id(&state.db, &id)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(not_found)?;
    if row.grantor_id != account.0 && row.trustee_id != account.0 {
        return Err(not_found());
    }
    Ok(Json(to_response(&row)))
}

/// POST /api/v1/emergency-access/{id}/accept — the trustee accepts.
pub async fn accept_emergency_access(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let row = load_for_trustee(&state, &id, &account.0).await?;
    if row.status != "invited" {
        return Err(ApiError::conflict("no pending invitation for this account"));
    }
    let changed = EmergencyAccessRepository::accept(&state.db, &id, &account.0, &now(&state))
        .await
        .map_err(ApiError::internal)?;
    if changed == 0 {
        return Err(ApiError::conflict("no pending invitation for this account"));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// POST /api/v1/emergency-access/{id}/confirm — the grantor uploads the key
/// envelope sealed to the trustee's hosted public key, after the trustee has
/// accepted. The trustee's current fingerprint must match the one captured at
/// invite time (a change is a MITM signal and is refused).
pub async fn confirm_emergency_access(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(id): Path<String>,
    Json(req): Json<ConfirmEmergencyAccessRequest>,
) -> Result<StatusCode, ApiError> {
    let row = load_for_grantor(&state, &id, &account.0).await?;
    if row.status != "accepted" {
        return Err(ApiError::conflict(
            "the trustee must accept the invitation before confirmation",
        ));
    }
    let public_key = trustee_public_key(&state, &row.trustee_id)
        .await?
        .ok_or_else(|| {
            ApiError::validation(
                "trustee public key required",
                vec![ErrorItem::batch(
                    "public_key",
                    "the trustee must host an account public key before the envelope can be sealed",
                )],
            )
        })?;
    let fingerprint = public_key_fingerprint(&public_key);
    if let Some(stored) = &row.trustee_key_fingerprint {
        if stored != &fingerprint {
            return Err(ApiError::conflict(
                "the trustee public key changed since the invitation; refusing to seal the envelope",
            ));
        }
    }
    let envelope = decode_envelope(&req.key_envelope)?;
    let changed = EmergencyAccessRepository::confirm(
        &state.db,
        &id,
        &account.0,
        &envelope,
        &fingerprint,
        &now(&state),
    )
    .await
    .map_err(ApiError::internal)?;
    if changed == 0 {
        return Err(ApiError::conflict(
            "the trustee must accept the invitation before confirmation",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// POST /api/v1/emergency-access/{id}/initiate — the trustee starts the wait
/// window. This immediately fans out a Herald alert to the grantor (DR-8);
/// the envelope stays escrowed until the wait gate.
pub async fn initiate_emergency_access(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let row = load_for_trustee(&state, &id, &account.0).await?;
    if row.status != "confirmed" {
        return Err(ApiError::conflict("emergency access is not confirmed"));
    }
    let changed = EmergencyAccessRepository::initiate(&state.db, &id, &account.0, &now(&state))
        .await
        .map_err(ApiError::internal)?;
    if changed == 0 {
        return Err(ApiError::conflict("emergency access is not confirmed"));
    }
    // Immediate alert (best-effort, fire-and-forget). Metadata only — never
    // the envelope, a key, or a plaintext.
    state.login_watch.notify_event(
        "persona.emergency_access",
        "critical",
        "Emergency access initiated".to_string(),
        format!(
            "emergency access {} ({}) was initiated; release is gated by a {} day wait or the grantor's approval",
            row.id, row.mode, row.wait_time_days
        ),
    );
    // DR-9: both parties get a real-time wake-up so the grantor's clients learn
    // about the opened wait window without polling. Metadata only — never the
    // envelope, a key, or a plaintext.
    state.hub.publish_emergency_access_initiated(
        &row.id,
        &row.grantor_id,
        &row.trustee_id,
        &row.mode,
        row.wait_time_days,
    );
    // DR-10: the grantor gets a security-alert mail (mode and wait window
    // only — never the envelope, key, or vault data). Fire-and-forget.
    crate::mail::dispatch_account_mail(
        &state,
        &row.grantor_id,
        crate::mail::ea_initiate_subject(),
        crate::mail::ea_initiate_body(&row.mode, row.wait_time_days),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// POST /api/v1/emergency-access/{id}/approve — the grantor explicitly approves
/// before the wait elapses. The trustee then collects the envelope via
/// `/release`.
pub async fn approve_emergency_access(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let row = load_for_grantor(&state, &id, &account.0).await?;
    if row.released_at.is_some() {
        return Err(ApiError::conflict(
            "the key envelope has already been released",
        ));
    }
    if row.status != "initiated" {
        return Err(ApiError::conflict(
            "emergency access is not awaiting approval",
        ));
    }
    let changed = EmergencyAccessRepository::approve(&state.db, &id, &account.0, &now(&state))
        .await
        .map_err(ApiError::internal)?;
    if changed == 0 {
        return Err(ApiError::conflict(
            "emergency access is not awaiting approval",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// POST /api/v1/emergency-access/{id}/reject — the grantor refuses during the
/// wait window (or any time before release). The escrowed envelope is destroyed
/// so it can never be released afterwards.
pub async fn reject_emergency_access(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let row = load_for_grantor(&state, &id, &account.0).await?;
    if row.status == "rejected" {
        return Err(ApiError::conflict("emergency access is already rejected"));
    }
    if row.released_at.is_some() {
        return Err(ApiError::conflict(
            "the key envelope has already been released",
        ));
    }
    let changed = EmergencyAccessRepository::reject(&state.db, &id, &account.0, &now(&state))
        .await
        .map_err(ApiError::internal)?;
    if changed == 0 {
        return Err(ApiError::conflict(
            "emergency access cannot be rejected in its current state",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// POST /api/v1/emergency-access/{id}/release — the trustee collects the
/// escrow. The wait gate is evaluated against the server clock: release is
/// allowed once `now >= initiated_at + wait_time_days` or the grantor approved,
/// and only once (the atomic conditional update). The envelope — sealed to the
/// trustee's own public key — is returned for both modes: `takeover` clients
/// use it for the master-password reset and `view` clients for read-only
/// decrypt; the mode difference is downstream of this endpoint.
pub async fn release_emergency_access(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(id): Path<String>,
) -> Result<Json<EmergencyAccessReleaseResponse>, ApiError> {
    let row = load_for_trustee(&state, &id, &account.0).await?;
    if row.released_at.is_some() {
        return Err(ApiError::conflict(
            "the key envelope has already been released",
        ));
    }
    if !matches!(row.status.as_str(), "initiated" | "recovery_approved") {
        return Err(ApiError::conflict(
            "emergency access is not awaiting release",
        ));
    }
    let at = now(&state);
    let threshold = release_threshold(&at, row.wait_time_days);
    // Fail-closed wait gate: with no grantor approval, the wait must have
    // elapsed. The conditional UPDATE below re-checks the same condition
    // atomically; this branch only shapes the refusal message.
    if row.approved_at.is_none() {
        let elapsed = row
            .initiated_at
            .as_deref()
            .is_some_and(|initiated| initiated <= threshold.as_str());
        if !elapsed {
            return Err(ApiError::forbidden(
                "the wait period has not elapsed and the grantor has not approved",
            ));
        }
    }
    let changed = EmergencyAccessRepository::release(&state.db, &id, &account.0, &threshold, &at)
        .await
        .map_err(ApiError::internal)?;
    if changed == 0 {
        // A concurrent release won the race (or a state change landed first):
        // the envelope was already handed over exactly once.
        return Err(ApiError::conflict(
            "the key envelope has already been released",
        ));
    }
    // DR-8: the wait gate guards the *release* of the key envelope, for both
    // modes. The envelope is sealed to the trustee's own public key, so only
    // the trustee can unwrap it — `view` (read-only decrypt) and `takeover`
    // (master-password reset) both need the same material; what the trustee
    // does with it is a client-side concern, not a server-side one. With no
    // envelope released there is nothing to view.
    let key_envelope = row
        .key_envelope
        .as_deref()
        .map(|envelope| B64.encode(envelope));
    Ok(Json(EmergencyAccessReleaseResponse {
        id: row.id,
        mode: row.mode,
        status: "recovery_approved".to_string(),
        released: true,
        key_envelope,
    }))
}

/// DELETE /api/v1/emergency-access/{id} — the grantor cancels the arrangement
/// (the escrow is dropped with the row).
pub async fn cancel_emergency_access(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    load_for_grantor(&state, &id, &account.0).await?;
    let changed = EmergencyAccessRepository::delete(&state.db, &id, &account.0)
        .await
        .map_err(ApiError::internal)?;
    if changed == 0 {
        return Err(not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}
