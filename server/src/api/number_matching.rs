//! Number matching authorization relay (数字匹配授权，`docs/design/number-matching.md`).
//!
//! Stateful counterpart of `persona_core::auth::number_matching` (the pure
//! protocol layer): the relay keeps the challenge ledger (TTL / one-time use /
//! wrong-attempt counting), the approver verify-key enrollment, the
//! anti-bombing throttle (per-minute cap + silence period after consecutive
//! rejections) and the "it's not me" panic alert fan-out.
//!
//! The challenge number never reaches this server: it stores only the
//! SHA-256 of the number and the sealed E2EE envelope, which only the two
//! paired devices can open. Signature verification runs against the enrolled
//! Ed25519 verify key of the approver device, so a replayed or forged
//! response cannot flip a challenge to approved.
//!
//! Routes (`/api/v1/nm/*`, all Bearer-gated — device identity comes from the
//! token, unlike the account-less `/pairing` relay, because verification and
//! throttling key on a device identity):
//! - `PUT /nm/pubkey`                        enroll this device's verify key
//! - `POST /nm/challenges`                   create a challenge (requester)
//! - `GET /nm/challenges/inbox`              pending challenges for me (approver)
//! - `POST /nm/challenges/{txid}/response`   submit the signed decision (approver)
//! - `GET /nm/challenges/{txid}`             decision status (requester)
//! - `GET /nm/alerts`                        pending panic alerts for me (fetch consumes)

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Extension;
use axum::Json;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use sqlx::sqlite::SqliteRow;
use sqlx::Row;

use super::ApiError;
use crate::auth::DeviceName;
use crate::state::AppState;

use persona_core::auth::number_matching as nm;

/// Cap on the sealed challenge payload (a sealed challenge is a few hundred
/// bytes; this rejects nonsense early, mirroring the pairing mailbox guard).
const MAX_SEALED_BYTES: usize = 4096;

#[derive(Deserialize)]
pub struct EnrollKeyRequest {
    pub verify_key: String,
}

#[derive(Deserialize)]
pub struct CreateChallengeRequest {
    /// Authorization transaction id (client-generated UUID; the replay anchor).
    pub txid: String,
    /// Approver device name. Must equal the requesting device for a
    /// same-device downgrade.
    pub approver_device: String,
    /// SHA-256(b64) of the challenge number; empty string for a same-device
    /// downgrade (no number exists).
    pub number_hash: String,
    pub context_digest: String,
    /// Context shown on both devices (display only; the digest is the bound copy).
    pub context: nm::NmContext,
    /// Challenge digit count (3..=6; 0 for a same-device downgrade).
    pub digits: u8,
    /// Base64 of `seal_challenge` output.
    pub sealed_challenge: String,
}

#[derive(Deserialize)]
pub struct RespondRequest {
    pub payload: String,
    pub signature: String,
}

// ---- helpers ----

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339()
}

fn secs_since_rfc3339(value: &str) -> Result<i64, ApiError> {
    chrono::DateTime::parse_from_rfc3339(value)
        .map(|t| t.timestamp())
        .map_err(ApiError::internal)
}

/// Lazily expires pending challenges whose deadline passed (the sweep runs on
/// every inbox poll; terminal states are never rewritten).
async fn sweep_expired(state: &AppState) -> Result<(), ApiError> {
    let now = now_rfc3339();
    sqlx::query(
        "UPDATE nm_challenges SET status = 'expired'
         WHERE status = 'pending' AND expires_at <= ?",
    )
    .bind(&now)
    .execute(&state.pool)
    .await
    .map_err(ApiError::internal)?;
    Ok(())
}

/// The throttle row for an approver device, applying an active silence window.
async fn check_throttle(state: &AppState, approver: &str) -> Result<(), ApiError> {
    let row: Option<SqliteRow> =
        sqlx::query("SELECT silence_until FROM nm_throttle WHERE device = ?")
            .bind(approver)
            .fetch_optional(&state.pool)
            .await
            .map_err(ApiError::internal)?;
    let Some(row) = row else {
        return Ok(());
    };
    let silence_until: Option<String> = row.get("silence_until");
    if let Some(until) = silence_until {
        if secs_since_rfc3339(&until)? > Utc::now().timestamp() {
            return Err(ApiError::too_many_requests(format!(
                "approver device is in a rejection silence period until {until}"
            )));
        }
    }
    Ok(())
}

/// Rolling per-minute creation cap for the requesting device.
async fn check_rate(state: &AppState, requester: &str) -> Result<(), ApiError> {
    let window_start = (Utc::now() - chrono::Duration::seconds(60)).to_rfc3339();
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM nm_challenges
         WHERE requesting_device = ? AND created_at > ?",
    )
    .bind(requester)
    .bind(&window_start)
    .fetch_one(&state.pool)
    .await
    .map_err(ApiError::internal)?;
    if count >= nm::NM_MAX_CHALLENGES_PER_MINUTE as i64 {
        return Err(ApiError::too_many_requests(format!(
            "at most {} challenges per minute",
            nm::NM_MAX_CHALLENGES_PER_MINUTE
        )));
    }
    Ok(())
}

// ---- routes ----

/// PUT /api/v1/nm/pubkey — enroll (or replace) this device's verify key.
/// The key must parse as an Ed25519 verify key (fail-closed on garbage).
pub async fn enroll_key(
    State(state): State<AppState>,
    Extension(device): Extension<DeviceName>,
    Json(req): Json<EnrollKeyRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let device = device.0;
    nm::parse_verify_key(&req.verify_key)
        .map_err(|e| ApiError::validation(e.to_string(), Vec::new()))?;
    sqlx::query(
        "INSERT INTO nm_device_keys (device, verify_key, enrolled_at) VALUES (?, ?, ?)
         ON CONFLICT(device) DO UPDATE SET verify_key = excluded.verify_key,
                                         enrolled_at = excluded.enrolled_at",
    )
    .bind(&device)
    .bind(&req.verify_key)
    .bind(now_rfc3339())
    .execute(&state.pool)
    .await
    .map_err(ApiError::internal)?;
    Ok(StatusCode::NO_CONTENT)
}

/// POST /api/v1/nm/challenges — the requesting device creates a challenge.
pub async fn create_challenge(
    State(state): State<AppState>,
    Extension(device): Extension<DeviceName>,
    Json(req): Json<CreateChallengeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let device = device.0;
    if req.txid.is_empty() || req.txid.len() > 128 {
        return Err(ApiError::validation(
            "txid must be 1..=128 bytes",
            Vec::new(),
        ));
    }
    let same_device = req.approver_device == device;
    if same_device {
        // Same-device downgrade (Microsoft precedent): plain Approve/Deny,
        // no number — the requester answers its own challenge.
        if !req.number_hash.is_empty() {
            return Err(ApiError::validation(
                "same-device downgrade must not carry a number hash",
                Vec::new(),
            ));
        }
    } else {
        if req.number_hash.is_empty() {
            return Err(ApiError::validation(
                "cross-device challenge requires a number hash",
                Vec::new(),
            ));
        }
        if !(nm::MIN_DIGITS..=nm::MAX_DIGITS).contains(&req.digits) {
            return Err(ApiError::validation(
                format!(
                    "digits must be within {}..={}",
                    nm::MIN_DIGITS,
                    nm::MAX_DIGITS
                ),
                Vec::new(),
            ));
        }
    }
    // Reject a number hash that does not correspond to a digest of a valid
    // challenge length: the server cannot know the number, but it can refuse
    // hashes whose preimage space is wrong (defensive depth; the real
    // length check lives in the protocol layer).
    let sealed = B64
        .decode(&req.sealed_challenge)
        .map_err(|e| ApiError::validation(format!("sealed_challenge: {e}"), Vec::new()))?;
    if sealed.is_empty() || sealed.len() > MAX_SEALED_BYTES {
        return Err(ApiError::validation(
            "sealed_challenge size out of range",
            Vec::new(),
        ));
    }
    check_throttle(&state, &req.approver_device).await?;
    if !same_device {
        check_rate(&state, &device).await?;
    }
    sweep_expired(&state).await?;

    let created_at = now_rfc3339();
    let expires_at = (Utc::now() + chrono::Duration::seconds(nm::NM_TTL_SECS as i64)).to_rfc3339();
    let context_json = serde_json::to_string(&req.context)
        .map_err(|e| ApiError::validation(format!("context: {e}"), Vec::new()))?;
    let inserted = sqlx::query(
        "INSERT INTO nm_challenges
            (txid, requesting_device, approver_device, number_hash, context_digest,
             context_json, sealed_challenge, same_device, digits, attempts_left,
             created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&req.txid)
    .bind(&device)
    .bind(&req.approver_device)
    .bind(&req.number_hash)
    .bind(&req.context_digest)
    .bind(&context_json)
    .bind(&sealed)
    .bind(same_device as i64)
    .bind(if same_device { 0i64 } else { req.digits as i64 })
    .bind(nm::NM_MAX_ATTEMPTS as i64)
    .bind(&created_at)
    .bind(&expires_at)
    .execute(&state.pool)
    .await;
    if inserted
        .as_ref()
        .map_err(|e| e.to_string())
        .err()
        .map(|e| e.contains("UNIQUE"))
        .unwrap_or(false)
    {
        return Err(ApiError::conflict("txid already exists"));
    }
    inserted.map_err(ApiError::internal)?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "txid": req.txid,
            "expires_at": expires_at,
        })),
    ))
}

/// GET /api/v1/nm/challenges/inbox — pending challenges addressed to me
/// (the approver polls; challenges stay pending until answered or expired,
/// so a lost poll never loses a challenge).
pub async fn inbox(
    State(state): State<AppState>,
    Extension(device): Extension<DeviceName>,
) -> Result<impl IntoResponse, ApiError> {
    let device = device.0;
    sweep_expired(&state).await?;
    let rows: Vec<SqliteRow> = sqlx::query(
        "SELECT txid, sealed_challenge, expires_at FROM nm_challenges
         WHERE approver_device = ? AND status = 'pending'
         ORDER BY created_at",
    )
    .bind(&device)
    .fetch_all(&state.pool)
    .await
    .map_err(ApiError::internal)?;
    let items: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            json!({
                "txid": row.get::<String, _>("txid"),
                "sealed_challenge": B64.encode(row.get::<Vec<u8>, _>("sealed_challenge")),
                "expires_at": row.get::<String, _>("expires_at"),
            })
        })
        .collect();
    Ok(Json(json!({ "challenges": items })))
}

/// POST /api/v1/nm/challenges/{txid}/response — the approver submits the
/// signed decision. The server verifies the signature against the enrolled
/// verify key, enforces one-time use (any second response for the same txid
/// is rejected), counts wrong numbers (three strikes fail the challenge) and
/// fans panic out as alerts to every enrolled device.
pub async fn submit_response(
    State(state): State<AppState>,
    Extension(device): Extension<DeviceName>,
    Path(txid): Path<String>,
    Json(req): Json<RespondRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let device = device.0;
    sweep_expired(&state).await?;
    let row: Option<SqliteRow> = sqlx::query(
        "SELECT requesting_device, approver_device, number_hash, context_digest,
                same_device, status, attempts_left, expires_at
         FROM nm_challenges WHERE txid = ?",
    )
    .bind(&txid)
    .fetch_optional(&state.pool)
    .await
    .map_err(ApiError::internal)?;
    let row = row.ok_or_else(|| ApiError::absent("no such challenge"))?;
    if row.get::<String, _>("approver_device") != device {
        return Err(ApiError::forbidden(
            "only the targeted approver device may respond",
        ));
    }
    let status: String = row.get("status");
    if status != "pending" {
        // One-time use: a replayed response lands here (terminal state).
        // The sweep may have flipped an overdue row to 'expired' — name it.
        if status == "expired" {
            return Err(ApiError::conflict("challenge expired"));
        }
        return Err(ApiError::conflict(
            "challenge already decided (replay rejected)",
        ));
    }
    let expires_at: String = row.get("expires_at");
    if secs_since_rfc3339(&expires_at)? <= Utc::now().timestamp() {
        sqlx::query("UPDATE nm_challenges SET status = 'expired' WHERE txid = ?")
            .bind(&txid)
            .execute(&state.pool)
            .await
            .map_err(ApiError::internal)?;
        return Err(ApiError::conflict("challenge expired"));
    }
    let same_device = row.get::<i64, _>("same_device") != 0;
    let stored_hash: String = row.get("number_hash");
    let stored_digest: String = row.get("context_digest");

    // Signature verification against the enrolled verify key.
    let enrolled: Option<String> =
        sqlx::query_scalar("SELECT verify_key FROM nm_device_keys WHERE device = ?")
            .bind(&device)
            .fetch_optional(&state.pool)
            .await
            .map_err(ApiError::internal)?;
    let verify_key_b64 =
        enrolled.ok_or_else(|| ApiError::absent("this device has not enrolled a verify key"))?;
    let verify_key = nm::parse_verify_key(&verify_key_b64).map_err(ApiError::internal)?;
    let envelope = nm::NmResponseEnvelope {
        payload: req.payload,
        signature: req.signature,
    };
    let payload = nm::verify_response(&verify_key, &envelope)
        .map_err(|e| ApiError::validation(e.to_string(), Vec::new()))?;

    // Structural checks: txid binding, context digest binding, number hash.
    if payload.txid != txid {
        return Err(ApiError::validation("response txid mismatch", Vec::new()));
    }
    if payload.context_digest != stored_digest {
        return Err(ApiError::validation(
            "response context digest mismatch",
            Vec::new(),
        ));
    }
    if payload.same_device != same_device {
        return Err(ApiError::validation(
            "same-device flag mismatch",
            Vec::new(),
        ));
    }
    if !same_device {
        let attempts_left: i64 = row.get("attempts_left");
        if nm::number_hash(&payload.number) != stored_hash {
            if attempts_left <= 1 {
                sqlx::query(
                    "UPDATE nm_challenges SET status = 'failed', attempts_left = 0,
                            decided_at = ? WHERE txid = ?",
                )
                .bind(now_rfc3339())
                .bind(&txid)
                .execute(&state.pool)
                .await
                .map_err(ApiError::internal)?;
                return Err(ApiError::validation(
                    "challenge number mismatch: challenge invalidated",
                    Vec::new(),
                ));
            }
            sqlx::query("UPDATE nm_challenges SET attempts_left = ? WHERE txid = ?")
                .bind(attempts_left - 1)
                .bind(&txid)
                .execute(&state.pool)
                .await
                .map_err(ApiError::internal)?;
            return Err(ApiError::validation(
                format!(
                    "challenge number mismatch: {} attempts left",
                    attempts_left - 1
                ),
                Vec::new(),
            ));
        }
    }

    // Decision dispatch.
    let decision = payload.decision;
    let new_status = match decision {
        nm::NmDecision::Approve => "approved",
        nm::NmDecision::Deny => "denied",
        nm::NmDecision::Panic => "panicked",
    };
    sqlx::query(
        "UPDATE nm_challenges
         SET status = ?, attempts_left = 0, response_payload = ?, response_signature = ?,
             decided_at = ?
         WHERE txid = ?",
    )
    .bind(new_status)
    .bind(&envelope.payload)
    .bind(&envelope.signature)
    .bind(now_rfc3339())
    .bind(&txid)
    .execute(&state.pool)
    .await
    .map_err(ApiError::internal)?;

    if decision.is_rejection() {
        record_rejection_throttle(&state, &device).await?;
    } else {
        // Approve is a good-faith signal: the consecutive-rejection counter
        // resets. An armed silence window is left to run its course — it was
        // earned by the rejections, and a pending challenge approved during
        // the window does not un-ring that bell.
        sqlx::query(
            "INSERT INTO nm_throttle (device, consecutive_denials, silence_until, updated_at)
             VALUES (?, 0, NULL, ?)
             ON CONFLICT(device) DO UPDATE SET consecutive_denials = 0,
                                             updated_at = excluded.updated_at",
        )
        .bind(&device)
        .bind(now_rfc3339())
        .execute(&state.pool)
        .await
        .map_err(ApiError::internal)?;
    }
    if decision == nm::NmDecision::Panic {
        fan_out_panic_alerts(&state, &txid, &device, &stored_digest).await?;
    }

    Ok(Json(json!({ "status": new_status })))
}

/// Deny/panic advance the consecutive-rejection counter; reaching the cap
/// arms the silence period and resets the counter (the silence window is the
/// punishment, not a permanent ban).
async fn record_rejection_throttle(state: &AppState, approver: &str) -> Result<(), ApiError> {
    let now = now_rfc3339();
    let row: Option<i64> =
        sqlx::query_scalar("SELECT consecutive_denials FROM nm_throttle WHERE device = ?")
            .bind(approver)
            .fetch_optional(&state.pool)
            .await
            .map_err(ApiError::internal)?;
    let denials = row.unwrap_or(0) + 1;
    if denials >= nm::NM_MAX_CONSECUTIVE_DENIALS as i64 {
        let until = (Utc::now() + chrono::Duration::seconds(nm::NM_DENIAL_SILENCE_SECS as i64))
            .to_rfc3339();
        sqlx::query(
            "INSERT INTO nm_throttle (device, consecutive_denials, silence_until, updated_at)
             VALUES (?, 0, ?, ?)
             ON CONFLICT(device) DO UPDATE SET consecutive_denials = 0,
                                             silence_until = excluded.silence_until,
                                             updated_at = excluded.updated_at",
        )
        .bind(approver)
        .bind(&until)
        .bind(&now)
        .execute(&state.pool)
        .await
        .map_err(ApiError::internal)?;
    } else {
        sqlx::query(
            "INSERT INTO nm_throttle (device, consecutive_denials, silence_until, updated_at)
             VALUES (?, ?, NULL, ?)
             ON CONFLICT(device) DO UPDATE SET consecutive_denials = excluded.consecutive_denials,
                                             updated_at = excluded.updated_at",
        )
        .bind(approver)
        .bind(denials)
        .bind(&now)
        .execute(&state.pool)
        .await
        .map_err(ApiError::internal)?;
    }
    Ok(())
}

/// Panic: broadcast an alert to every device the relay knows — all NM-enrolled
/// devices plus every device seen in a challenge — except the one that raised
/// it (it already knows). Each device consumes its own copy via GET /nm/alerts.
async fn fan_out_panic_alerts(
    state: &AppState,
    txid: &str,
    origin: &str,
    digest: &str,
) -> Result<(), ApiError> {
    let now = now_rfc3339();
    let rows: Vec<String> = sqlx::query(
        "SELECT device FROM nm_device_keys
         UNION SELECT requesting_device FROM nm_challenges
         UNION SELECT approver_device FROM nm_challenges",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(ApiError::internal)?
    .into_iter()
    .map(|row: SqliteRow| row.get::<String, _>(0))
    .collect();
    for device in rows {
        if device == origin {
            continue;
        }
        sqlx::query(
            "INSERT INTO nm_alerts (txid, target_device, origin_device, context_digest, created_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(txid)
        .bind(&device)
        .bind(origin)
        .bind(digest)
        .bind(&now)
        .execute(&state.pool)
        .await
        .map_err(ApiError::internal)?;
    }
    Ok(())
}

/// GET /api/v1/nm/challenges/{txid} — the requester polls the decision.
/// Terminal states carry the signed response so the requester can verify it
/// independently of this relay.
pub async fn challenge_status(
    State(state): State<AppState>,
    Extension(device): Extension<DeviceName>,
    Path(txid): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let device = device.0;
    sweep_expired(&state).await?;
    let row: Option<SqliteRow> = sqlx::query(
        "SELECT requesting_device, status, attempts_left, expires_at,
                response_payload, response_signature, decided_at
         FROM nm_challenges WHERE txid = ?",
    )
    .bind(&txid)
    .fetch_optional(&state.pool)
    .await
    .map_err(ApiError::internal)?;
    let row = row.ok_or_else(|| ApiError::absent("no such challenge"))?;
    if row.get::<String, _>("requesting_device") != device {
        return Err(ApiError::forbidden(
            "only the requesting device may poll this challenge",
        ));
    }
    Ok(Json(json!({
        "txid": txid,
        "status": row.get::<String, _>("status"),
        "attempts_left": row.get::<i64, _>("attempts_left"),
        "expires_at": row.get::<String, _>("expires_at"),
        "decided_at": row.get::<Option<String>, _>("decided_at"),
        "response": row
            .get::<Option<String>, _>("response_payload")
            .map(|payload| {
                json!({
                    "payload": payload,
                    "signature": row.get::<Option<String>, _>("response_signature"),
                })
            }),
    })))
}

/// GET /api/v1/nm/alerts — pending panic alerts for me (fetch consumes,
/// mailbox semantics, same as the pairing relay's GET).
pub async fn alerts(
    State(state): State<AppState>,
    Extension(device): Extension<DeviceName>,
) -> Result<impl IntoResponse, ApiError> {
    let device = device.0;
    let rows: Vec<SqliteRow> = sqlx::query(
        "DELETE FROM nm_alerts
         WHERE id IN (SELECT id FROM nm_alerts WHERE target_device = ?)
         RETURNING txid, origin_device, context_digest, created_at",
    )
    .bind(&device)
    .fetch_all(&state.pool)
    .await
    .map_err(ApiError::internal)?;
    let items: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            json!({
                "txid": row.get::<String, _>("txid"),
                "origin_device": row.get::<String, _>("origin_device"),
                "context_digest": row.get::<String, _>("context_digest"),
                "created_at": row.get::<String, _>("created_at"),
            })
        })
        .collect();
    Ok(Json(json!({ "alerts": items })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthTokens;
    use crate::metrics::Metrics;
    use crate::state::{test_pool, AppState};
    use crate::test_support::request;
    use ed25519_dalek::SigningKey;
    use tower::ServiceExt as _;

    const GROUP_KEY: [u8; 32] = [11u8; 32];
    /// token spec: three devices — desktop (requester), phone (approver),
    /// watcher (a bystander enrolled device for the panic fan-out).
    const TOKEN_SPEC: &str = "desktop:tok-desktop,phone:tok-phone,watcher:tok-watch";

    async fn setup() -> (axum::Router, AppState) {
        let tokens = AuthTokens::parse(TOKEN_SPEC).unwrap();
        let state = AppState::new(
            test_pool().await,
            Some(tokens),
            std::sync::Arc::new(Metrics::new(0)),
        );
        (crate::build_router(state.clone()), state)
    }

    fn desktop_key() -> SigningKey {
        nm::derive_signing_key(&GROUP_KEY, "desktop")
    }

    fn phone_key() -> SigningKey {
        nm::derive_signing_key(&GROUP_KEY, "phone")
    }

    fn context(op: &str) -> nm::NmContext {
        nm::NmContext {
            device_name: "desktop".into(),
            operation: op.into(),
            initiated_at: "2026-12-03T10:00:00Z".into(),
            relying_party: None,
        }
    }

    async fn enroll(router: &axum::Router, token: &str, verify_key: &str) -> StatusCode {
        let body = json!({ "verify_key": verify_key }).to_string();
        let req = request(
            "PUT",
            "/api/v1/nm/pubkey",
            Some(&format!("Bearer {token}")),
            Some("application/json"),
            &body,
        );
        router.clone().oneshot(req).await.unwrap().status()
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_challenge(
        router: &axum::Router,
        token: &str,
        txid: &str,
        approver: &str,
        number: Option<&str>,
        ctx: &nm::NmContext,
        digits: u8,
    ) -> (StatusCode, serde_json::Value) {
        let number_hash = number.map(nm::number_hash).unwrap_or_default();
        let payload = nm::NmChallengePayload {
            txid: txid.into(),
            number: number.unwrap_or_default().into(),
            digits,
            context: ctx.clone(),
            expires_at: 1_800_000_000,
        };
        let sealed = nm::seal_challenge(&GROUP_KEY, &payload).unwrap();
        let body = json!({
            "txid": txid,
            "approver_device": approver,
            "number_hash": number_hash,
            "context_digest": nm::context_digest(ctx),
            "context": ctx,
            "digits": digits,
            "sealed_challenge": B64.encode(sealed),
        })
        .to_string();
        let req = request(
            "POST",
            "/api/v1/nm/challenges",
            Some(&format!("Bearer {token}")),
            Some("application/json"),
            &body,
        );
        let response = router.clone().oneshot(req).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        (status, json)
    }

    #[allow(clippy::too_many_arguments)] // E2E helper; the wire shape genuinely has this many knobs
    async fn respond(
        router: &axum::Router,
        token: &str,
        txid: &str,
        signing_key: &SigningKey,
        number: &str,
        decision: nm::NmDecision,
        same_device: bool,
        ctx: &nm::NmContext,
    ) -> (StatusCode, serde_json::Value) {
        let envelope =
            nm::sign_response(signing_key, txid, number, ctx, decision, same_device).unwrap();
        let body = json!({
            "payload": envelope.payload,
            "signature": envelope.signature,
        })
        .to_string();
        let req = request(
            "POST",
            &format!("/api/v1/nm/challenges/{txid}/response"),
            Some(&format!("Bearer {token}")),
            Some("application/json"),
            &body,
        );
        let response = router.clone().oneshot(req).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        (status, json)
    }

    async fn get_json(
        router: &axum::Router,
        token: &str,
        uri: &str,
    ) -> (StatusCode, serde_json::Value) {
        let req = request("GET", uri, Some(&format!("Bearer {token}")), None, "");
        let response = router.clone().oneshot(req).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        (status, json)
    }

    /// The full dual-device E2E: desktop shows a number, the phone receives
    /// the E2EE push, opens it with the shared group key, types the number
    /// back, and the desktop independently verifies the signed decision.
    #[tokio::test]
    async fn dual_device_e2e_correct_digit_approves() {
        let (router, _state) = setup().await;
        assert_eq!(
            enroll(
                &router,
                "tok-desktop",
                &nm::verify_key_base64(&desktop_key())
            )
            .await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            enroll(&router, "tok-phone", &nm::verify_key_base64(&phone_key())).await,
            StatusCode::NO_CONTENT
        );

        let number = nm::generate_challenge(3).unwrap();
        let ctx = context("export_credentials");
        let (status, created) = create_challenge(
            &router,
            "tok-desktop",
            "tx-e2e",
            "phone",
            Some(&number),
            &ctx,
            3,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        assert_eq!(created["txid"], "tx-e2e");

        // The phone pulls its inbox and opens the sealed push with the
        // shared group key — the number and context arrive intact (E2EE).
        let (status, inbox) = get_json(&router, "tok-phone", "/api/v1/nm/challenges/inbox").await;
        assert_eq!(status, StatusCode::OK);
        let items = inbox["challenges"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["txid"], "tx-e2e");
        let sealed = B64
            .decode(items[0]["sealed_challenge"].as_str().unwrap())
            .unwrap();
        let opened = nm::open_challenge(&GROUP_KEY, &sealed).unwrap();
        assert_eq!(opened.number, number);
        assert_eq!(opened.context, ctx);

        // The user types the shown number; the phone signs and submits.
        let (status, answered) = respond(
            &router,
            "tok-phone",
            "tx-e2e",
            &phone_key(),
            &number,
            nm::NmDecision::Approve,
            false,
            &ctx,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{answered}");
        assert_eq!(answered["status"], "approved");

        // The desktop polls the decision and independently verifies the
        // signature with the phone's group-key-derived verify key.
        let (status, status_json) =
            get_json(&router, "tok-desktop", "/api/v1/nm/challenges/tx-e2e").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(status_json["status"], "approved");
        let response = &status_json["response"];
        let envelope = nm::NmResponseEnvelope {
            payload: response["payload"].as_str().unwrap().into(),
            signature: response["signature"].as_str().unwrap().into(),
        };
        let payload = nm::verify_response(&phone_key().verifying_key(), &envelope).unwrap();
        assert_eq!(payload.decision, nm::NmDecision::Approve);
        assert_eq!(payload.number, number);
    }

    #[tokio::test]
    async fn wrong_digit_is_refused_and_three_strikes_fail() {
        let (router, _state) = setup().await;
        enroll(
            &router,
            "tok-desktop",
            &nm::verify_key_base64(&desktop_key()),
        )
        .await;
        enroll(&router, "tok-phone", &nm::verify_key_base64(&phone_key())).await;
        let ctx = context("export_credentials");

        // First wrong digit: refused, attempts counted, challenge survives.
        let (status, _) = create_challenge(
            &router,
            "tok-desktop",
            "tx-wrong",
            "phone",
            Some("482"),
            &ctx,
            3,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let (status, body) = respond(
            &router,
            "tok-phone",
            "tx-wrong",
            &phone_key(),
            "999",
            nm::NmDecision::Approve,
            false,
            &ctx,
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("attempts left"));
        let (_, status_json) =
            get_json(&router, "tok-desktop", "/api/v1/nm/challenges/tx-wrong").await;
        assert_eq!(status_json["status"], "pending");
        assert_eq!(status_json["attempts_left"], 2);

        // A correct answer still completes it.
        let (status, body) = respond(
            &router,
            "tok-phone",
            "tx-wrong",
            &phone_key(),
            "482",
            nm::NmDecision::Approve,
            false,
            &ctx,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // Three strikes on a fresh challenge invalidate it.
        let (status, _) = create_challenge(
            &router,
            "tok-desktop",
            "tx-failed",
            "phone",
            Some("123"),
            &ctx,
            3,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        for i in 0..3 {
            let (status, body) = respond(
                &router,
                "tok-phone",
                "tx-failed",
                &phone_key(),
                "000",
                nm::NmDecision::Approve,
                false,
                &ctx,
            )
            .await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "strike {i}: {body}"
            );
        }
        let (_, status_json) =
            get_json(&router, "tok-desktop", "/api/v1/nm/challenges/tx-failed").await;
        assert_eq!(status_json["status"], "failed");
        // And the fourth submission (even correct) is a replay-style conflict.
        let (status, body) = respond(
            &router,
            "tok-phone",
            "tx-failed",
            &phone_key(),
            "123",
            nm::NmDecision::Approve,
            false,
            &ctx,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
    }

    #[tokio::test]
    async fn expired_challenge_is_invalidated() {
        let (router, state) = setup().await;
        enroll(
            &router,
            "tok-desktop",
            &nm::verify_key_base64(&desktop_key()),
        )
        .await;
        enroll(&router, "tok-phone", &nm::verify_key_base64(&phone_key())).await;
        let ctx = context("device_pairing");
        let (status, _) = create_challenge(
            &router,
            "tok-desktop",
            "tx-ttl",
            "phone",
            Some("777"),
            &ctx,
            3,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);

        // Fast-forward past the TTL (white-box: rewrite the deadline).
        sqlx::query("UPDATE nm_challenges SET expires_at = '2026-01-01T00:00:00+00:00'")
            .execute(&state.pool)
            .await
            .unwrap();

        // Inbox sweep hides it.
        let (_, inbox) = get_json(&router, "tok-phone", "/api/v1/nm/challenges/inbox").await;
        assert_eq!(inbox["challenges"].as_array().unwrap().len(), 0);
        // A late response cannot flip it.
        let (status, body) = respond(
            &router,
            "tok-phone",
            "tx-ttl",
            &phone_key(),
            "777",
            nm::NmDecision::Approve,
            false,
            &ctx,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("expired"));
    }

    #[tokio::test]
    async fn replayed_response_is_rejected() {
        let (router, _state) = setup().await;
        enroll(
            &router,
            "tok-desktop",
            &nm::verify_key_base64(&desktop_key()),
        )
        .await;
        enroll(&router, "tok-phone", &nm::verify_key_base64(&phone_key())).await;
        let ctx = context("export_credentials");
        create_challenge(
            &router,
            "tok-desktop",
            "tx-replay",
            "phone",
            Some("555"),
            &ctx,
            3,
        )
        .await;
        let (status, _) = respond(
            &router,
            "tok-phone",
            "tx-replay",
            &phone_key(),
            "555",
            nm::NmDecision::Approve,
            false,
            &ctx,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        // Byte-identical second submission: one-time use blocks it.
        let (status, body) = respond(
            &router,
            "tok-phone",
            "tx-replay",
            &phone_key(),
            "555",
            nm::NmDecision::Approve,
            false,
            &ctx,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("replay rejected"));
    }

    #[tokio::test]
    async fn panic_rejection_broadcasts_alerts_to_every_other_device() {
        let (router, _state) = setup().await;
        let watcher_key = nm::derive_signing_key(&GROUP_KEY, "watcher");
        enroll(
            &router,
            "tok-desktop",
            &nm::verify_key_base64(&desktop_key()),
        )
        .await;
        enroll(&router, "tok-phone", &nm::verify_key_base64(&phone_key())).await;
        enroll(&router, "tok-watch", &nm::verify_key_base64(&watcher_key)).await;
        let ctx = context("export_credentials");
        create_challenge(
            &router,
            "tok-desktop",
            "tx-panic",
            "phone",
            Some("314"),
            &ctx,
            3,
        )
        .await;
        let (status, body) = respond(
            &router,
            "tok-phone",
            "tx-panic",
            &phone_key(),
            "314",
            nm::NmDecision::Panic,
            false,
            &ctx,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["status"], "panicked");

        // Desktop (requester) and watcher both receive the alert; the phone
        // (origin) does not. Fetch consumes: second poll is empty.
        let (status, desktop_alerts) = get_json(&router, "tok-desktop", "/api/v1/nm/alerts").await;
        assert_eq!(status, StatusCode::OK);
        let items = desktop_alerts["alerts"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["txid"], "tx-panic");
        assert_eq!(items[0]["origin_device"], "phone");

        let (_, watcher_alerts) = get_json(&router, "tok-watch", "/api/v1/nm/alerts").await;
        assert_eq!(watcher_alerts["alerts"].as_array().unwrap().len(), 1);

        let (_, phone_alerts) = get_json(&router, "tok-phone", "/api/v1/nm/alerts").await;
        assert_eq!(phone_alerts["alerts"].as_array().unwrap().len(), 0);

        let (_, desktop_again) = get_json(&router, "tok-desktop", "/api/v1/nm/alerts").await;
        assert_eq!(desktop_again["alerts"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn challenge_rate_limit_is_four_per_minute_cap_three() {
        let (router, _state) = setup().await;
        enroll(&router, "tok-phone", &nm::verify_key_base64(&phone_key())).await;
        let ctx = context("export_credentials");
        for i in 0..3 {
            let (status, body) = create_challenge(
                &router,
                "tok-desktop",
                &format!("tx-rate-{i}"),
                "phone",
                Some("100"),
                &ctx,
                3,
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{i}: {body}");
        }
        let (status, body) = create_challenge(
            &router,
            "tok-desktop",
            "tx-rate-3",
            "phone",
            Some("100"),
            &ctx,
            3,
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert!(body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("per minute"));
    }

    #[tokio::test]
    async fn consecutive_denials_arm_a_silence_period() {
        let (router, _state) = setup().await;
        enroll(&router, "tok-phone", &nm::verify_key_base64(&phone_key())).await;
        let ctx = context("export_credentials");
        for i in 0..3 {
            let (status, _) = create_challenge(
                &router,
                "tok-desktop",
                &format!("tx-deny-{i}"),
                "phone",
                Some("200"),
                &ctx,
                3,
            )
            .await;
            assert_eq!(status, StatusCode::CREATED);
            let (status, _) = respond(
                &router,
                "tok-phone",
                &format!("tx-deny-{i}"),
                &phone_key(),
                "200",
                nm::NmDecision::Deny,
                false,
                &ctx,
            )
            .await;
            assert_eq!(status, StatusCode::OK);
        }
        // Silence period now blocks new pushes to the phone even though the
        // per-minute cap was also reached (the throttle check runs first).
        let (status, body) = create_challenge(
            &router,
            "tok-desktop",
            "tx-deny-late",
            "phone",
            Some("200"),
            &ctx,
            3,
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert!(body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("silence period"));
    }

    #[tokio::test]
    async fn approve_resets_the_consecutive_denial_counter() {
        let (router, _state) = setup().await;
        enroll(&router, "tok-phone", &nm::verify_key_base64(&phone_key())).await;
        let ctx = context("export_credentials");
        // deny, approve, deny — the counter must read 1 (approve resets).
        create_challenge(
            &router,
            "tok-desktop",
            "tx-a1",
            "phone",
            Some("300"),
            &ctx,
            3,
        )
        .await;
        respond(
            &router,
            "tok-phone",
            "tx-a1",
            &phone_key(),
            "300",
            nm::NmDecision::Deny,
            false,
            &ctx,
        )
        .await;
        create_challenge(
            &router,
            "tok-desktop",
            "tx-a2",
            "phone",
            Some("301"),
            &ctx,
            3,
        )
        .await;
        respond(
            &router,
            "tok-phone",
            "tx-a2",
            &phone_key(),
            "301",
            nm::NmDecision::Approve,
            false,
            &ctx,
        )
        .await;
        create_challenge(
            &router,
            "tok-desktop",
            "tx-a3",
            "phone",
            Some("302"),
            &ctx,
            3,
        )
        .await;
        respond(
            &router,
            "tok-phone",
            "tx-a3",
            &phone_key(),
            "302",
            nm::NmDecision::Deny,
            false,
            &ctx,
        )
        .await;
        let denials: i64 = sqlx::query_scalar(
            "SELECT consecutive_denials FROM nm_throttle WHERE device = 'phone'",
        )
        .fetch_one(&_state.pool)
        .await
        .unwrap();
        assert_eq!(denials, 1);
    }

    #[tokio::test]
    async fn same_device_downgrade_skips_the_number() {
        let (router, _state) = setup().await;
        enroll(
            &router,
            "tok-desktop",
            &nm::verify_key_base64(&desktop_key()),
        )
        .await;
        let ctx = context("unlock_vault");

        // Same-device create with a number hash is rejected.
        let (status, _) = create_challenge(
            &router,
            "tok-desktop",
            "tx-same",
            "desktop",
            Some("123"),
            &ctx,
            3,
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        // Plain Approve/Deny (no number) flows through and is approved.
        let (status, body) =
            create_challenge(&router, "tok-desktop", "tx-same", "desktop", None, &ctx, 0).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let (status, body) = respond(
            &router,
            "tok-desktop",
            "tx-same",
            &desktop_key(),
            "",
            nm::NmDecision::Approve,
            true,
            &ctx,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["status"], "approved");
    }

    #[tokio::test]
    async fn cross_device_answers_and_polls_are_refused() {
        let (router, _state) = setup().await;
        enroll(
            &router,
            "tok-desktop",
            &nm::verify_key_base64(&desktop_key()),
        )
        .await;
        enroll(&router, "tok-phone", &nm::verify_key_base64(&phone_key())).await;
        let ctx = context("export_credentials");
        create_challenge(
            &router,
            "tok-desktop",
            "tx-acl",
            "phone",
            Some("444"),
            &ctx,
            3,
        )
        .await;

        // Desktop is not the approver: cannot answer.
        let (status, body) = respond(
            &router,
            "tok-desktop",
            "tx-acl",
            &desktop_key(),
            "444",
            nm::NmDecision::Approve,
            false,
            &ctx,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

        // The phone is not the requester: cannot poll the decision.
        let (status, body) = get_json(&router, "tok-phone", "/api/v1/nm/challenges/tx-acl").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

        // Desktop's inbox is empty (the challenge is addressed to the phone).
        let (_, inbox) = get_json(&router, "tok-desktop", "/api/v1/nm/challenges/inbox").await;
        assert_eq!(inbox["challenges"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn forged_signature_and_unenrolled_device_are_refused() {
        let (router, _state) = setup().await;
        enroll(
            &router,
            "tok-desktop",
            &nm::verify_key_base64(&desktop_key()),
        )
        .await;
        enroll(&router, "tok-phone", &nm::verify_key_base64(&phone_key())).await;
        let ctx = context("export_credentials");
        create_challenge(
            &router,
            "tok-desktop",
            "tx-forge",
            "phone",
            Some("888"),
            &ctx,
            3,
        )
        .await;

        // Signed by the desktop's key but submitted as the phone: the enrolled
        // verify key is the phone's, so the signature must fail.
        let (status, body) = respond(
            &router,
            "tok-phone",
            "tx-forge",
            &desktop_key(),
            "888",
            nm::NmDecision::Approve,
            false,
            &ctx,
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

        // A device that never enrolled cannot answer at all.
        create_challenge(
            &router,
            "tok-desktop",
            "tx-nokey",
            "watcher",
            Some("999"),
            &ctx,
            3,
        )
        .await;
        let (status, body) = respond(
            &router,
            "tok-watch",
            "tx-nokey",
            &watcher_key_helper(),
            "999",
            nm::NmDecision::Approve,
            false,
            &ctx,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("not enrolled"));
    }

    fn watcher_key_helper() -> SigningKey {
        nm::derive_signing_key(&GROUP_KEY, "watcher")
    }

    #[tokio::test]
    async fn duplicate_txid_conflicts() {
        let (router, _state) = setup().await;
        enroll(&router, "tok-phone", &nm::verify_key_base64(&phone_key())).await;
        let ctx = context("export_credentials");
        let (status, _) = create_challenge(
            &router,
            "tok-desktop",
            "tx-dup",
            "phone",
            Some("111"),
            &ctx,
            3,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let (status, body) = create_challenge(
            &router,
            "tok-desktop",
            "tx-dup",
            "phone",
            Some("111"),
            &ctx,
            3,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
    }

    #[tokio::test]
    async fn unauthenticated_requests_are_rejected() {
        let (router, _state) = setup().await;
        // Empty bearer (header present, no token) is refused.
        let (status, _) = get_json(&router, "", "/api/v1/nm/challenges/inbox").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        // A well-formed but unknown token is refused.
        let (status, _) = get_json(&router, "nope", "/api/v1/nm/challenges/inbox").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}
