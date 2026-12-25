//! MT-RT-001e (DR-10): YubiKey OTP 2FA — the second factor a hardware key
//! types, validated against a YubiCloud-compatible service.
//!
//! ## What this surface is
//!
//! A YubiKey OTP is 44 modhex characters: a 12-character **public ID** (the
//! key's identity, not a secret) plus a 32-character one-time password.
//! Enrollment submits one live OTP, validates it against the configured
//! validator (`crate::yubikey`, signed when an API key pair exists), and
//! stores only the public ID. The login challenge redeems the single-use MFA
//! ticket, requires the presented OTP's public-ID prefix to match the
//! enrolled one, validates the OTP, and issues the session the SRP round
//! withheld.
//!
//! ## Endpoints (under `/api/v1/accounts/{account_id}/2fa`, account bearer)
//!
//! - `POST /yubikey/enroll` — `{ otp }`. Refuses when the factor is
//!   unconfigured (503 `two_factor_unavailable`), when the OTP is malformed
//!   (422), when any second factor is already live (409), when the validator
//!   rejects the OTP (401) or cannot answer (503). Stores the 12-char public
//!   ID; the full OTP is never stored, returned, or logged.
//! - `GET /yubikey` — `{ enabled: bool }`.
//! - `POST /yubikey/challenge` — anonymous; `{ mfa_ticket, otp }` → session.
//!   Wrong OTP / mismatched public ID / unknown, expired or reused ticket ⇒
//!   the identical uniform 401; a validator outage ⇒ 503, never a fallback.
//!
//! ## Trust boundary
//!
//! Same as the other DR-10 factors: account-authentication metadata only —
//! the stored row carries the public ID and nothing else; no vault content,
//! no key envelope, no API secret.

use super::totp::{
    issue_account_session, second_factor_enabled, server_now, MfaChallengeResponse, SecondFactor,
};
use super::*;
use crate::auth::AccountId;
use crate::db::repo::{MfaTicketsRepository, SecondFactorRepository, KIND_YUBIKEY};
use crate::yubikey::{is_valid_otp, split_otp, YubikeyVerdict};
use serde::{Deserialize, Serialize};

// ---- Wire shapes ----

/// `POST .../2fa/yubikey/enroll` request body: one live YubiKey OTP.
#[derive(Debug, Deserialize)]
pub struct YubikeyEnrollRequest {
    pub otp: String,
}

/// `POST .../2fa/yubikey/enroll` response. The factor is live from here; the
/// public ID identifies *which* key was enrolled (it is not a secret).
#[derive(Debug, Serialize)]
pub struct YubikeyEnrollResponse {
    pub enabled: bool,
    pub public_id: String,
}

/// `GET .../2fa/yubikey` — status only.
#[derive(Debug, Serialize)]
pub struct YubikeyStatusResponse {
    pub enabled: bool,
}

/// `POST .../2fa/yubikey/challenge` — anonymous second-factor completion.
#[derive(Debug, Deserialize)]
pub struct YubikeyChallengeRequest {
    pub mfa_ticket: String,
    pub otp: String,
}

/// Validates the OTP's shape before any network call: exactly 44 modhex
/// characters. Malformed input is a request error (422); every authentication
/// failure below it stays a uniform 401.
fn validate_otp_field(raw: &str) -> Result<String, ApiError> {
    let otp = raw.trim();
    if !is_valid_otp(otp) {
        return Err(ApiError::validation(
            "invalid otp",
            vec![ErrorItem::batch(
                "otp",
                "must be a 44-character modhex YubiKey OTP",
            )],
        ));
    }
    Ok(otp.to_string())
}

// ---- Shared integration points ----

/// The account's enabled YubiKey factor row, if any.
pub(super) async fn yubikey_factor_row(
    state: &AppState,
    account_id: &str,
) -> Result<Option<crate::db::repo::SecondFactorRow>, ApiError> {
    SecondFactorRepository::get(&state.db, account_id, KIND_YUBIKEY)
        .await
        .map_err(ApiError::internal)
}

/// The account's enabled YubiKey factor (the status endpoints' view).
pub(super) async fn yubikey_factor_enabled(
    state: &AppState,
    account_id: &str,
) -> Result<bool, ApiError> {
    Ok(yubikey_factor_row(state, account_id)
        .await?
        .and_then(|row| row.enabled_at)
        .is_some())
}

// ---- Handlers ----

/// POST /api/v1/accounts/:account_id/2fa/yubikey/enroll
/// Validates one live OTP against the configured YubiCloud-compatible
/// service and stores the 12-character public ID as the enabled factor.
/// Refuses — fail closed — when the factor is unconfigured, when the OTP is
/// malformed, when any second factor is already live, or when the validator
/// cannot vouch for the OTP.
pub async fn yubikey_enroll(
    State(state): State<AppState>,
    Extension(AccountId(account_id)): Extension<AccountId>,
    Json(req): Json<YubikeyEnrollRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let validator = state.yubikey.as_ref().ok_or_else(|| {
        ApiError::second_factor_validator_unavailable(
            "yubikey validation is not configured on this server",
        )
    })?;
    let otp = validate_otp_field(&req.otp)?;

    // The account must exist (a session/SRP token implies it, but check anyway).
    let exists: Option<String> = state
        .db
        .query_scalar("SELECT id FROM accounts WHERE id = ?")
        .bind(&account_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    if exists.is_none() {
        return Err(ApiError::not_found());
    }

    // One factor per account: refuse to add a second one. Enabled factors
    // only — a pending TOTP/email enrollment is left to its own flow.
    if !super::totp::enabled_factors(&state, &account_id)
        .await?
        .is_empty()
    {
        return Err(ApiError::conflict(
            "another second factor is already enabled; disable it first",
        ));
    }

    // The OTP is validated live against the validator; only a definitive OK
    // enrolls the key. A transport failure is a 503, a rejection a 401 —
    // never a local acceptance.
    let nonce = crate::yubikey::validation_nonce();
    match validator.verify(&otp, &nonce).await {
        Ok(YubikeyVerdict::Ok) => {}
        Ok(YubikeyVerdict::Rejected) => return Err(ApiError::unauthorized()),
        Err(e) => return Err(ApiError::second_factor_validator_unavailable(e)),
    }

    let (public_id, _otp_body) = split_otp(&otp);
    let now = server_now(&state)?.to_rfc3339();
    SecondFactorRepository::replace_enabled(&state.db, &account_id, KIND_YUBIKEY, public_id, &now)
        .await
        .map_err(ApiError::internal)?;

    tracing::info!(account = %account_id, "YubiKey OTP 2FA enabled");
    Ok(Json(YubikeyEnrollResponse {
        enabled: true,
        public_id: public_id.to_string(),
    }))
}

/// GET /api/v1/accounts/:account_id/2fa/yubikey
/// Status only — the full OTP was never stored and never read back.
pub async fn yubikey_status(
    State(state): State<AppState>,
    Extension(AccountId(account_id)): Extension<AccountId>,
) -> Result<impl IntoResponse, ApiError> {
    let enabled = yubikey_factor_enabled(&state, &account_id).await?;
    Ok(Json(YubikeyStatusResponse { enabled }))
}

/// POST /api/v1/accounts/:account_id/2fa/yubikey/challenge
/// Anonymous second-factor completion. Redeems the single-use MFA ticket
/// (unknown/expired/reused → the identical uniform 401), requires the
/// presented OTP's public-ID prefix to match the enrolled factor, validates
/// the OTP against the validator (rejected → the same 401; unreachable →
/// 503, never a fallback), then issues the account session.
pub async fn yubikey_challenge(
    State(state): State<AppState>,
    Path(account_id): Path<String>,
    Json(req): Json<YubikeyChallengeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let otp = validate_otp_field(&req.otp)?;
    let now = server_now(&state)?;
    let now_str = now.to_rfc3339();

    // The ticket is bound to one account; a path/ticket mismatch is a uniform
    // 401, no existence oracle (same discipline as the other challenges).
    let ticket_hash = persona_core::auth::oidc::hash_secret(req.mfa_ticket.trim());
    let ticket_account_id = MfaTicketsRepository::redeem(&state.db, &ticket_hash, &now_str)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(ApiError::unauthorized)?;
    if ticket_account_id != account_id {
        return Err(ApiError::unauthorized());
    }

    // A locked account must not obtain a fresh session through the second
    // factor any more than through SRP verify.
    let account_status: Option<String> = state
        .db
        .query_scalar("SELECT status FROM accounts WHERE id = ?")
        .bind(&account_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?
        .flatten();
    if account_status.as_deref() != Some("active") {
        return Err(ApiError::rejection(
            axum::http::StatusCode::LOCKED,
            "account is locked or inactive",
        ));
    }

    // The factor must be live and must be *the* account's factor: a pending
    // enrollment row is not a login factor, and operator damage (multiple
    // live factors) fails closed inside `second_factor_enabled`.
    if !matches!(
        second_factor_enabled(&state, &account_id).await?,
        Some(SecondFactor::YubiKey)
    ) {
        return Err(ApiError::unauthorized());
    }
    let row = yubikey_factor_row(&state, &account_id)
        .await?
        .filter(|r| r.enabled_at.is_some())
        .ok_or_else(ApiError::unauthorized)?;

    // The public-ID prefix pins the presented OTP to the enrolled key before
    // any network call: a different key's OTP is refused offline.
    let (public_id, _otp_body) = split_otp(&otp);
    if public_id != row.factor_id {
        return Err(ApiError::unauthorized());
    }

    let validator = state.yubikey.as_ref().ok_or_else(|| {
        ApiError::second_factor_validator_unavailable(
            "yubikey validation is not configured on this server",
        )
    })?;
    let nonce = crate::yubikey::validation_nonce();
    match validator.verify(&otp, &nonce).await {
        Ok(YubikeyVerdict::Ok) => {}
        Ok(YubikeyVerdict::Rejected) => return Err(ApiError::unauthorized()),
        Err(e) => return Err(ApiError::second_factor_validator_unavailable(e)),
    }

    let (token, expires_in_secs) = issue_account_session(&state, &account_id, "srp", now).await?;
    tracing::info!(account = %account_id, "account YubiKey OTP 2FA login OK");
    Ok(Json(MfaChallengeResponse {
        token,
        expires_in_secs,
    }))
}
