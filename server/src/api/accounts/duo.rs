//! MT-RT-001e (DR-10): Duo Security 2FA — the second factor an external Duo
//! tenant vouches for, over the Duo Auth API v2.
//!
//! ## What this surface is
//!
//! Enrollment maps the account to a Duo `username` (default: the account
//! email) and stores just that mapping. The login challenge redeems the
//! single-use MFA ticket and asks Duo for a verdict:
//!
//! - With `code` present: `factor=passcode` — the code from the user's Duo
//!   app, answered synchronously (`allow` / `deny`). This is the primary
//!   flow this ticket delivers end to end.
//! - Without `code`: `factor=push` — Duo push is inherently asynchronous;
//!   the client starts it (`async=1`) and this server performs exactly one
//!   bounded status poll (a short wait, then one `/auth/v2/auth_status`
//!   call). A still-outstanding push is a **refusal with a clear reason**:
//!   production push UX needs real client-side polling (or SSE) — this
//!   ticket deliberately does not fake a synchronous push.
//!
//! ## Endpoints (under `/api/v1/accounts/{account_id}/2fa`, account bearer)
//!
//! - `POST /duo/enroll` — `{ username? }` (default: account email). Refuses
//!   when Duo is unconfigured (503 `two_factor_unavailable`) or when any
//!   second factor is already live (409). Stores the username mapping; the
//!   Duo secret key never leaves the client inside `crate::duo`.
//! - `GET /duo` — `{ enabled: bool }`.
//! - `POST /duo/challenge` — anonymous; `{ mfa_ticket, code? }` → session.
//!   Unknown/expired/reused ticket ⇒ the identical uniform 401; `deny` ⇒
//!   401; upstream error / timeout / push-still-waiting ⇒ 503 with a clear
//!   reason, never a fallback.
//!
//! ## Trust boundary
//!
//! Same as the other DR-10 factors: account-authentication metadata only —
//! the stored row carries the Duo username and nothing else; no vault
//! content, no key envelope, and the Duo secret key is never logged, stored,
//! or sent (only its HMAC-SHA512 travels).

use super::totp::{
    issue_account_session, second_factor_enabled, server_now, MfaChallengeResponse, SecondFactor,
};
use super::*;
use crate::auth::AccountId;
use crate::db::repo::{MfaTicketsRepository, SecondFactorRepository, KIND_DUO};
use crate::duo::DuoVerdict;
use serde::{Deserialize, Serialize};

// ---- Wire shapes ----

/// `POST .../2fa/duo/enroll` request body: the Duo username mapping, default
/// the account email.
#[derive(Debug, Deserialize)]
pub struct DuoEnrollRequest {
    pub username: Option<String>,
}

/// `POST .../2fa/duo/enroll` response. The factor is live from here.
#[derive(Debug, Serialize)]
pub struct DuoEnrollResponse {
    pub enabled: bool,
    pub username: String,
}

/// `GET .../2fa/duo` — status only.
#[derive(Debug, Serialize)]
pub struct DuoStatusResponse {
    pub enabled: bool,
}

/// `POST .../2fa/duo/challenge` — anonymous second-factor completion.
/// `code` present ⇒ `factor=passcode` (synchronous); absent ⇒ `factor=push`
/// (one bounded status poll, see the module docs).
#[derive(Debug, Deserialize)]
pub struct DuoChallengeRequest {
    pub mfa_ticket: String,
    pub code: Option<String>,
}

// ---- Shared integration points ----

/// The account's Duo factor row, if any.
pub(super) async fn duo_factor_row(
    state: &AppState,
    account_id: &str,
) -> Result<Option<crate::db::repo::SecondFactorRow>, ApiError> {
    SecondFactorRepository::get(&state.db, account_id, KIND_DUO)
        .await
        .map_err(ApiError::internal)
}

/// The account's enabled Duo factor (the status endpoints' view).
pub(super) async fn duo_factor_enabled(
    state: &AppState,
    account_id: &str,
) -> Result<bool, ApiError> {
    Ok(duo_factor_row(state, account_id)
        .await?
        .and_then(|row| row.enabled_at)
        .is_some())
}

/// Maps a Duo verdict to the response discipline: `allow` passes, `deny` is
/// a uniform 401, and a still-waiting push is a refusal with a clear reason
/// (never a silent fallback).
fn require_allow(verdict: DuoVerdict) -> Result<(), ApiError> {
    match verdict {
        DuoVerdict::Allow => Ok(()),
        DuoVerdict::Deny => Err(ApiError::unauthorized()),
        DuoVerdict::Waiting => Err(ApiError::second_factor_validator_unavailable(
            "duo push did not complete within the bounded status poll; \
             production push authentication requires client-side polling",
        )),
    }
}

// ---- Handlers ----

/// POST /api/v1/accounts/:account_id/2fa/duo/enroll
/// Stores the Duo username mapping (default: the account email) as the
/// enabled factor. Refuses — fail closed — when Duo is unconfigured or when
/// any second factor is already live.
pub async fn duo_enroll(
    State(state): State<AppState>,
    Extension(AccountId(account_id)): Extension<AccountId>,
    Json(req): Json<DuoEnrollRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if state.duo.is_none() {
        return Err(ApiError::second_factor_validator_unavailable(
            "duo is not configured on this server (PERSONA_DUO_IKEY/SKEY/HOST)",
        ));
    }

    // The account must exist (a session/SRP token implies it, but check anyway).
    let username: Option<String> = state
        .db
        .query_scalar("SELECT username FROM accounts WHERE id = ?")
        .bind(&account_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let account_username = username.ok_or_else(ApiError::not_found)?;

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

    let username = req
        .username
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .unwrap_or(&account_username)
        .to_string();

    let now = server_now(&state)?.to_rfc3339();
    SecondFactorRepository::replace_enabled(&state.db, &account_id, KIND_DUO, &username, &now)
        .await
        .map_err(ApiError::internal)?;

    tracing::info!(account = %account_id, "Duo Security 2FA enabled");
    Ok(Json(DuoEnrollResponse {
        enabled: true,
        username,
    }))
}

/// GET /api/v1/accounts/:account_id/2fa/duo
/// Status only — the username mapping is the account's own enrollment data.
pub async fn duo_status(
    State(state): State<AppState>,
    Extension(AccountId(account_id)): Extension<AccountId>,
) -> Result<impl IntoResponse, ApiError> {
    let enabled = duo_factor_enabled(&state, &account_id).await?;
    Ok(Json(DuoStatusResponse { enabled }))
}

/// POST /api/v1/accounts/:account_id/2fa/duo/challenge
/// Anonymous second-factor completion. Redeems the single-use MFA ticket
/// (unknown/expired/reused → the identical uniform 401), then asks Duo:
/// `code` present ⇒ synchronous passcode; absent ⇒ push with one bounded
/// status poll. `allow` issues the session; `deny` is the same 401; an
/// upstream error or a still-waiting push is a 503 with a clear reason —
/// never a fallback.
pub async fn duo_challenge(
    State(state): State<AppState>,
    Path(account_id): Path<String>,
    Json(req): Json<DuoChallengeRequest>,
) -> Result<impl IntoResponse, ApiError> {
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
        Some(SecondFactor::Duo)
    ) {
        return Err(ApiError::unauthorized());
    }
    let row = duo_factor_row(&state, &account_id)
        .await?
        .filter(|r| r.enabled_at.is_some())
        .ok_or_else(ApiError::unauthorized)?;

    let duo = state.duo.as_ref().ok_or_else(|| {
        ApiError::second_factor_validator_unavailable(
            "duo is not configured on this server (PERSONA_DUO_IKEY/SKEY/HOST)",
        )
    })?;

    // `code` selects the flow: present ⇒ synchronous passcode; absent ⇒
    // push with the single bounded status poll documented in the module
    // header (production push needs client-side polling; never faked here).
    let verdict = match req.code.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
        Some(code) => duo
            .auth_passcode(&row.factor_id, code, now)
            .await
            .map_err(ApiError::second_factor_validator_unavailable)?,
        None => duo
            .auth_push_bounded(&row.factor_id, now)
            .await
            .map_err(ApiError::second_factor_validator_unavailable)?,
    };
    require_allow(verdict)?;

    let (token, expires_in_secs) = issue_account_session(&state, &account_id, "srp", now).await?;
    tracing::info!(account = %account_id, "account Duo 2FA login OK");
    Ok(Json(MfaChallengeResponse {
        token,
        expires_in_secs,
    }))
}
