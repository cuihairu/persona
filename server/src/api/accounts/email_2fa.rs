//! MT-RT-001d (DR-10): email-code 2FA — the second factor the account's mailbox
//! carries, on top of the same SRP login the TOTP factor completes.
//!
//! ## What this surface is
//!
//! A one-time code minted by the server and mailed to the account's verified
//! email (`accounts.username`), typed in at login. The SRP handshake is
//! unchanged: it passes, the session is withheld and an MFA ticket is issued —
//! exactly as with TOTP — but the code is **mailed in that very round**, because
//! the user cannot know it otherwise.
//!
//! ## Endpoints (under `/api/v1/accounts/{account_id}/2fa`, account bearer)
//!
//! - `POST /email/enroll` — refuse when SMTP is unconfigured (503,
//!   `two_factor_unavailable`), when the account has no email address, or when a
//!   second factor is already enabled (409). Mints a 6-digit code, stores only
//!   its Argon2id hash, mails it, returns `{ sent: true }`. The plaintext is
//!   never stored and never returned.
//! - `POST /email/verify` — `{ code }`: a live code flips the row to enabled.
//!   Wrong code → uniform 401; too many wrong codes → the code is burned.
//! - `GET /email` — `{ enabled: bool }`.
//! - `POST /email/challenge` — anonymous; `{ mfa_ticket, code }` → session.
//!
//! ## Code storage and the attempt cap (why Argon2id)
//!
//! A 6-digit code is a 10^6 space, so **online** brute force is answered by the
//! attempt cap (`MAX_EMAIL_OTP_ATTEMPTS` = 5, then the code is burned and a new
//! one must be requested), the 5-minute TTL and one-shot consumption. At rest the
//! stored form is an **Argon2id PHC string** (the same hasher recovery codes
//! use): it carries its own per-row random salt and its own cost parameters, so
//! no separate salt column and no ambiguity, and a leaked table costs real work
//! to brute force offline. A fast SHA-256 would be the wrong choice here for
//! exactly that reason — the defence-in-depth layer is deliberately not a fast
//! one. The plaintext only ever exists inside the outbound mail body.
//!
//! ## Login integration
//!
//! `account_srp_verify` mints and mails the code, then issues the MFA ticket;
//! the challenge redeems the ticket *and* the code, and issues the session. If
//! the dispatch cannot happen (SMTP went away, or the account has no email) the
//! login is refused with `two_factor_unavailable` rather than issuing a ticket
//! nobody can redeem. Fail closed throughout: an enabled factor is never
//! silently downgraded to password-only.
//!
//! ## Trust boundary
//!
//! Same as TOTP's, and stated the same way: account-authentication metadata
//! only — no vault content, no key envelope, no material the client would not
//! already have presented. The code is not a credential the client holds
//! beforehand; it is a single-use assertion to the mailbox's owner.

use super::totp::{
    issue_account_session, server_now, validate_code_field, MfaChallengeResponse, SecondFactor,
};
use super::*;
use crate::auth::AccountId;
use crate::db::repo::{EmailOtpRepository, MfaTicketsRepository, MAX_EMAIL_OTP_ATTEMPTS};
use crate::mail::{dispatch_account_mail, email_code_body, email_code_subject, smtp_configured};
use persona_core::crypto::hashing::PasswordHasher;
use serde::{Deserialize, Serialize};

/// The code's shape, shared by the request validation and the generator.
pub(super) const EMAIL_CODE_DIGITS: usize = 6;
/// Code lifetime: the mail is read within minutes or not at all.
pub(super) const EMAIL_CODE_TTL_MINUTES: u64 = 5;

// ---- Wire shapes ----

/// `POST .../2fa/email/enroll` — the code is not returned; it is in the mailbox.
#[derive(Debug, Serialize)]
pub struct EmailEnrollResponse {
    pub sent: bool,
}

/// `POST .../2fa/email/verify` — confirm a pending enrollment with the code.
#[derive(Debug, Serialize)]
pub struct EmailEnabledResponse {
    pub enabled: bool,
}

/// `GET .../2fa/email` — status only.
#[derive(Debug, Serialize)]
pub struct EmailStatusResponse {
    pub enabled: bool,
}

/// `POST .../2fa/email/verify` request body.
#[derive(Debug, Deserialize)]
pub struct EmailCodeRequest {
    pub code: String,
}

/// `POST .../2fa/email/challenge` — anonymous second-factor completion.
#[derive(Debug, Deserialize)]
pub struct EmailChallengeRequest {
    pub mfa_ticket: String,
    pub code: String,
}

// ---- Code minting + hashing ----

/// An unbiased `EMAIL_CODE_DIGITS`-digit code, rejection-sampled so every code is
/// exactly uniform over the 10^6 space (a raw `% 10` over a byte would skew the
/// last digit).
fn generate_code() -> String {
    let mut code = String::with_capacity(EMAIL_CODE_DIGITS);
    while code.len() < EMAIL_CODE_DIGITS {
        let byte = rand::random::<u8>();
        // 256 % 10 == 6: redraw the six highest bytes so each digit is uniform.
        if byte < 250 {
            code.push((b'0' + byte % 10) as char);
        }
    }
    code
}

/// Argon2id PHC of the code (salt and cost parameters embedded in the string).
fn hash_code(code: &str) -> Result<String, ApiError> {
    PasswordHasher::new()
        .hash_password(code)
        .map_err(|e| ApiError::internal(format!("email code hashing failed: {e}")))
}

/// Constant-time-ish verification: Argon2's own verifier compares the digest in
/// constant time, so nothing extra is needed here (and the PHC's random salt
/// means two equal codes never hash equal).
fn code_matches(code_hash: &str, presented: &str) -> Result<bool, ApiError> {
    PasswordHasher::new()
        .verify_password(presented, code_hash)
        .map_err(|e| ApiError::internal(format!("email code verify failed: {e}")))
}

// ---- Shared integration points ----

/// The account's enabled email factor (the login path reads
/// [`super::totp::second_factor_enabled`], which prefers TOTP; this is the
/// email-only view the status handlers use).
pub(super) async fn email_factor_enabled(
    state: &AppState,
    account_id: &str,
) -> Result<bool, ApiError> {
    Ok(EmailOtpRepository::get(&state.db, account_id)
        .await
        .map_err(ApiError::internal)?
        .and_then(|row| row.enabled_at)
        .is_some())
}

/// Whether the account already has **any** second factor live — the mutual
/// exclusion the enroll/verify endpoints enforce across all four kinds
/// (TOTP, email, YubiKey, Duo). Only *enabled* factors count: a pending TOTP
/// enrollment is left to its own flow, and it cannot be disabled before
/// confirming, so blocking on it would strand the account forever.
/// (Should a second live factor ever land beside one — operator damage — the
/// login path fails closed rather than preferring either.)
async fn any_second_factor_enabled(state: &AppState, account_id: &str) -> Result<bool, ApiError> {
    Ok(!super::totp::enabled_factors(state, account_id)
        .await?
        .is_empty())
}

/// Mints a fresh login code for `account_id`, stores its hash and mails it.
/// Returns `true` when a send was actually dispatched.
///
/// Used by `account_srp_verify` for the email factor: the code exists nowhere
/// else, so it is minted in the same round as the MFA ticket. A dispatch that
/// cannot happen burns the freshly stored row — a code nobody received must not
/// stay redeemable — and the caller fails the login closed.
pub(super) async fn issue_email_login_code(
    state: &AppState,
    account_id: &str,
) -> Result<bool, ApiError> {
    let now = server_now(state)?;
    let now_str = now.to_rfc3339();
    let code = generate_code();
    let code_hash = hash_code(&code)?;
    let id = Uuid::new_v4().to_string();
    let expires_at = (now + chrono::Duration::minutes(EMAIL_CODE_TTL_MINUTES as i64)).to_rfc3339();

    // Supersede any previous live code (login or enrollment): one code at a
    // time, so an older leaked mail cannot be stacked with a newer one.
    EmailOtpRepository::insert_code(
        &state.db,
        &id,
        account_id,
        &code_hash,
        &expires_at,
        &now_str,
    )
    .await
    .map_err(ApiError::internal)?;

    let dispatched = dispatch_account_mail(
        state,
        account_id,
        email_code_subject(),
        email_code_body(&code, EMAIL_CODE_TTL_MINUTES),
    )
    .await;
    if !dispatched {
        EmailOtpRepository::burn_live_codes(&state.db, account_id, &now_str)
            .await
            .map_err(ApiError::internal)?;
    }
    Ok(dispatched)
}

/// The account's verified email address (from `accounts.username`, which doubles
/// as the email identifier) — `None` when it is not an address-shaped username.
pub(super) async fn account_email(
    state: &AppState,
    account_id: &str,
) -> Result<Option<String>, ApiError> {
    let username: Option<String> = state
        .db
        .query("SELECT username FROM accounts WHERE id = ?")
        .bind(account_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?
        .map(|row| row.get("username"));
    Ok(username.filter(|u| u.contains('@')))
}

// ---- Handlers ----

/// POST /api/v1/accounts/:account_id/2fa/email/enroll
/// Mints a 6-digit code, stores only its Argon2id hash, mails it to the
/// account's verified email and returns `{ sent: true }`. Refuses — fail closed —
/// when SMTP is unconfigured, when the account has no email address, or when a
/// second factor is already enabled.
pub async fn email_enroll(
    State(state): State<AppState>,
    Extension(AccountId(account_id)): Extension<AccountId>,
) -> Result<impl IntoResponse, ApiError> {
    if !smtp_configured(&state) {
        return Err(ApiError::email_two_factor_unavailable());
    }

    // The account must exist (a session/SRP token implies it, but check anyway).
    if account_email(&state, &account_id).await?.is_none() {
        return Err(ApiError::absent(
            "account has no email address to send the code to",
        ));
    }

    // One factor per account: refuse to add a second one. A pending *email*
    // enrollment is superseded by this call (a fresh code replaces the old one);
    // a pending *TOTP* enrollment is left alone, since TOTP cannot be disabled
    // before confirming and blocking on it would strand the account.
    if any_second_factor_enabled(&state, &account_id).await? {
        return Err(ApiError::conflict(
            "another second factor is already enabled; disable it first",
        ));
    }

    // Create the pending-enrollment row (one per account, insert-if-absent): the
    // state row exists from here on, so `verify` can flip it to enabled and the
    // status endpoint can report it. The code itself lands in `account_email_otp`.
    let now = server_now(&state)?;
    EmailOtpRepository::begin_enrollment(&state.db, &account_id, &now.to_rfc3339())
        .await
        .map_err(ApiError::internal)?;

    let dispatched = issue_email_login_code(&state, &account_id).await?;
    // SMTP was checked a moment ago; a refusal here is a race (config changed
    // mid-request), answered the same way enroll's precondition is.
    if !dispatched {
        return Err(ApiError::email_two_factor_unavailable());
    }

    tracing::info!(account = %account_id, "email code 2FA enrolled (pending verification)");
    Ok(Json(EmailEnrollResponse { sent: true }))
}

/// POST /api/v1/accounts/:account_id/2fa/email/verify
/// Confirms a pending enrollment: a live code flips the row to enabled, making
/// the second factor live. Wrong code → uniform 401; too many wrong codes → the
/// code is burned (further attempts, right or wrong, are refused).
pub async fn email_verify(
    State(state): State<AppState>,
    Extension(AccountId(account_id)): Extension<AccountId>,
    Json(req): Json<EmailCodeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    validate_code_field("code", &req.code)?;

    let enabled = email_factor_enabled(&state, &account_id).await?;
    if enabled {
        return Err(ApiError::conflict(
            "another second factor is already enabled; disable it first",
        ));
    }
    // A live factor of any other kind (TOTP, YubiKey, Duo) must not be joined
    // by an email one either: confirming an email enrollment on top of it
    // would leave two enabled factors, which the login path refuses outright.
    if any_second_factor_enabled(&state, &account_id).await? {
        return Err(ApiError::conflict(
            "another second factor is already enabled; disable it first",
        ));
    }

    let now = server_now(&state)?;
    let now_str = now.to_rfc3339();
    let Some((id, code_hash)) =
        EmailOtpRepository::live_code(&state.db, &account_id, &now_str, MAX_EMAIL_OTP_ATTEMPTS)
            .await
            .map_err(ApiError::internal)?
    else {
        // No pending code: never enrolled, already enabled, or the code expired
        // / was consumed / hit the attempt cap. Uniform 401 — no oracle.
        return Err(ApiError::unauthorized());
    };
    if !code_matches(&code_hash, req.code.trim())? {
        EmailOtpRepository::record_attempt(&state.db, &id)
            .await
            .map_err(ApiError::internal)?;
        return Err(ApiError::unauthorized());
    }
    if !EmailOtpRepository::consume(&state.db, &id, &now_str, MAX_EMAIL_OTP_ATTEMPTS)
        .await
        .map_err(ApiError::internal)?
    {
        // Matched, but lost the one-shot race — indistinguishable from a wrong
        // code (and the ticket path already guarantees a single guess).
        return Err(ApiError::unauthorized());
    }
    EmailOtpRepository::enable(&state.db, &account_id, &now_str)
        .await
        .map_err(ApiError::internal)?;
    tracing::info!(account = %account_id, "email code 2FA enabled");
    Ok(Json(EmailEnabledResponse { enabled: true }))
}

/// GET /api/v1/accounts/:account_id/2fa/email
/// Status only — the codes were never returned and never read back.
pub async fn email_status(
    State(state): State<AppState>,
    Extension(AccountId(account_id)): Extension<AccountId>,
) -> Result<impl IntoResponse, ApiError> {
    let enabled = email_factor_enabled(&state, &account_id).await?;
    Ok(Json(EmailStatusResponse { enabled }))
}

/// POST /api/v1/accounts/:account_id/2fa/email/challenge
/// Anonymous second-factor completion. Redeems the single-use MFA ticket
/// (unknown/expired/reused → the identical uniform 401), verifies the code the
/// SRP round just mailed (wrong/replayed/expired/exhausted → the same 401), then
/// issues the account session — the same shape as the TOTP challenge.
pub async fn email_challenge(
    State(state): State<AppState>,
    Path(account_id): Path<String>,
    Json(req): Json<EmailChallengeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    validate_code_field("code", &req.code)?;
    let now = server_now(&state)?;
    let now_str = now.to_rfc3339();

    // The ticket is bound to one account; a path/ticket mismatch is a uniform
    // 401, no existence oracle (same discipline as the TOTP challenge).
    let ticket_hash = persona_core::auth::oidc::hash_secret(req.mfa_ticket.trim());
    let ticket_account_id = MfaTicketsRepository::redeem(&state.db, &ticket_hash, &now_str)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(ApiError::unauthorized)?;
    if ticket_account_id != account_id {
        return Err(ApiError::unauthorized());
    }

    // A locked account must not obtain a fresh session through the second factor
    // any more than through SRP verify (the TOTP challenge checks the same).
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

    // The factor must be live: a pending enrollment row is not a login factor,
    // and an account that fell back to TOTP is refused here.
    if !matches!(
        super::totp::second_factor_enabled(&state, &account_id).await?,
        Some(SecondFactor::Email)
    ) {
        return Err(ApiError::unauthorized());
    }

    let Some((id, code_hash)) =
        EmailOtpRepository::live_code(&state.db, &account_id, &now_str, MAX_EMAIL_OTP_ATTEMPTS)
            .await
            .map_err(ApiError::internal)?
    else {
        // No live code: the mail never went out (SMTP gone), or the code
        // expired / was consumed / hit the attempt cap. The ticket is already
        // burned by the redeem above, so a guess cannot be repeated against the
        // same login attempt. Uniform 401.
        return Err(ApiError::unauthorized());
    };
    if !code_matches(&code_hash, req.code.trim())? {
        EmailOtpRepository::record_attempt(&state.db, &id)
            .await
            .map_err(ApiError::internal)?;
        return Err(ApiError::unauthorized());
    }
    if !EmailOtpRepository::consume(&state.db, &id, &now_str, MAX_EMAIL_OTP_ATTEMPTS)
        .await
        .map_err(ApiError::internal)?
    {
        return Err(ApiError::unauthorized());
    }

    let (token, expires_in_secs) = issue_account_session(&state, &account_id, "srp", now).await?;
    tracing::info!(account = %account_id, "account email-code 2FA login OK");
    Ok(Json(MfaChallengeResponse {
        token,
        expires_in_secs,
    }))
}
