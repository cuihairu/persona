//! MT-RT-001c (DR-10): server-side TOTP 2FA — the second factor for account login.
//!
//! ## What this surface is
//!
//! A time-based one-time password (RFC 6238) second factor layered on top of the
//! existing SRP / passkey / recovery-code / number-matching stack. When an
//! account has TOTP enabled, the SRP verify step does **not** issue a session:
//! it issues a single-use MFA ticket and the client completes the second factor
//! at `POST .../2fa/totp/challenge`, which redeems the ticket and issues the
//! session. A passkey login is itself a strong factor and is deliberately
//! unaffected.
//!
//! ## Endpoints (all under `/api/v1/accounts/{account_id}/2fa`)
//!
//! - `POST /totp/enroll` — generate a 20-byte secret (base32), store it
//!   encrypted, return `{ secret, otpauth_uri }` **exactly once**. The secret
//!   is never returned again; `/` reports only `enabled`.
//! - `POST /totp/verify` — confirm a pending enrollment with a valid code.
//! - `POST /totp/disable` — drop the second factor; a currently valid code is
//!   required (fail closed).
//! - `GET /` — `{ enabled: bool }`.
//! - `POST /totp/challenge` — anonymous; `{ mfa_ticket, code }` → session.
//!
//! ## Trust boundary (inherent to server-side TOTP — stated, not hidden)
//!
//! The server must be able to *recover* the shared secret to compute the code,
//! so it is stored **encrypted** (AES-256-GCM) under a server-held key
//! (`PERSONA_SERVER_SECRET_KEY`), never in plaintext. A party holding **both**
//! the server key and the database can therefore defeat 2FA by computing codes
//! itself. That is the nature of server-side TOTP and is accepted here; it does
//! **not** touch the vault zero-knowledge boundary, which remains client-held —
//! this table carries account-authentication metadata only, no vault content,
//! no key envelope and no credential the client would not already have presented.
//! If the key is unset, enrollment is refused (`two_factor_unavailable`) —
//! fail closed, never a plaintext fallback.
//!
//! ## Replay protection
//!
//! The last accepted time-step counter is persisted (`account_two_factor
//! .last_step`) and any code at or below it is refused, so a code cannot be
//! replayed within its window. The code comparison is constant-time. MFA tickets
//! are single-use (SHA-256 stored, one-shot conditional `UPDATE`) with a
//! 2-minute TTL.
//!
//! `SecondFactor` (this module's [`second_factor_enabled`]) is the one concept
//! both the login path and the organization policy read: TOTP, the email-code
//! factor (MT-RT-001d, `email_2fa.rs`), YubiKey OTP and Duo Security
//! (MT-RT-001e, `yubikey.rs` / `duo.rs`) satisfy it, and they are mutually
//! exclusive per account.

use super::*;
use crate::auth::{constant_time_eq, AccountId};
use crate::db::repo::{
    EmailOtpRepository, MfaTicketsRepository, SecondFactorRepository, TotpRepository, TotpRow,
    KIND_DUO, KIND_YUBIKEY,
};
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit};
use data_encoding::BASE32_NOPAD;
use persona_core::crypto::totp;
use persona_core::models::credential::TwoFactorData;

/// Fixed TOTP parameters (RFC 6238 defaults, the authenticator-app convention).
const TOTP_ISSUER: &str = "Persona";
const TOTP_ALGORITHM: &str = "SHA1";
const TOTP_DIGITS: u8 = 6;
const TOTP_PERIOD: u32 = 30;
const TOTP_SECRET_BYTES: usize = 20;
const TOTP_NONCE_LEN: usize = 12;
/// The AES-256-GCM key length (`PERSONA_SERVER_SECRET_KEY` is 32 bytes).
const TOTP_KEY_LEN: usize = 32;

/// MFA challenge ticket lifetime (2 minutes): the client completes the second
/// factor inside the window, else it re-runs the SRP handshake.
pub(super) const MFA_TICKET_TTL_SECS: u64 = 120;

type TotpKey = [u8; TOTP_KEY_LEN];

// ---- Wire shapes ----

/// `POST .../2fa/totp/enroll`. The shared secret is returned **exactly once**.
#[derive(Debug, Serialize)]
pub struct TotpEnrollResponse {
    pub secret: String,
    pub otpauth_uri: String,
}

/// `POST .../2fa/totp/verify` / `POST .../2fa/totp/disable`.
#[derive(Debug, Serialize)]
pub struct TotpEnabledResponse {
    pub enabled: bool,
}

/// `GET .../2fa/` — status only; the secret never appears here. `totp` /
/// `email` / `yubikey` / `duo` report the four mutually exclusive second
/// factors (DR-10, MT-RT-001c/d/e) so a client can tell which one it has to
/// ask for — at most one is true.
#[derive(Debug, Serialize)]
pub struct TotpStatusResponse {
    pub enabled: bool,
    pub totp: bool,
    pub email: bool,
    pub yubikey: bool,
    pub duo: bool,
}

/// `POST .../2fa/totp/challenge` — anonymous second-factor completion.
#[derive(Debug, Deserialize)]
pub struct TotpChallengeRequest {
    pub mfa_ticket: String,
    pub code: String,
}

/// `POST .../2fa/totp/challenge` response. The session shape SRP verify
/// returns, minus `server_proof`: the SRP handshake (and its mutual proof M2)
/// already completed in the `mfa_required` round, so this step is purely the
/// session issuance and the cleanest additive shape is the token alone.
#[derive(Debug, Serialize)]
pub struct MfaChallengeResponse {
    pub token: String,
    pub expires_in_secs: u64,
}

/// `POST .../2fa/totp/verify` / `disable` request body.
#[derive(Debug, Deserialize)]
pub struct TotpCodeRequest {
    pub code: String,
}

/// Validates a presented code's shape before any crypto runs: ASCII digits
/// only, within the RFC 6238 digit range. Malformed input is a request error
/// (422); every authentication failure below it stays a uniform 401, so this
/// cannot be used to tell a wrong code from an unusable one.
pub(super) fn validate_code_field(field: &str, raw: &str) -> Result<(), ApiError> {
    let code = raw.trim();
    if code.len() != TOTP_DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ApiError::validation(
            "invalid code",
            vec![ErrorItem::batch(field, "must be 6 ASCII digits")],
        ));
    }
    Ok(())
}

// ---- Key + crypto ----

/// The server-held AES-256-GCM key. `None` = TOTP is unavailable (fail closed).
fn server_totp_key(state: &AppState) -> Result<&TotpKey, ApiError> {
    state
        .totp_key
        .as_deref()
        .ok_or_else(ApiError::two_factor_unavailable)
}

/// A fresh 20-byte shared secret. The raw bytes are what gets encrypted at
/// rest; the base32 (RFC 4648) form — the TOTP alphabet `core::crypto::totp`
/// decodes — is only ever produced for the one-time enroll response.
fn generate_secret() -> [u8; TOTP_SECRET_BYTES] {
    rand::random()
}

/// Builds the AES-256-GCM cipher over the server key (fixed 32 bytes, checked
/// at startup from `PERSONA_SERVER_SECRET_KEY`).
fn totp_cipher(key: &TotpKey) -> Aes256Gcm {
    Aes256Gcm::new((&key.clone()).into())
}

/// AES-256-GCM with a fresh random 12-byte nonce. The stored form is
/// `nonce ‖ ciphertext‖tag` in one column, so a single BLOB carries everything.
fn encrypt_secret(key: &TotpKey, secret: &[u8]) -> Result<Vec<u8>, ApiError> {
    let cipher = totp_cipher(key);
    let nonce_bytes: [u8; 12] = rand::random();
    let ciphertext = cipher
        .encrypt(aes_gcm::Nonce::from(nonce_bytes).as_ref(), secret)
        .map_err(|e| ApiError::internal(format!("totp encrypt failed: {e}")))?;
    let mut blob = Vec::with_capacity(TOTP_NONCE_LEN + ciphertext.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// Reverses [`encrypt_secret`]. A wrong key (or tampered ciphertext) fails the
/// GCM tag and is an internal error — never a partial decrypt.
fn decrypt_secret(key: &TotpKey, blob: &[u8]) -> Result<Vec<u8>, ApiError> {
    if blob.len() < TOTP_NONCE_LEN {
        return Err(ApiError::internal("totp ciphertext too short"));
    }
    let (nonce, ciphertext) = blob.split_at(TOTP_NONCE_LEN);
    let nonce_arr: [u8; 12] = nonce
        .try_into()
        .map_err(|_| ApiError::internal("totp ciphertext nonce malformed"))?;
    let cipher = totp_cipher(key);
    cipher
        .decrypt(&aes_gcm::Nonce::from(nonce_arr), ciphertext)
        .map_err(|e| ApiError::internal(format!("totp decrypt failed: {e}")))
}

/// The server clock as a `DateTime` (RFC3339), used for the time-step window
/// and the replay guard. Injectable in tests via `AppState::with_clock`.
pub(crate) fn server_now(state: &AppState) -> Result<chrono::DateTime<chrono::Utc>, ApiError> {
    chrono::DateTime::parse_from_rfc3339(&(state.now)())
        .map(|dt| dt.with_timezone(&chrono::Utc))
        .map_err(|e| ApiError::internal(format!("server clock is not RFC3339: {e}")))
}

/// The time steps a presented code may cover: the current step and the previous
/// one (one step of clock-skew tolerance). Future steps are never accepted —
/// refusing them is fail-closed and costs at most one window.
fn candidate_steps(period: u32, now: chrono::DateTime<chrono::Utc>) -> [u64; 2] {
    let period = period.max(1) as u64;
    let counter = (now.timestamp().max(0) as u64) / period;
    [counter, counter.saturating_sub(1)]
}

/// Builds the `core` TOTP parameters from a stored row + decrypted secret.
fn totp_data(row: &TotpRow, secret: &[u8]) -> TwoFactorData {
    TwoFactorData {
        secret_key: BASE32_NOPAD.encode(secret),
        issuer: row.issuer.clone(),
        account_name: row.account_name.clone(),
        algorithm: row.algorithm.clone(),
        digits: row.digits,
        period: row.period,
        hotp: None,
        initial_counter: None,
    }
}

/// Verifies `presented` against the row's secret, applying the replay guard.
/// Returns the accepted time step, or `None` when the code is wrong/stale or
/// already used. The conditional `accept_step` is the atomic compare-and-set.
async fn accept_code(
    state: &AppState,
    account_id: &str,
    row: &TotpRow,
    presented: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Option<i64>, ApiError> {
    let key = server_totp_key(state)?;
    let ciphertext = row
        .secret_ciphertext
        .as_deref()
        .ok_or_else(|| ApiError::internal("totp row has no secret"))?;
    let secret = decrypt_secret(key, ciphertext)?;
    let data = totp_data(row, &secret);
    let presented = presented.trim();
    for step in candidate_steps(row.period, now) {
        let expected = totp::code_at_counter(&data, step)
            .map_err(|e| ApiError::internal(format!("totp code: {e}")))?;
        if !constant_time_eq(expected.as_bytes(), presented.as_bytes()) {
            continue;
        }
        if TotpRepository::accept_step(&state.db, account_id, step as i64, &now.to_rfc3339())
            .await
            .map_err(ApiError::internal)?
        {
            return Ok(Some(step as i64));
        }
        // Matched but the guard refused it (a replay) — no other step can match.
        return Ok(None);
    }
    Ok(None)
}

/// Verifies `presented` against the row's secret **without** touching the
/// replay guard — used by `disable`, which requires only a currently valid code
/// (a code the user just consumed to log in must still be able to disable).
fn code_matches(
    row: &TotpRow,
    secret: &[u8],
    presented: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    let data = totp_data(row, secret);
    let presented = presented.trim();
    candidate_steps(row.period, now).iter().any(|&step| {
        totp::code_at_counter(&data, step)
            .map(|expected| constant_time_eq(expected.as_bytes(), presented.as_bytes()))
            .unwrap_or(false)
    })
}

/// Percent-encodes a string for the `otpauth://` label (unreserved characters
/// pass through, everything else is `%XX`).
fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &byte in input.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// The `otpauth://totp/issuer:account?secret=...` provisioning URI returned
/// once at enrollment. Built here (not stored) from the same parameters the
/// server verifies with, so it can never drift from the stored row.
fn otpauth_uri(issuer: &str, account_name: &str, secret: &str) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm={}&digits={}&period={}",
        percent_encode(issuer),
        percent_encode(account_name),
        secret,
        percent_encode(issuer),
        TOTP_ALGORITHM,
        TOTP_DIGITS,
        TOTP_PERIOD,
    )
}

// ---- Shared SRP-verify integration points ----

/// Whether the account has a live (enabled) TOTP second factor.
pub(super) async fn totp_factor_enabled(
    state: &AppState,
    account_id: &str,
) -> Result<bool, ApiError> {
    Ok(TotpRepository::get(&state.db, account_id)
        .await
        .map_err(ApiError::internal)?
        .and_then(|row| row.enabled_at)
        .is_some())
}

/// The account's live second factor (DR-10, MT-RT-001c/d/e): the login path
/// and the organization policy both have to see every factor kind through one
/// concept, because a factor is exactly one — an account has at most one
/// enabled (the enroll endpoints refuse to add a second, fail closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SecondFactor {
    /// RFC 6238 time-step codes (MT-RT-001c).
    Totp,
    /// One-time codes mailed to the account's verified email (MT-RT-001d).
    Email,
    /// YubiKey OTP validated against a YubiCloud-compatible service
    /// (MT-RT-001e).
    YubiKey,
    /// Duo Security passcode / bounded-push (MT-RT-001e).
    Duo,
}

/// Every second factor the account currently has **live**.
///
/// The enroll endpoints keep the four kinds mutually exclusive, so this
/// returns at most one entry for any well-run server. A longer list means
/// operator damage (rows enabled out of band) and callers must fail closed.
pub(super) async fn enabled_factors(
    state: &AppState,
    account_id: &str,
) -> Result<Vec<SecondFactor>, ApiError> {
    let mut factors = Vec::new();
    if totp_factor_enabled(state, account_id).await? {
        factors.push(SecondFactor::Totp);
    }
    let email = EmailOtpRepository::get(&state.db, account_id)
        .await
        .map_err(ApiError::internal)?
        .and_then(|row| row.enabled_at)
        .is_some();
    if email {
        factors.push(SecondFactor::Email);
    }
    for kind in SecondFactorRepository::enabled_kinds(&state.db, account_id)
        .await
        .map_err(ApiError::internal)?
    {
        match kind.as_str() {
            KIND_YUBIKEY => factors.push(SecondFactor::YubiKey),
            KIND_DUO => factors.push(SecondFactor::Duo),
            // An unknown kind is operator damage too: never silently ignore a
            // row that claims to gate logins.
            other => {
                return Err(ApiError::internal(format!(
                    "unknown second-factor kind in account_second_factor: {other}"
                )))
            }
        }
    }
    Ok(factors)
}

/// The account's enabled second factor, or `None` when it has none.
///
/// Exactly one live factor is used; zero means none. **More than one is
/// operator damage and fails closed** — the login is refused rather than
/// silently picking a winner, so an out-of-band database edit can never
/// weaken authentication.
pub(super) async fn second_factor_enabled(
    state: &AppState,
    account_id: &str,
) -> Result<Option<SecondFactor>, ApiError> {
    let factors = enabled_factors(state, account_id).await?;
    match factors.len() {
        0 => Ok(None),
        1 => Ok(Some(factors[0])),
        _ => Err(ApiError::internal(
            "multiple second factors enabled for one account (operator damage)",
        )),
    }
}

/// Whether any organization the account is a **confirmed** member of (among
/// active orgs) has `require_passkey_or_2fa` enabled. DR-10 org enforcement.
pub(super) async fn org_requires_second_factor(
    state: &AppState,
    account_id: &str,
) -> Result<bool, ApiError> {
    let count: i64 = state
        .db
        .query_scalar(
            "SELECT COUNT(*) FROM org_policies p \
             JOIN org_members m ON m.org_id = p.org_id AND m.account_id = ? \
             JOIN organizations o ON o.id = p.org_id \
             WHERE p.policy_key = 'require_passkey_or_2fa' AND p.enabled = 1 \
             AND m.status = 'confirmed' AND o.status = 'active'",
        )
        .bind(account_id)
        .fetch_one(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    Ok(count > 0)
}

/// Issues a 15-minute account session — the shared tail of SRP verify, the
/// TOTP challenge and the SSO callback (MT-IAM-001b). `auth_method` records
/// the factor that produced it (`'srp'` for the two SRP-tail paths: the SRP
/// handshake is the first factor in either; `'sso'` for the SSO callback,
/// whose only factor is the IdP's verified id_token).
pub(crate) async fn issue_account_session(
    state: &AppState,
    account_id: &str,
    auth_method: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(String, u64), ApiError> {
    let session_token = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
    let expires_at = (now + chrono::Duration::minutes(15)).to_rfc3339();
    let now_str = now.to_rfc3339();
    state
        .db
        .query(
            "INSERT INTO account_sessions \
             (id, account_id, session_token, expires_at, created_at, last_activity_at, auth_method) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(account_id)
        .bind(&session_token)
        .bind(&expires_at)
        .bind(&now_str)
        .bind(&now_str)
        .bind(auth_method)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    Ok((session_token, 900))
}

// ---- Handlers ----

/// POST /api/v1/accounts/:account_id/2fa/totp/enroll
/// Generates a fresh TOTP secret, stores it encrypted and pending
/// (`enabled_at IS NULL`), and returns the secret + provisioning URI exactly
/// once. Refuses when the server secret key is not configured (fail closed).
pub async fn totp_enroll(
    State(state): State<AppState>,
    Extension(AccountId(account_id)): Extension<AccountId>,
) -> Result<impl IntoResponse, ApiError> {
    let key = server_totp_key(&state)?;

    // The account must exist (a session/SRP token implies it, but check anyway).
    let account = state
        .db
        .query("SELECT username FROM accounts WHERE id = ?")
        .bind(&account_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(ApiError::not_found)?;
    let username: String = account.get("username");

    // Already enabled: refuse to swap the live secret without proof of
    // possession (disable first), exactly like re-generating recovery codes
    // retires the old set only when asked for a new one.
    if let Some(existing) = TotpRepository::get(&state.db, &account_id)
        .await
        .map_err(ApiError::internal)?
    {
        if existing.enabled_at.is_some() {
            return Err(ApiError::conflict(
                "two-factor authentication is already enabled; disable it first",
            ));
        }
    }

    let secret_bytes = generate_secret();
    let secret = BASE32_NOPAD.encode(&secret_bytes);
    let ciphertext = encrypt_secret(key, &secret_bytes)?;
    let now = server_now(&state)?.to_rfc3339();
    TotpRepository::insert_pending(
        &state.db,
        &account_id,
        TOTP_ISSUER,
        &username,
        &ciphertext,
        &now,
    )
    .await
    .map_err(ApiError::internal)?;

    let otpauth_uri = otpauth_uri(TOTP_ISSUER, &username, &secret);
    tracing::info!(account = %account_id, "TOTP 2FA enrolled (pending verification)");
    Ok(Json(TotpEnrollResponse {
        secret,
        otpauth_uri,
    }))
}

/// POST /api/v1/accounts/:account_id/2fa/totp/verify
/// Confirms a pending enrollment: a valid code writes `enabled_at`, making the
/// second factor live. Wrong code → uniform 401, still pending.
pub async fn totp_verify(
    State(state): State<AppState>,
    Extension(AccountId(account_id)): Extension<AccountId>,
    Json(req): Json<TotpCodeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    validate_code_field("code", &req.code)?;
    let row = TotpRepository::get(&state.db, &account_id)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::absent("no pending TOTP enrollment"))?;
    if row.enabled_at.is_some() {
        return Err(ApiError::conflict(
            "two-factor authentication is already enabled",
        ));
    }
    let now = server_now(&state)?;
    if accept_code(&state, &account_id, &row, &req.code, now)
        .await?
        .is_none()
    {
        return Err(ApiError::unauthorized());
    }
    TotpRepository::enable(&state.db, &account_id, &now.to_rfc3339())
        .await
        .map_err(ApiError::internal)?;
    tracing::info!(account = %account_id, "TOTP 2FA enabled");
    Ok(Json(TotpEnabledResponse { enabled: true }))
}

/// POST /api/v1/accounts/:account_id/2fa/totp/disable
/// Drops the second factor. Requires a currently valid code (fail closed): a
/// wrong code → uniform 401, still enabled. The replay guard is intentionally
/// not applied here — a code just used to log in must still be able to disable.
pub async fn totp_disable(
    State(state): State<AppState>,
    Extension(AccountId(account_id)): Extension<AccountId>,
    Json(req): Json<TotpCodeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    validate_code_field("code", &req.code)?;
    let key = server_totp_key(&state)?;
    let row = TotpRepository::get(&state.db, &account_id)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::absent("two-factor authentication is not enabled"))?;
    if row.enabled_at.is_none() {
        return Err(ApiError::absent("two-factor authentication is not enabled"));
    }
    let ciphertext = row
        .secret_ciphertext
        .as_deref()
        .ok_or_else(|| ApiError::internal("totp row has no secret"))?;
    let secret = decrypt_secret(key, ciphertext)?;
    if !code_matches(&row, &secret, &req.code, server_now(&state)?) {
        return Err(ApiError::unauthorized());
    }
    TotpRepository::delete(&state.db, &account_id)
        .await
        .map_err(ApiError::internal)?;
    tracing::info!(account = %account_id, "TOTP 2FA disabled");
    Ok(Json(TotpEnabledResponse { enabled: false }))
}

/// GET /api/v1/accounts/:account_id/2fa/
/// Status only — the secret never appears here (it was returned once at enroll).
/// `totp` / `email` / `yubikey` / `duo` name the enabled factor (DR-10, and an
/// account has at most one live): `enabled` is their disjunction.
pub async fn totp_status(
    State(state): State<AppState>,
    Extension(AccountId(account_id)): Extension<AccountId>,
) -> Result<impl IntoResponse, ApiError> {
    let totp = totp_factor_enabled(&state, &account_id).await?;
    let email = super::email_2fa::email_factor_enabled(&state, &account_id).await?;
    let yubikey = super::yubikey::yubikey_factor_enabled(&state, &account_id).await?;
    let duo = super::duo::duo_factor_enabled(&state, &account_id).await?;
    Ok(Json(TotpStatusResponse {
        enabled: totp || email || yubikey || duo,
        totp,
        email,
        yubikey,
        duo,
    }))
}

/// POST /api/v1/accounts/:account_id/2fa/totp/challenge
/// Anonymous second-factor completion. Redeems the single-use MFA ticket
/// (unknown/expired/reused → the identical uniform 401), verifies the TOTP
/// code (wrong/replayed → uniform 401), then issues the account session.
pub async fn totp_challenge(
    State(state): State<AppState>,
    Path(account_id): Path<String>,
    Json(req): Json<TotpChallengeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    validate_code_field("code", &req.code)?;
    let now = server_now(&state)?;
    let now_str = now.to_rfc3339();

    // The ticket is bound to one account; a path/ticket mismatch is a uniform
    // 401, no existence oracle.
    let ticket_hash = persona_core::auth::oidc::hash_secret(req.mfa_ticket.trim());
    let ticket_account_id = MfaTicketsRepository::redeem(&state.db, &ticket_hash, &now_str)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(ApiError::unauthorized)?;
    if ticket_account_id != account_id {
        return Err(ApiError::unauthorized());
    }

    // A locked account must not obtain a fresh session through the second factor
    // any more than through SRP verify.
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

    let row = TotpRepository::get(&state.db, &account_id)
        .await
        .map_err(ApiError::internal)?
        .filter(|r| r.enabled_at.is_some())
        .ok_or_else(ApiError::unauthorized)?;

    if accept_code(&state, &account_id, &row, &req.code, now)
        .await?
        .is_none()
    {
        return Err(ApiError::unauthorized());
    }

    let (token, expires_in_secs) = issue_account_session(&state, &account_id, "srp", now).await?;
    tracing::info!(account = %account_id, "account TOTP 2FA login OK");
    Ok(Json(MfaChallengeResponse {
        token,
        expires_in_secs,
    }))
}
