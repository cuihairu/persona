use super::email_2fa::issue_email_login_code;
use super::totp::{
    issue_account_session, org_requires_second_factor, second_factor_enabled, SecondFactor,
    MFA_TICKET_TTL_SECS,
};
use super::*;
use crate::db::repo::MfaTicketsRepository;

/// SRP registration request (reuse existing SRP flow but scoped to account)
#[derive(Deserialize)]
pub struct AccountSrpRegisterRequest {
    pub device_name: String,
    pub salt: String,     // base64
    pub verifier: String, // base64
}

#[derive(Serialize)]
pub struct AccountSrpRegisterResponse {
    pub device_name: String,
}

/// POST /api/v1/accounts/:account_id/srp/register
/// Registers an SRP credential for password-based login (requires existing Bearer auth).
pub async fn account_srp_register(
    State(state): State<AppState>,
    Extension(_operator): Extension<crate::auth::DeviceName>,
    Path(account_id): Path<String>,
    Json(req): Json<AccountSrpRegisterRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = state.srp.as_ref().ok_or_else(ApiError::disabled)?;
    let name = validate_device_name(&req.device_name)?;
    let salt = decode_field("salt", &req.salt, 64)?;
    let verifier = decode_field("verifier", &req.verifier, 544)?;

    let id = Uuid::new_v4().to_string();
    let inserted = AuthRepository::insert_account_srp_ignore(
        &state.db,
        &id,
        &account_id,
        &name,
        &salt,
        &verifier,
    )
    .await
    .map_err(ApiError::internal)?;

    if inserted == 0 {
        return Err(ApiError::rejection(
            StatusCode::CONFLICT,
            format!("SRP credential for device {name:?} already exists for this account"),
        ));
    }

    Ok(Json(AccountSrpRegisterResponse { device_name: name }))
}

/// SRP challenge request
#[derive(Deserialize)]
pub struct AccountSrpChallengeRequest {
    pub device_name: String,
    pub client_public: String, // base64
}

#[derive(Serialize)]
pub struct AccountSrpChallengeResponse {
    pub session_id: String,
    pub salt: String,
    pub server_public: String,
}

/// POST /api/v1/accounts/:account_id/srp/challenge
/// Initiates SRP login for an account: real server_challenge (B from the
/// stored verifier) with the pending handshake cached for verify (120s TTL).
pub async fn account_srp_challenge(
    State(state): State<AppState>,
    Path(account_id): Path<String>,
    payload: Result<Json<AccountSrpChallengeRequest>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let Json(req) = payload.map_err(|r| ApiError::rejection(r.status(), r.body_text()))?;
    let srp_state = state.srp.as_ref().ok_or_else(ApiError::disabled)?;
    let name = validate_device_name(&req.device_name)?;
    let client_public = decode_field("client_public", &req.client_public, 768)?;

    let row = state.db.query_as::<(Vec<u8>, Vec<u8>)>(
        "SELECT salt, verifier FROM account_srp_credentials WHERE account_id = ? AND device_name = ?",
    )
    .bind(&account_id)
    .bind(&name)
    .fetch_optional(state.db.pool())
    .await
    .map_err(ApiError::internal)?
    // A missing credential has the same shape as any other failure (401, no differential
    // information) — registration status is not leaked.
    .ok_or_else(ApiError::unauthorized)?;
    let (salt, verifier) = row;

    let hc = srp::server_challenge(&verifier).map_err(ApiError::internal)?;
    let session_id = Uuid::new_v4().to_string();
    // Reuses the device-domain SrpAuthState pending-handshake cache; the lockout key is
    // prefixed with the account so its failure accounting does not interfere with the
    // device domain (auth_devices), and ownership is checked at verify time.
    srp_state.store_challenge(
        session_id.clone(),
        SrpChallengeEntry {
            device_name: account_lock_key(&account_id, &name),
            verifier,
            b_priv: hc.b_priv,
            client_public,
            expires_at: Instant::now() + SRP_CHALLENGE_TTL,
        },
    );

    Ok(Json(AccountSrpChallengeResponse {
        session_id,
        salt: B64.encode(salt),
        server_public: B64.encode(hc.b_pub),
    }))
}

/// Account-domain lockout key: SrpAuthState's failure accounting is keyed by "device name",
/// so the account domain uses `account:{account_id}:{device_name}` to stay isolated from the
/// device domain (the prefix is checked at verify time to prevent cross-account
/// session_id reuse).
fn account_lock_key(account_id: &str, device_name: &str) -> String {
    format!("account:{account_id}:{device_name}")
}

/// SRP verify request
#[derive(Deserialize)]
pub struct AccountSrpVerifyRequest {
    pub session_id: String,
    /// The base64-encoded client proof M1.
    pub client_proof: String,
}

#[derive(Serialize)]
pub struct AccountSrpVerifyResponse {
    pub server_proof: String,
    pub token: String,
    pub expires_in_secs: u64,
    /// DR-10 (MT-RT-001c): additive second-factor flag, omitted entirely when
    /// `false` so the no-2FA response is byte-identical to the pre-MFA shape.
    ///
    /// `mfa_required: true` means the SRP proof passed **and** the second factor
    /// is outstanding: no session was issued, `token` is empty, and
    /// `mfa_ticket` (single-use, 2 minutes) must be redeemed at
    /// `POST .../2fa/totp/challenge` together with a TOTP code, at
    /// `POST .../2fa/email/challenge` together with the code just mailed to the
    /// account's email (DR-10, MT-RT-001d), at `POST .../2fa/yubikey/challenge`
    /// together with a YubiKey OTP, or at `POST .../2fa/duo/challenge` together
    /// with a Duo passcode (or no code for the bounded push flow) — whichever
    /// factor the account has enabled (DR-10, MT-RT-001e).
    ///
    /// `server_proof` is the genuine SRP M2 in either case — the client verifies
    /// it right after receiving this response, before learning whether a second
    /// factor is required, so the two branches cannot be told apart from a
    /// timing or proof-length difference.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub mfa_required: bool,
    /// The opaque MFA ticket (present only when `mfa_required`). Only its
    /// SHA-256 is stored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mfa_ticket: Option<String>,
}

/// POST /api/v1/accounts/:account_id/srp/verify
/// Completes SRP login: verifies the client proof against the stored
/// handshake (lockout precheck + failure accounting included) and issues
/// a 15-minute account session token.
pub async fn account_srp_verify(
    State(state): State<AppState>,
    axum::Extension(peer): axum::Extension<crate::api::PeerIp>,
    Path(account_id): Path<String>,
    payload: Result<Json<AccountSrpVerifyRequest>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let Json(req) = payload.map_err(|r| ApiError::rejection(r.status(), r.body_text()))?;
    let srp_state = state.srp.as_ref().ok_or_else(ApiError::disabled)?;

    // Take the pending handshake first (one handshake per challenge; outside the TTL it is as if it never existed)
    let entry = srp_state
        .take_challenge(&req.session_id)
        .ok_or_else(ApiError::unauthorized)?;

    // The challenge must belong to the account in the path: the lock key is
    // account:{id}:{name}, and a prefix mismatch means someone is borrowing
    // another account's session_id.
    if !entry
        .device_name
        .starts_with(&format!("account:{account_id}:"))
    {
        return Err(ApiError::unauthorized());
    }

    if srp_state.is_locked(&entry.device_name) {
        return Err(ApiError::rejection(
            StatusCode::LOCKED,
            "account locked after repeated failures; retry later",
        ));
    }

    let client_proof = decode_field("client_proof", &req.client_proof, 768)?;
    match srp::server_verify(
        &entry.b_priv,
        &entry.verifier,
        &entry.client_public,
        &client_proof,
    ) {
        Ok(outcome) => {
            srp_state.clear_failures(&entry.device_name);

            // ADMIN-001: a locked account must not obtain a fresh session even
            // after passing SRP proof.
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
                    StatusCode::LOCKED,
                    "account is locked or inactive",
                ));
            }

            // The first factor is in either case: the SRP proof passed, so the
            // login-awareness ledger records a success regardless of whether a
            // second factor is still outstanding.
            state
                .login_watch
                .record_login(&entry.device_name, true, &peer.0);

            let factor = second_factor_enabled(&state, &account_id).await?;

            // DR-10 organization policy (MT-RT-001c): if any organization this
            // account is a confirmed member of requires a second factor, a
            // password-only login is refused outright — there is no ticket to
            // issue because there is nothing to verify yet. A passkey login
            // satisfies the policy and is unaffected (it never reaches here).
            if factor.is_none() && org_requires_second_factor(&state, &account_id).await? {
                tracing::warn!(
                    account = %account_id,
                    "SRP login refused: organization requires a second factor"
                );
                return Err(ApiError::rejection(
                    StatusCode::FORBIDDEN,
                    "two-factor authentication is required by one of your organizations",
                ));
            }

            // DR-10 second factor: when the account has one enabled, the session
            // is withheld and a single-use MFA ticket is issued instead; the
            // client completes the factor at POST .../2fa/totp/challenge (a TOTP
            // code), POST .../2fa/email/challenge (the code just mailed),
            // POST .../2fa/yubikey/challenge (a YubiKey OTP) or
            // POST .../2fa/duo/challenge (a Duo passcode / bounded push). The
            // SRP proof M2 is returned either way, so the first-factor exchange
            // is unchanged.
            match factor {
                Some(factor) => {
                    // DR-10 email-code factor (MT-RT-001d): the code the user must
                    // type exists nowhere else, so it is minted and mailed in this
                    // very round. A dispatch that cannot happen (SMTP unconfigured
                    // again, or an account with no email address) fails the login
                    // closed: issuing a ticket nobody can redeem is worse than
                    // refusing, and there is never a silent password-only fallback.
                    if let SecondFactor::Email = factor {
                        if !issue_email_login_code(&state, &account_id).await? {
                            tracing::warn!(
                                account = %account_id,
                                "SRP login refused: the email code could not be dispatched"
                            );
                            return Err(ApiError::email_two_factor_unavailable());
                        }
                    }
                    let mfa_ticket = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
                    let expires_at = (Utc::now()
                        + chrono::Duration::seconds(MFA_TICKET_TTL_SECS as i64))
                    .to_rfc3339();
                    MfaTicketsRepository::issue(
                        &state.db,
                        &persona_core::auth::oidc::hash_secret(&mfa_ticket),
                        &account_id,
                        &expires_at,
                    )
                    .await
                    .map_err(ApiError::internal)?;
                    tracing::info!(
                        account = %account_id,
                        "account SRP login OK (second factor required)"
                    );
                    Ok(Json(AccountSrpVerifyResponse {
                        server_proof: B64.encode(outcome.server_proof),
                        token: String::new(),
                        expires_in_secs: 900,
                        mfa_required: true,
                        mfa_ticket: Some(mfa_ticket),
                    }))
                }
                None => {
                    // No second factor: the session goes out right here, exactly as
                    // before DR-10, and the response is byte-identical to the
                    // pre-MFA shape (the factor fields are skipped from
                    // serialization when false/None).
                    let (session_token, expires_in_secs) =
                        issue_account_session(&state, &account_id, "srp", Utc::now()).await?;
                    tracing::info!(account = %account_id, "account SRP login OK");
                    Ok(Json(AccountSrpVerifyResponse {
                        server_proof: B64.encode(outcome.server_proof),
                        token: session_token,
                        expires_in_secs,
                        mfa_required: false,
                        mfa_ticket: None,
                    }))
                }
            }
        }
        Err(_) => {
            srp_state.register_failure(&entry.device_name);
            state
                .login_watch
                .record_login(&entry.device_name, false, &peer.0);
            Err(ApiError::unauthorized())
        }
    }
}

// ---- Recovery Codes ----
