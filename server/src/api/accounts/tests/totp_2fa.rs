//! MT-RT-001c (DR-10) integration tests: the server-side TOTP second factor.
//!
//! These exercise the real HTTP surface end to end — enroll / verify / status /
//! disable / challenge — plus the two places the second factor plugs into
//! login: the SRP verify tail (which withholds the session and issues an MFA
//! ticket) and the organization `require_passkey_or_2fa` policy. The server
//! clock is pinned via `AppState::with_clock` and can be advanced by a whole
//! time step, so every window is deterministic and the codes are computed with
//! the same `core::crypto::totp` math the server uses, from the secret the
//! enroll endpoint returned.

use super::*;
use crate::db::repo::TotpRepository;
use chrono::{DateTime, Utc};
use persona_core::crypto::totp;
use persona_core::models::credential::TwoFactorData;
use serde_json::Value;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

/// The server-held AES-256-GCM key protecting stored TOTP secrets at rest.
pub(super) const TOTP_KEY: [u8; 32] = [7u8; 32];
/// A fixed wall clock origin: every time step in these tests is deterministic.
const PINNED_NOW: &str = "2026-06-01T12:00:00Z";
/// One TOTP period: the guard is advanced a whole step, never a fraction.
const TOTP_STEP_SECS: i64 = 30;
/// The account session the account-keyed 2FA endpoints authenticate with.
pub(super) const ACCOUNT_TOK: &str = "totp-2fa-bearer-session";

type TestState = crate::state::AppState;

/// An injectable wall clock the test can advance by a whole TOTP step.
pub(super) struct TestClock {
    secs: AtomicI64,
}

impl TestClock {
    pub(super) fn new() -> Arc<Self> {
        let start = DateTime::parse_from_rfc3339(PINNED_NOW)
            .unwrap()
            .timestamp();
        Arc::new(Self {
            secs: AtomicI64::new(start),
        })
    }

    pub(super) fn now(&self) -> DateTime<Utc> {
        DateTime::from_timestamp(self.secs.load(Ordering::SeqCst), 0).unwrap()
    }

    pub(super) fn rfc3339(&self) -> String {
        self.now().to_rfc3339()
    }

    fn advance_step(&self) {
        self.secs.fetch_add(TOTP_STEP_SECS, Ordering::SeqCst);
    }
}

pub(super) async fn setup_totp_state() -> (axum::Router, TestState, Arc<TestClock>) {
    let clock = TestClock::new();
    let clock_for_state = Arc::clone(&clock);
    let state = crate::state::test_state(Some(TOKEN))
        .await
        .with_totp_key(&TOTP_KEY)
        .with_clock(Arc::new(move || clock_for_state.rfc3339()));
    (crate::build_router(state.clone()), state, clock)
}

fn totp_at(secret: &str, at: DateTime<Utc>) -> String {
    let data = TwoFactorData {
        secret_key: secret.to_string(),
        issuer: "Persona".to_string(),
        account_name: "test".to_string(),
        algorithm: "SHA1".to_string(),
        digits: 6,
        period: 30,
        hotp: None,
        initial_counter: None,
    };
    totp::totp_at(&data, at).unwrap().code
}

/// A code for `secret` at the test clock — what the client would present now.
pub(super) fn totp_code(clock: &TestClock, secret: &str) -> String {
    totp_at(secret, clock.now())
}

/// A live account session for `ACCOUNT_TOK`: the account-keyed identity the 2FA
/// surface authenticates (a static token carries no account and is refused).
pub(super) async fn account_bearer(
    router: &axum::Router,
    state: &TestState,
    username: &str,
) -> String {
    let account_id = create_account(router, username).await;
    sqlx::query(
        "INSERT INTO account_sessions \
         (id, account_id, session_token, expires_at, created_at, auth_method) \
         VALUES ('sess-totp-2fa', ?, ?, '2027-01-01T00:00:00Z', ?, 'srp')",
    )
    .bind(&account_id)
    .bind(ACCOUNT_TOK)
    .bind(Utc::now().to_rfc3339())
    .execute(state.db.pool())
    .await
    .unwrap();
    account_id
}

pub(super) fn bearer_request(method: &str, uri: &str, body: &str) -> axum::http::Request<String> {
    request(
        method,
        uri,
        Some(&format!("Bearer {ACCOUNT_TOK}")),
        Some("application/json"),
        body,
    )
}

pub(super) async fn totp_enroll(router: &axum::Router, account_id: &str) -> String {
    let (status, body) = send(
        router.clone(),
        bearer_request(
            "POST",
            &format!("/api/v1/accounts/{account_id}/2fa/totp/enroll"),
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let secret = body["secret"].as_str().unwrap().to_string();
    assert!(!secret.is_empty(), "{body}");
    let uri = body["otpauth_uri"].as_str().unwrap();
    assert!(uri.starts_with("otpauth://totp/Persona:"), "{uri}");
    assert!(uri.contains(&secret), "{uri}");
    // Enroll is the only response carrying the secret.
    assert_eq!(
        serde_json::to_string(&body)
            .unwrap()
            .matches(secret.as_str())
            .count(),
        2,
        "the secret appears once as a field and once inside the otpauth URI"
    );
    secret
}

pub(super) async fn totp_verify(
    router: &axum::Router,
    account_id: &str,
    code: &str,
) -> (StatusCode, Value) {
    send(
        router.clone(),
        bearer_request(
            "POST",
            &format!("/api/v1/accounts/{account_id}/2fa/totp/verify"),
            &json!({"code": code}).to_string(),
        ),
    )
    .await
}

pub(super) async fn totp_status(router: &axum::Router, account_id: &str) -> (StatusCode, Value) {
    send(
        router.clone(),
        bearer_request("GET", &format!("/api/v1/accounts/{account_id}/2fa/"), ""),
    )
    .await
}

async fn totp_disable(router: &axum::Router, account_id: &str, code: &str) -> (StatusCode, Value) {
    send(
        router.clone(),
        bearer_request(
            "POST",
            &format!("/api/v1/accounts/{account_id}/2fa/totp/disable"),
            &json!({"code": code}).to_string(),
        ),
    )
    .await
}

/// Enrolls and confirms a second factor at the clock's current step, returning
/// the secret. This consumes the current window (the enrollment code cannot be
/// replayed), so a subsequent login challenge must be in a later step.
async fn enabled_totp(router: &axum::Router, account_id: &str, clock: &TestClock) -> String {
    let secret = totp_enroll(router, account_id).await;
    let (status, body) = totp_verify(router, account_id, &totp_code(clock, &secret)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    secret
}

/// One account SRP handshake, returning the verify response plus the client
/// proof (so the server's mutual proof M2 can be verified client-side).
pub(super) async fn srp_login(
    router: &axum::Router,
    account_id: &str,
) -> (StatusCode, Value, srp::SrpClientProof) {
    let login = srp::SrpClientLogin::new().unwrap();
    let a_pub = login.public_ephemeral().to_vec();
    let (status, resp) = send(
        router.clone(),
        request(
            "POST",
            &format!("/api/v1/accounts/{account_id}/srp/challenge"),
            None,
            Some("application/json"),
            &json!({"device_name": SRP_DEVICE, "client_public": b64(&a_pub)}).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    let salt = B64.decode(resp["salt"].as_str().unwrap()).unwrap();
    let server_public = B64.decode(resp["server_public"].as_str().unwrap()).unwrap();
    let session_id = resp["session_id"].as_str().unwrap().to_owned();
    let proof = login
        .process(SRP_DEVICE, SRP_PASSWORD, &salt, &server_public)
        .unwrap();
    let (status, body) = send(
        router.clone(),
        request(
            "POST",
            &format!("/api/v1/accounts/{account_id}/srp/verify"),
            None,
            Some("application/json"),
            &json!({"session_id": session_id, "client_proof": b64(proof.client_proof())})
                .to_string(),
        ),
    )
    .await;
    (status, body, proof)
}

async fn totp_challenge(
    router: &axum::Router,
    account_id: &str,
    mfa_ticket: &str,
    code: &str,
) -> (StatusCode, Value) {
    send(
        router.clone(),
        request(
            "POST",
            &format!("/api/v1/accounts/{account_id}/2fa/totp/challenge"),
            None,
            Some("application/json"),
            &json!({"mfa_ticket": mfa_ticket, "code": code}).to_string(),
        ),
    )
    .await
}

/// Login sessions only: the fixed bearer session used for 2FA setup is excluded.
pub(super) async fn login_sessions(state: &TestState, account_id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM account_sessions WHERE account_id = ? AND session_token <> ?",
    )
    .bind(account_id)
    .bind(ACCOUNT_TOK)
    .fetch_one(state.db.pool())
    .await
    .unwrap()
}

pub(super) async fn pending_tickets(state: &TestState) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM mfa_tickets WHERE consumed_at IS NULL")
        .fetch_one(state.db.pool())
        .await
        .unwrap()
}

/// `require_passkey_or_2fa` on for an active org the account is a confirmed
/// member of — the DR-10 organization enforcement policy.
pub(super) async fn enable_org_policy(state: &TestState, account_id: &str) {
    sqlx::query(
        "INSERT INTO organizations (id, name, kind) VALUES ('org-2fa', 'Policy Org', 'team')",
    )
    .execute(state.db.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO org_members (org_id, account_id, role, status, confirmed_at) \
         VALUES ('org-2fa', ?, 'user', 'confirmed', ?)",
    )
    .bind(account_id)
    .bind(Utc::now().to_rfc3339())
    .execute(state.db.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO org_policies (org_id, policy_key, policy_value, enabled) \
         VALUES ('org-2fa', 'require_passkey_or_2fa', 'true', 1)",
    )
    .execute(state.db.pool())
    .await
    .unwrap();
}

// ---- enroll / verify / status / disable ----

#[tokio::test]
async fn enroll_then_verify_enables_totp_and_the_secret_appears_exactly_once() {
    let (router, state, clock) = setup_totp_state().await;
    let account_id = account_bearer(&router, &state, "totp-alice@example.com").await;

    let secret = totp_enroll(&router, &account_id).await;

    // Status is a boolean only — no secret, and still disabled while pending.
    let (status, body) = totp_status(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], false, "{body}");
    let status_raw = serde_json::to_string(&body).unwrap();
    assert!(!status_raw.contains(&secret), "{status_raw}");

    // Confirm with the code the server's own math produces for that secret.
    let (status, body) = totp_verify(&router, &account_id, &totp_code(&clock, &secret)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], true, "{body}");
    let verify_raw = serde_json::to_string(&body).unwrap();
    assert!(!verify_raw.contains(&secret), "{verify_raw}");

    let (status, body) = totp_status(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], true, "{body}");
    assert!(
        !serde_json::to_string(&body).unwrap().contains(&secret),
        "{body}"
    );
}

#[tokio::test]
async fn enroll_is_refused_when_the_server_secret_key_is_not_configured() {
    // No `.with_totp_key(..)`: fail closed (403), never a plaintext fallback.
    let clock = TestClock::new();
    let clock_for_state = Arc::clone(&clock);
    let state = crate::state::test_state(Some(TOKEN))
        .await
        .with_clock(Arc::new(move || clock_for_state.rfc3339()));
    let router = crate::build_router(state.clone());
    let account_id = account_bearer(&router, &state, "totp-nokey@example.com").await;

    let (status, body) = send(
        router.clone(),
        bearer_request(
            "POST",
            &format!("/api/v1/accounts/{account_id}/2fa/totp/enroll"),
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(
        body.to_string().contains("PERSONA_SERVER_SECRET_KEY"),
        "{body}"
    );
}

#[tokio::test]
async fn enroll_is_forbidden_to_a_static_token_without_an_account() {
    let (router, _state, _clock) = setup_totp_state().await;
    let account_id = create_account(&router, "totp-static@example.com").await;

    // The static device token authenticates but carries no account identity: the
    // account-keyed surface refuses it, exactly like orgs / sends / emergency
    // access.
    for (method, path) in [
        (
            "POST",
            &format!("/api/v1/accounts/{account_id}/2fa/totp/enroll"),
        ),
        ("GET", &format!("/api/v1/accounts/{account_id}/2fa/")),
    ] {
        let (status, body) = send(
            router.clone(),
            request(method, path, Some(&format!("Bearer {TOKEN}")), None, ""),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }
}

#[tokio::test]
async fn disable_requires_a_valid_code_and_a_wrong_code_leaves_it_enabled() {
    let (router, state, clock) = setup_totp_state().await;
    let account_id = account_bearer(&router, &state, "totp-disable@example.com").await;
    let secret = enabled_totp(&router, &account_id, &clock).await;

    // Wrong code: refused, and the second factor stays enabled.
    let (status, body) = totp_disable(&router, &account_id, "000000").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let (_, body) = totp_status(&router, &account_id).await;
    assert_eq!(body["enabled"], true, "{body}");

    // A currently valid code removes it, and the status follows. Disable does
    // not apply the replay guard, so the enrollment-step code still works.
    let (status, body) = totp_disable(&router, &account_id, &totp_code(&clock, &secret)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], false, "{body}");
    let (_, body) = totp_status(&router, &account_id).await;
    assert_eq!(body["enabled"], false, "{body}");
}

#[tokio::test]
async fn verify_rejects_a_wrong_code_and_stays_pending() {
    let (router, state, _clock) = setup_totp_state().await;
    let account_id = account_bearer(&router, &state, "totp-wrong@example.com").await;
    let _secret = totp_enroll(&router, &account_id).await;

    let (status, body) = totp_verify(&router, &account_id, "123456").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(TotpRepository::get(&state.db, &account_id)
        .await
        .unwrap()
        .unwrap()
        .enabled_at
        .is_none());

    // A non-numeric code is a validation failure, not a bad code.
    let (status, body) = totp_verify(&router, &account_id, "not-a-code").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
}

#[tokio::test]
async fn the_stored_secret_is_ciphertext_not_plaintext() {
    let (router, state, _clock) = setup_totp_state().await;
    let account_id = account_bearer(&router, &state, "totp-rest@example.com").await;
    let secret = totp_enroll(&router, &account_id).await;

    // The secret bytes are never stored; the column holds an AES-256-GCM blob
    // (12-byte nonce ‖ ciphertext ‖ 16-byte tag).
    let blob = TotpRepository::get(&state.db, &account_id)
        .await
        .unwrap()
        .unwrap()
        .secret_ciphertext
        .unwrap();
    let stored = String::from_utf8_lossy(&blob).to_string();
    assert!(
        !stored.contains(&secret),
        "the base32 secret must not be stored in the clear: {stored:?}"
    );
    // Neither may the raw secret bytes (the plaintext under the ciphertext).
    let raw = totp::decode_base32_secret(&secret).unwrap();
    assert!(
        !blob.windows(raw.len()).any(|w| w == raw.as_slice()),
        "the raw secret must not be stored in the clear"
    );
    assert!(
        blob.len() >= 44,
        "expected nonce+ciphertext+tag, got {} bytes",
        blob.len()
    );
}

// ---- login integration: SRP verify withholds the session ----

#[tokio::test]
async fn srp_verify_with_totp_enabled_returns_a_ticket_and_no_session() {
    let (router, state, clock) = setup_totp_state().await;
    let account_id = account_bearer(&router, &state, "totp-srp@example.com").await;
    register_account_srp(&router, &account_id).await;
    enabled_totp(&router, &account_id, &clock).await;

    let (status, body, proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mfa_required"], true, "{body}");
    assert!(body["mfa_ticket"].as_str().unwrap().len() > 40, "{body}");
    assert_eq!(body["token"].as_str().unwrap_or(""), "", "{body}");
    assert_eq!(body["expires_in_secs"], 900, "{body}");
    // No session was issued at this step.
    assert_eq!(login_sessions(&state, &account_id).await, 0);

    // The SRP handshake is real: the client verifies the server proof M2.
    let server_proof = B64.decode(body["server_proof"].as_str().unwrap()).unwrap();
    let session_key = proof.verify_server(&server_proof).unwrap();
    assert!((1..=512).contains(&session_key.len()));

    // Only the ticket's SHA-256 is stored, never the ticket itself.
    let ticket = body["mfa_ticket"].as_str().unwrap().to_string();
    let stored_hash: String = sqlx::query_scalar("SELECT ticket_hash FROM mfa_tickets")
        .fetch_one(state.db.pool())
        .await
        .unwrap();
    assert_eq!(stored_hash, persona_core::auth::oidc::hash_secret(&ticket));
}

#[tokio::test]
async fn srp_verify_without_totp_issues_a_session_exactly_as_before() {
    let (router, state, _clock) = setup_totp_state().await;
    let account_id = account_bearer(&router, &state, "totp-no2fa@example.com").await;
    register_account_srp(&router, &account_id).await;

    let (status, body, _) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Additive shape: the second-factor fields are absent entirely.
    assert!(body.get("mfa_required").is_none(), "{body}");
    assert!(body.get("mfa_ticket").is_none(), "{body}");
    let token = body["token"].as_str().unwrap();
    assert!(!token.is_empty(), "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 1);
}

#[tokio::test]
async fn totp_challenge_issues_a_session_for_a_valid_code() {
    let (router, state, clock) = setup_totp_state().await;
    let account_id = account_bearer(&router, &state, "totp-challenge@example.com").await;
    register_account_srp(&router, &account_id).await;
    let secret = enabled_totp(&router, &account_id, &clock).await;
    // A fresh window for the login challenge (enroll consumed the current one).
    clock.advance_step();

    let (status, body, _) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ticket = body["mfa_ticket"].as_str().unwrap().to_string();

    // Wrong code: refused, no session — and the one-shot ticket is consumed,
    // so guessing cannot be repeated against the same login attempt.
    let (status, body) = totp_challenge(&router, &account_id, &ticket, "654321").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 0);
    assert_eq!(
        pending_tickets(&state).await,
        0,
        "a failed code consumes the ticket"
    );

    // A fresh attempt, completed with the right code, issues the session the
    // SRP step withheld.
    let (status, body, _) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ticket = body["mfa_ticket"].as_str().unwrap().to_string();
    let (status, body) =
        totp_challenge(&router, &account_id, &ticket, &totp_code(&clock, &secret)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body["token"].as_str().unwrap().is_empty(), "{body}");
    assert_eq!(body["expires_in_secs"], 900, "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 1);
    assert_eq!(pending_tickets(&state).await, 0);
}

#[tokio::test]
async fn totp_challenge_refuses_replays_and_bad_tickets_with_one_shape() {
    let (router, state, clock) = setup_totp_state().await;
    let account_id = account_bearer(&router, &state, "totp-replay@example.com").await;
    register_account_srp(&router, &account_id).await;
    let secret = enabled_totp(&router, &account_id, &clock).await;
    clock.advance_step();
    let code = totp_code(&clock, &secret);

    // An unknown ticket.
    let (status, unknown) = totp_challenge(&router, &account_id, "no-such-ticket", &code).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{unknown}");

    // An expired ticket: the one-shot UPDATE refuses it on expiry.
    let hash = persona_core::auth::oidc::hash_secret("expired-ticket");
    sqlx::query(
        "INSERT INTO mfa_tickets (ticket_hash, account_id, expires_at) \
         VALUES (?, ?, '2020-01-01T00:00:00Z')",
    )
    .bind(hash)
    .bind(&account_id)
    .execute(state.db.pool())
    .await
    .unwrap();
    let (status, expired) = totp_challenge(&router, &account_id, "expired-ticket", &code).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{expired}");

    // Every refusal is byte-identical: no existence or expiry oracle.
    assert_eq!(
        serde_json::to_string(&unknown).unwrap(),
        serde_json::to_string(&expired).unwrap()
    );

    // A good ticket, consumed first for real.
    let (status, body, _) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ticket = body["mfa_ticket"].as_str().unwrap().to_string();
    let (status, body) = totp_challenge(&router, &account_id, &ticket, &code).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 1);

    // Reusing the same ticket: refused with the identical 401, no second session.
    let (status, reused) = totp_challenge(&router, &account_id, &ticket, &code).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{reused}");
    assert_eq!(
        serde_json::to_string(&unknown).unwrap(),
        serde_json::to_string(&reused).unwrap()
    );
    assert_eq!(login_sessions(&state, &account_id).await, 1);

    // Replay protection: a fresh ticket with the same code is refused — the
    // persisted time-step guard already accepted this window.
    let (status, body, _) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let second = body["mfa_ticket"].as_str().unwrap().to_string();
    let (status, body) = totp_challenge(&router, &account_id, &second, &code).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 1);
}

// ---- organization policy ----

#[tokio::test]
async fn org_policy_refuses_a_password_only_login_without_totp() {
    let (router, state, _clock) = setup_totp_state().await;
    let account_id = account_bearer(&router, &state, "totp-org@example.com").await;
    register_account_srp(&router, &account_id).await;
    enable_org_policy(&state, &account_id).await;

    let (status, body, _) = srp_login(&router, &account_id).await;
    // A distinct error: nothing to verify, so no session and no MFA ticket.
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body.to_string()
            .contains("two-factor authentication is required"),
        "{body}"
    );
    assert_eq!(login_sessions(&state, &account_id).await, 0);
    let tickets: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mfa_tickets")
        .fetch_one(state.db.pool())
        .await
        .unwrap();
    assert_eq!(tickets, 0, "a refused login must not mint a ticket");
}

#[tokio::test]
async fn org_policy_is_satisfied_by_totp_and_by_a_passkey_login() {
    let (router, state, clock) = setup_totp_state().await;
    let account_id = account_bearer(&router, &state, "totp-org-ok@example.com").await;
    register_account_srp(&router, &account_id).await;
    let reg = register_account_passkey(&router, &account_id).await;
    enable_org_policy(&state, &account_id).await;

    // With TOTP enabled the same password login gets a ticket, not a refusal.
    enabled_totp(&router, &account_id, &clock).await;
    let (status, body, _) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mfa_required"], true, "{body}");

    // A passkey login is itself a strong factor: the policy does not touch it.
    let passkey_id = B64URL.encode(&reg.credential_id);
    let (client_data, out) = login_options_and_assert(&router, &account_id, &reg).await;
    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/accounts/{account_id}/sessions"),
            &assertion_body(&passkey_id, &client_data, &out),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        !body["session_token"].as_str().unwrap().is_empty(),
        "{body}"
    );
}
