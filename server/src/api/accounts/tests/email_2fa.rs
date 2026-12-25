//! MT-RT-001d (DR-10) integration tests: the email-code second factor.
//!
//! Mirrors `totp_2fa.rs` — a pinned clock, a real account session fixture and
//! real endpoint calls — plus the loopback mock SMTP server from
//! `mail::test_support` to capture the outgoing conversation. The server mints
//! and mails the code in the login round itself (the user cannot know it
//! otherwise), so the tests read the code out of the captured mail exactly the
//! way a user reads it out of their mailbox.

use super::totp_2fa::{
    account_bearer, enable_org_policy, login_sessions, pending_tickets, setup_totp_state,
    srp_login, totp_code, totp_enroll, totp_verify, TestClock, ACCOUNT_TOK,
};
use super::*;
use crate::db::repo::MAX_EMAIL_OTP_ATTEMPTS;
use crate::mail::test_support::{mock_config, spawn_mock_smtp, SmtpCapture};
use crate::state::AppState;
use serde_json::Value;
use std::sync::Arc;

type TestState = AppState;

const EMAIL_ENROLL: &str = "/api/v1/accounts/{account_id}/2fa/email/enroll";
const EMAIL_VERIFY: &str = "/api/v1/accounts/{account_id}/2fa/email/verify";
const EMAIL_STATUS: &str = "/api/v1/accounts/{account_id}/2fa/email";
const EMAIL_CHALLENGE: &str = "/api/v1/accounts/{account_id}/2fa/email/challenge";

/// The marker the mail body must never carry, even though the account row does.
const VAULT_MARKER: &str = "SECRET-VAULT-ENVELOPE-9f31c2ab";

/// The SMTP claim happens at dispatch, not at enrollment: an SMTP-unconfigured
/// server can also be modeled by clearing the transport after enroll.
async fn setup_with_smtp() -> (axum::Router, TestState, Arc<TestClock>, SmtpCapture) {
    let capture = spawn_mock_smtp().await;
    let (_base, state, clock) = setup_totp_state().await;
    let smtp_state = state.clone().with_smtp(mock_config(capture.addr.port()));
    (crate::build_router(smtp_state), state, clock, capture)
}

/// Starts a mock SMTP server and attaches it to a state that has no transport:
/// `dispatch_account_mail` still reports "not sent" here (SMTP absent), which is
/// exactly the fail-closed path.
async fn setup_without_smtp() -> (axum::Router, TestState, Arc<TestClock>) {
    setup_totp_state().await
}

fn bearer_request(method: &str, uri: &str, body: &str) -> axum::http::Request<String> {
    request(
        method,
        uri,
        Some(&format!("Bearer {ACCOUNT_TOK}")),
        Some("application/json"),
        body,
    )
}

async fn email_enroll(router: &axum::Router, account_id: &str) -> (StatusCode, Value) {
    send(
        router.clone(),
        bearer_request(
            "POST",
            &EMAIL_ENROLL.replace("{account_id}", account_id),
            "",
        ),
    )
    .await
}

async fn email_verify(router: &axum::Router, account_id: &str, code: &str) -> (StatusCode, Value) {
    send(
        router.clone(),
        bearer_request(
            "POST",
            &EMAIL_VERIFY.replace("{account_id}", account_id),
            &json!({"code": code}).to_string(),
        ),
    )
    .await
}

async fn email_status(router: &axum::Router, account_id: &str) -> (StatusCode, Value) {
    send(
        router.clone(),
        bearer_request("GET", &EMAIL_STATUS.replace("{account_id}", account_id), ""),
    )
    .await
}

async fn email_challenge(
    router: &axum::Router,
    account_id: &str,
    mfa_ticket: &str,
    code: &str,
) -> (StatusCode, Value) {
    send(
        router.clone(),
        request(
            "POST",
            &EMAIL_CHALLENGE.replace("{account_id}", account_id),
            None,
            Some("application/json"),
            &json!({"mfa_ticket": mfa_ticket, "code": code}).to_string(),
        ),
    )
    .await
}

const CODE_MARKER: &str = "Your Persona login code is ";

/// Every 6-digit code present in a captured SMTP conversation, in order.
fn extract_codes(transcript: &str) -> Vec<String> {
    let mut codes = Vec::new();
    let mut rest = transcript;
    while let Some(at) = rest.find(CODE_MARKER) {
        let after = &rest[at + CODE_MARKER.len()..];
        let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
        assert_eq!(digits.len(), 6, "malformed code line: {after}");
        codes.push(digits);
        rest = after;
    }
    codes
}

/// Waits until the conversation holds more than `before` codes, returning the
/// newest. Mail dispatch is fire-and-forget, so this is the synchronization
/// point instead of a fixed sleep.
async fn next_code(capture: &SmtpCapture, before: usize) -> String {
    for _ in 0..100 {
        let codes = extract_codes(&capture.transcript().await);
        if codes.len() > before {
            return codes.last().unwrap().clone();
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("no new code mail within ~2s");
}

/// Enrolls and confirms the email factor, returning the code that confirmed it.
async fn enabled_email(router: &axum::Router, account_id: &str, capture: &SmtpCapture) -> String {
    let (status, body) = email_enroll(router, account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["sent"], true, "{body}");
    let code = next_code(capture, 0).await;
    let (status, body) = email_verify(router, account_id, &code).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    code
}

async fn stored_code_row(state: &TestState, account_id: &str) -> (String, i64, Option<String>) {
    state
        .db
        .query_as::<(String, i64, Option<String>)>(
            "SELECT code_hash, attempts, consumed_at FROM account_email_otp \
             WHERE account_id = ? ORDER BY created_at DESC LIMIT 1",
        )
        .bind(account_id)
        .fetch_one(state.db.pool())
        .await
        .unwrap()
}

// ---- enroll ----

#[tokio::test]
async fn enroll_mails_a_six_digit_code_to_the_account_email() {
    let (router, state, _clock, capture) = setup_with_smtp().await;
    let account_id = account_bearer(&router, &state, "email-alice@example.com").await;
    // The account row carries a marker the body must never quote.
    sqlx::query("UPDATE accounts SET display_name = ? WHERE id = ?")
        .bind(VAULT_MARKER)
        .bind(&account_id)
        .execute(state.db.pool())
        .await
        .unwrap();

    let (status, body) = email_enroll(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["sent"], true, "{body}");
    // The code is not in the response: it lives in the mailbox.
    assert!(body.get("code").is_none(), "{body}");

    let transcript = capture.transcript().await;
    let codes = extract_codes(&transcript);
    assert_eq!(codes.len(), 1, "exactly one code mail: {transcript}");
    let code = &codes[0];
    assert!(code.chars().all(|c| c.is_ascii_digit()), "{code}");
    assert_eq!(code.len(), 6, "{code}");
    assert!(
        transcript.contains("RCPT TO:<email-alice@example.com>"),
        "the code must go to the account's email: {transcript}"
    );
    assert!(
        transcript.contains("Your Persona login code"),
        "subject missing: {transcript}"
    );
    assert!(
        !transcript.contains(VAULT_MARKER),
        "the account marker must never appear in mail: {transcript}"
    );
    assert!(
        !transcript.contains(TOKEN),
        "the static server token must never appear in mail: {transcript}"
    );

    // Pending, not enabled, until the code is presented.
    let (status, body) = email_status(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], false, "{body}");
}

#[tokio::test]
async fn enroll_without_smtp_is_503() {
    let (router, state, _clock) = setup_without_smtp().await;
    let account_id = account_bearer(&router, &state, "email-nosmtp@example.com").await;

    let (status, body) = email_enroll(&router, &account_id).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "two_factor_unavailable", "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("PERSONA_SMTP_HOST"),
        "{body}"
    );
    // Fail closed: nothing was stored, so nothing is redeemable.
    let rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM account_email_otp WHERE account_id = ?")
            .bind(&account_id)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    assert_eq!(rows, 0);
}

#[tokio::test]
async fn enroll_without_an_email_address_is_refused() {
    let (router, state, _clock, _capture) = setup_with_smtp().await;
    let account_id = account_bearer(&router, &state, "plain-username-no-email").await;

    let (status, body) = email_enroll(&router, &account_id).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"]["code"], "absent", "{body}");
    let rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM account_email_2fa WHERE account_id = ?")
            .bind(&account_id)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    assert_eq!(rows, 0, "a refused enroll must not create a state row");
}

#[tokio::test]
async fn enroll_when_totp_is_already_enabled_is_409() {
    let (router, state, clock, _capture) = setup_with_smtp().await;
    let account_id = account_bearer(&router, &state, "email-totp-conflict@example.com").await;
    let secret = totp_enroll(&router, &account_id).await;
    let (status, body) = totp_verify(&router, &account_id, &totp_code(&clock, &secret)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = email_enroll(&router, &account_id).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "conflict", "{body}");
}

// ---- verify ----

#[tokio::test]
async fn verify_with_the_mailed_code_activates_the_factor() {
    let (router, state, _clock, capture) = setup_with_smtp().await;
    let account_id = account_bearer(&router, &state, "email-verify@example.com").await;

    let (status, body) = email_enroll(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let code = next_code(&capture, 0).await;

    // The stored form is a hash, never the code itself.
    let (hash, attempts, consumed) = stored_code_row(&state, &account_id).await;
    assert_ne!(hash, code);
    assert!(
        hash.starts_with("$argon2id$"),
        "expected an Argon2id PHC hash: {hash}"
    );
    assert_eq!(attempts, 0);
    assert!(consumed.is_none());

    let (status, body) = email_verify(&router, &account_id, &code).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], true, "{body}");
    assert!(
        !serde_json::to_string(&body).unwrap().contains(&code),
        "the code must not be echoed back"
    );

    let (status, body) = email_status(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], true, "{body}");

    // The generic status endpoint sees both factors too, and names the live one.
    let (status, body) = send(
        router.clone(),
        bearer_request("GET", &format!("/api/v1/accounts/{account_id}/2fa/"), ""),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], true, "{body}");
    assert_eq!(body["totp"], false, "{body}");
    assert_eq!(body["email"], true, "{body}");
}

#[tokio::test]
async fn verify_rejects_a_wrong_code_and_stays_pending() {
    let (router, state, _clock, capture) = setup_with_smtp().await;
    let account_id = account_bearer(&router, &state, "email-wrong@example.com").await;
    let (status, _body) = email_enroll(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK);
    let code = next_code(&capture, 0).await;

    let (status, body) = email_verify(&router, &account_id, "000000").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"]["code"], "unauthorized", "{body}");
    let (_, attempts, consumed) = stored_code_row(&state, &account_id).await;
    assert_eq!(attempts, 1, "a wrong code records one attempt");
    assert!(consumed.is_none(), "a wrong code must not consume the row");

    // Still pending — the right code activates it.
    let (status, body) = email_status(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], false, "{body}");
    let (status, body) = email_verify(&router, &account_id, &code).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // A malformed code is a validation failure, not a bad code.
    let (status, body) = email_verify(&router, &account_id, "not-a-code").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
}

#[tokio::test]
async fn too_many_wrong_codes_burn_the_code_even_for_the_right_code() {
    let (router, state, _clock, capture) = setup_with_smtp().await;
    let account_id = account_bearer(&router, &state, "email-burn@example.com").await;
    let (status, _body) = email_enroll(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK);
    let code = next_code(&capture, 0).await;

    for _ in 0..MAX_EMAIL_OTP_ATTEMPTS {
        let (status, _body) = email_verify(&router, &account_id, "999999").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (_, attempts, consumed) = stored_code_row(&state, &account_id).await;
    assert_eq!(attempts, MAX_EMAIL_OTP_ATTEMPTS);
    assert!(consumed.is_none(), "the burned row stays unconsumed");

    // The cap is reached: the correct code is refused too, and the factor never
    // activates.
    let (status, body) = email_verify(&router, &account_id, &code).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let (status, body) = email_status(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], false, "{body}");
}

#[tokio::test]
async fn a_consumed_code_cannot_be_replayed() {
    let (router, state, _clock, capture) = setup_with_smtp().await;
    let account_id = account_bearer(&router, &state, "email-replay@example.com").await;
    let code = enabled_email(&router, &account_id, &capture).await;
    let _ = state;

    // The enrollment code was consumed to enable the factor; presenting it again
    // is refused (the factor is live, so a second verification is a 409 and the
    // consumed row can never be reused).
    let (status, body) = email_verify(&router, &account_id, &code).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
}

#[tokio::test]
async fn a_second_enrollment_supersedes_the_previous_code() {
    let (router, state, _clock, capture) = setup_with_smtp().await;
    let account_id = account_bearer(&router, &state, "email-resend@example.com").await;

    let (status, _body) = email_enroll(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK);
    let first = next_code(&capture, 0).await;

    let (status, _body) = email_enroll(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK);
    let second = next_code(&capture, 1).await;

    // Only the newest code is live: the earlier mail is dead.
    let (status, body) = email_verify(&router, &account_id, &first).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let (status, body) = email_verify(&router, &account_id, &second).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

// ---- login integration: SRP verify mints + mails, the challenge redeems ----

#[tokio::test]
async fn srp_verify_with_email_2fa_returns_a_ticket_and_mails_a_code() {
    let (router, state, _clock, capture) = setup_with_smtp().await;
    let account_id = account_bearer(&router, &state, "email-srp@example.com").await;
    register_account_srp(&router, &account_id).await;
    let _enrollment_code = enabled_email(&router, &account_id, &capture).await;

    let (status, body, proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mfa_required"], true, "{body}");
    assert!(body["mfa_ticket"].as_str().unwrap().len() > 40, "{body}");
    assert_eq!(body["token"].as_str().unwrap_or(""), "", "{body}");
    assert_eq!(body["expires_in_secs"], 900, "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 0);

    // A fresh code was mailed in this very round — the second mail in the
    // conversation.
    let login_code = next_code(&capture, 1).await;
    let raw = serde_json::to_string(&body).unwrap();
    assert!(
        !raw.contains(&login_code),
        "the code must never appear in the SRP response: {raw}"
    );

    // The SRP proof M2 is genuine in the mfa_required branch too.
    let server_proof = B64.decode(body["server_proof"].as_str().unwrap()).unwrap();
    let session_key = proof.verify_server(&server_proof).unwrap();
    assert!((1..=512).contains(&session_key.len()));
}

#[tokio::test]
async fn email_challenge_issues_a_session_for_the_login_code() {
    let (router, state, _clock, capture) = setup_with_smtp().await;
    let account_id = account_bearer(&router, &state, "email-challenge@example.com").await;
    register_account_srp(&router, &account_id).await;
    let _enrollment_code = enabled_email(&router, &account_id, &capture).await;

    let (status, body, _proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ticket = body["mfa_ticket"].as_str().unwrap().to_string();
    let _code = next_code(&capture, 1).await;

    // Wrong code: refused, no session — and the one-shot ticket is consumed, so
    // guessing cannot be repeated against the same login attempt.
    let (status, body) = email_challenge(&router, &account_id, &ticket, "654321").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 0);
    assert_eq!(
        pending_tickets(&state).await,
        0,
        "a failed code consumes the ticket"
    );

    // A fresh attempt, completed with the right code, issues the session the
    // SRP step withheld.
    let (status, body, _proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ticket = body["mfa_ticket"].as_str().unwrap().to_string();
    let code = next_code(&capture, 2).await;
    let (status, body) = email_challenge(&router, &account_id, &ticket, &code).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body["token"].as_str().unwrap().is_empty(), "{body}");
    assert_eq!(body["expires_in_secs"], 900, "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 1);
    assert_eq!(pending_tickets(&state).await, 0);
}

#[tokio::test]
async fn email_challenge_refuses_replays_and_bad_tickets_with_one_shape() {
    let (router, state, _clock, capture) = setup_with_smtp().await;
    let account_id = account_bearer(&router, &state, "email-replay-ticket@example.com").await;
    register_account_srp(&router, &account_id).await;
    let _enrollment_code = enabled_email(&router, &account_id, &capture).await;
    let (status, body, _proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let code = next_code(&capture, 1).await;

    // An unknown ticket.
    let (status, unknown) = email_challenge(&router, &account_id, "no-such-ticket", &code).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{unknown}");

    // An expired ticket: the one-shot UPDATE refuses it on expiry.
    let hash = persona_core::auth::oidc::hash_secret("expired-email-ticket");
    sqlx::query(
        "INSERT INTO mfa_tickets (ticket_hash, account_id, expires_at) \
         VALUES (?, ?, '2020-01-01T00:00:00Z')",
    )
    .bind(hash)
    .bind(&account_id)
    .execute(state.db.pool())
    .await
    .unwrap();
    let (status, expired) =
        email_challenge(&router, &account_id, "expired-email-ticket", &code).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{expired}");

    // Every refusal is byte-identical: no existence or expiry oracle.
    assert_eq!(
        serde_json::to_string(&unknown).unwrap(),
        serde_json::to_string(&expired).unwrap()
    );

    // A good ticket, consumed for real.
    let (status, body, _proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ticket = body["mfa_ticket"].as_str().unwrap().to_string();
    let code = next_code(&capture, 2).await;
    let (status, body) = email_challenge(&router, &account_id, &ticket, &code).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 1);

    // Reusing the same ticket: refused with the identical 401, no second session.
    let (status, reused) = email_challenge(&router, &account_id, &ticket, &code).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{reused}");
    assert_eq!(
        serde_json::to_string(&unknown).unwrap(),
        serde_json::to_string(&reused).unwrap()
    );
    assert_eq!(login_sessions(&state, &account_id).await, 1);
}

#[tokio::test]
async fn srp_verify_refuses_when_the_mail_cannot_be_dispatched_at_login() {
    let (smtp_router, state, _clock, capture) = setup_with_smtp().await;
    let account_id = account_bearer(&smtp_router, &state, "email-smtp-gone@example.com").await;
    register_account_srp(&smtp_router, &account_id).await;
    let _enrollment_code = enabled_email(&smtp_router, &account_id, &capture).await;

    // SMTP vanished between enrollment and login: the login must refuse rather
    // than issue a ticket nobody can redeem.
    let router_without_smtp = crate::build_router(state.clone());

    let (status, body, _proof) = srp_login(&router_without_smtp, &account_id).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "two_factor_unavailable", "{body}");
    assert!(body.get("mfa_ticket").is_none(), "{body}");
    assert_eq!(body["token"].as_str().unwrap_or(""), "", "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 0);
    assert_eq!(
        pending_tickets(&state).await,
        0,
        "no ticket may be minted when the code cannot be mailed"
    );
}

#[tokio::test]
async fn org_policy_is_satisfied_by_the_email_factor() {
    let (router, state, _clock, capture) = setup_with_smtp().await;
    let account_id = account_bearer(&router, &state, "email-org@example.com").await;
    register_account_srp(&router, &account_id).await;
    let _enrollment_code = enabled_email(&router, &account_id, &capture).await;
    enable_org_policy(&state, &account_id).await;

    // With the email factor enabled the same password login gets a ticket, not
    // the policy's 403.
    let (status, body, _proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mfa_required"], true, "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 0);
}

#[tokio::test]
async fn srp_verify_without_a_second_factor_is_unchanged() {
    let (router, state, _clock, _capture) = setup_with_smtp().await;
    let account_id = account_bearer(&router, &state, "email-no2fa@example.com").await;
    register_account_srp(&router, &account_id).await;

    let (status, body, _proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Additive shape: the second-factor fields are absent entirely.
    assert!(body.get("mfa_required").is_none(), "{body}");
    assert!(body.get("mfa_ticket").is_none(), "{body}");
    let token = body["token"].as_str().unwrap();
    assert!(!token.is_empty(), "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 1);
}

#[tokio::test]
async fn a_static_token_cannot_touch_the_email_factor() {
    let (router, state, _clock, _capture) = setup_with_smtp().await;
    let account_id = account_bearer(&router, &state, "email-static@example.com").await;

    for (method, path) in [
        ("POST", EMAIL_ENROLL.replace("{account_id}", &account_id)),
        ("GET", EMAIL_STATUS.replace("{account_id}", &account_id)),
    ] {
        let (status, body) = send(
            router.clone(),
            request(method, &path, Some(&format!("Bearer {TOKEN}")), None, ""),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }
}
