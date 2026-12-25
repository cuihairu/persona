//! MT-RT-001e (DR-10) integration tests: the YubiKey OTP second factor.
//!
//! Mirrors `email_2fa.rs` — a pinned clock, a real account session fixture and
//! real endpoint calls — plus the loopback mock YubiCloud from
//! `yubikey::test_support`. The server forwards the full OTP to the validator
//! and stores only the 12-character public ID; the tests read the captured
//! validation requests exactly the way the wire sees them.

use super::totp_2fa::{
    account_bearer, enable_org_policy, login_sessions, pending_tickets, setup_totp_state,
    srp_login, totp_code, totp_enroll, totp_verify, TestClock, ACCOUNT_TOK,
};
use super::*;
use crate::state::AppState;
use crate::yubikey::test_support::{
    spawn_mock_yubicloud, MockVerdict, YubiCloudCapture, GOOD_OTP, GOOD_PUBLIC_ID,
};
use serde_json::Value;
use std::sync::Arc;

type TestState = AppState;

const YUBIKEY_ENROLL: &str = "/api/v1/accounts/{account_id}/2fa/yubikey/enroll";
const YUBIKEY_STATUS: &str = "/api/v1/accounts/{account_id}/2fa/yubikey";
const YUBIKEY_CHALLENGE: &str = "/api/v1/accounts/{account_id}/2fa/yubikey/challenge";
const GENERIC_STATUS: &str = "/api/v1/accounts/{account_id}/2fa/";

/// A well-formed OTP for a *different* key: 12 v's + 32 c's. The mock would
/// reject it, but the public-ID prefix check refuses it before any network
/// call.
const WRONG_PUBLIC_OTP: &str = "vvvvvvvvvvvvcccccccccccccccccccccccccccccccc";
/// The test API key the signed mock config carries. It must never travel in
/// plaintext (only its HMAC may).
const TEST_SECRET_KEY_B64: &str = "mG5be6ZJU1qBGz24yPh/ESM3UdU=";

/// A state with the YubiKey validator attached to a loopback mock YubiCloud
/// (`signed` selects the API-key-pair configuration).
async fn setup_with_yubicloud(
    signed: bool,
) -> (axum::Router, TestState, Arc<TestClock>, YubiCloudCapture) {
    let capture = spawn_mock_yubicloud().await;
    let (_base, state, clock) = setup_totp_state().await;
    let yubikey_state = state.clone().with_yubikey(capture.config(signed));
    (crate::build_router(yubikey_state), state, clock, capture)
}

/// A state with no YubiKey validator at all: the factor is disabled
/// (fail-closed), the path production never takes but tests must pin.
async fn setup_without_yubikey() -> (axum::Router, TestState, Arc<TestClock>) {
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

async fn yubikey_enroll(router: &axum::Router, account_id: &str, otp: &str) -> (StatusCode, Value) {
    send(
        router.clone(),
        bearer_request(
            "POST",
            &YUBIKEY_ENROLL.replace("{account_id}", account_id),
            &json!({"otp": otp}).to_string(),
        ),
    )
    .await
}

async fn yubikey_status(router: &axum::Router, account_id: &str) -> (StatusCode, Value) {
    send(
        router.clone(),
        bearer_request(
            "GET",
            &YUBIKEY_STATUS.replace("{account_id}", account_id),
            "",
        ),
    )
    .await
}

async fn yubikey_challenge(
    router: &axum::Router,
    account_id: &str,
    mfa_ticket: &str,
    otp: &str,
) -> (StatusCode, Value) {
    send(
        router.clone(),
        request(
            "POST",
            &YUBIKEY_CHALLENGE.replace("{account_id}", account_id),
            None,
            Some("application/json"),
            &json!({"mfa_ticket": mfa_ticket, "otp": otp}).to_string(),
        ),
    )
    .await
}

/// Enrolls the good key (asserting the happy path), leaving the factor live.
async fn enabled_yubikey(router: &axum::Router, account_id: &str) {
    let (status, body) = yubikey_enroll(router, account_id, GOOD_OTP).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], true, "{body}");
}

/// The captured validation requests, cloned out of the mock so no lock is held
/// across an `await` point.
fn snapshot_requests(capture: &YubiCloudCapture) -> Vec<std::collections::HashMap<String, String>> {
    capture.requests.lock().unwrap().clone()
}

// ---- enroll ----

#[tokio::test]
async fn enroll_verifies_live_and_stores_only_the_public_id() {
    let (router, state, _clock, capture) = setup_with_yubicloud(false).await;
    let account_id = account_bearer(&router, &state, "yk-alice@example.com").await;

    let (status, body) = yubikey_enroll(&router, &account_id, GOOD_OTP).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], true, "{body}");
    assert_eq!(body["public_id"], GOOD_PUBLIC_ID, "{body}");
    // The full OTP never appears in the response.
    let raw = serde_json::to_string(&body).unwrap();
    assert!(!raw.contains(GOOD_OTP), "{raw}");

    // The validator saw exactly one request, carrying the full OTP (that is
    // the point of the service) — and unsigned, since no API key is set.
    let requests = snapshot_requests(&capture);
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(requests[0].get("otp").map(String::as_str), Some(GOOD_OTP));
    assert!(requests[0].contains_key("nonce"), "a nonce is always sent");
    assert!(
        !requests[0].contains_key("h"),
        "unsigned without an API key"
    );
    assert!(
        !requests[0].contains_key("id"),
        "unsigned without an API key"
    );

    // Only the 12-char public ID is stored — never the full OTP.
    let factor_id: String = sqlx::query_scalar(
        "SELECT factor_id FROM account_second_factor WHERE account_id = ? AND kind = 'yubikey'",
    )
    .bind(&account_id)
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(factor_id, GOOD_PUBLIC_ID);
    assert!(!factor_id.contains(&GOOD_OTP[12..]), "{factor_id}");

    // The per-factor and generic status endpoints both report the live factor.
    let (status, body) = yubikey_status(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], true, "{body}");
    let (status, body) = send(
        router.clone(),
        bearer_request(
            "GET",
            &GENERIC_STATUS.replace("{account_id}", &account_id),
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], true, "{body}");
    assert_eq!(body["totp"], false, "{body}");
    assert_eq!(body["email"], false, "{body}");
    assert_eq!(body["yubikey"], true, "{body}");
    assert_eq!(body["duo"], false, "{body}");
}

#[tokio::test]
async fn enroll_with_an_api_key_signs_the_request_and_never_leaks_it() {
    let (router, state, _clock, capture) = setup_with_yubicloud(true).await;
    let account_id = account_bearer(&router, &state, "yk-signed@example.com").await;

    let (status, body) = yubikey_enroll(&router, &account_id, GOOD_OTP).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let requests = snapshot_requests(&capture);
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(
        requests[0].get("id").map(String::as_str),
        Some("12345"),
        "the client id rides the request"
    );
    let signature = requests[0]
        .get("h")
        .expect("an API key pair signs every request");
    assert!(!signature.is_empty());
    // The secret key itself never travels: not as a parameter value, and its
    // base64 form appears nowhere in the captured request.
    for (key, value) in requests[0].iter() {
        assert_ne!(key, TEST_SECRET_KEY_B64);
        assert!(
            !value.contains(TEST_SECRET_KEY_B64),
            "the secret key must never appear on the wire: {key}={value}"
        );
    }
}

#[tokio::test]
async fn enroll_rejects_a_rejected_otp_and_stores_nothing() {
    let (router, state, _clock, _capture) = setup_with_yubicloud(false).await;
    let account_id = account_bearer(&router, &state, "yk-rejected@example.com").await;

    // Well-formed but not vouched for (the mock answers BAD_OTP).
    let (status, body) = yubikey_enroll(&router, &account_id, WRONG_PUBLIC_OTP).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM account_second_factor WHERE account_id = ? AND kind = 'yubikey'",
    )
    .bind(&account_id)
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(rows, 0, "a refused enroll must not create a state row");
}

#[tokio::test]
async fn enroll_with_a_malformed_otp_is_a_validation_error() {
    let (router, state, _clock, _capture) = setup_with_yubicloud(false).await;
    let account_id = account_bearer(&router, &state, "yk-malformed@example.com").await;

    for bad in ["short", "ccccccccccccvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvX"] {
        let (status, body) = yubikey_enroll(&router, &account_id, bad).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    }
}

#[tokio::test]
async fn enroll_is_refused_when_yubikey_is_not_configured() {
    let (router, state, _clock) = setup_without_yubikey().await;
    let account_id = account_bearer(&router, &state, "yk-unconfigured@example.com").await;

    let (status, body) = yubikey_enroll(&router, &account_id, GOOD_OTP).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "two_factor_unavailable", "{body}");
}

#[tokio::test]
async fn enroll_when_another_factor_is_enabled_is_409() {
    let (router, state, clock, _capture) = setup_with_yubicloud(false).await;
    let account_id = account_bearer(&router, &state, "yk-conflict@example.com").await;
    let secret = totp_enroll(&router, &account_id).await;
    let (status, body) = totp_verify(&router, &account_id, &totp_code(&clock, &secret)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = yubikey_enroll(&router, &account_id, GOOD_OTP).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "conflict", "{body}");
}

#[tokio::test]
async fn a_static_token_cannot_touch_the_yubikey_factor() {
    let (router, state, _clock, _capture) = setup_with_yubicloud(false).await;
    let account_id = account_bearer(&router, &state, "yk-static@example.com").await;

    for (method, path) in [
        ("POST", YUBIKEY_ENROLL.replace("{account_id}", &account_id)),
        ("GET", YUBIKEY_STATUS.replace("{account_id}", &account_id)),
    ] {
        let (status, body) = send(
            router.clone(),
            request(method, &path, Some(&format!("Bearer {TOKEN}")), None, ""),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }
}

// ---- login integration ----

#[tokio::test]
async fn srp_verify_with_yubikey_enabled_returns_a_ticket_and_no_session() {
    let (router, state, _clock, _capture) = setup_with_yubicloud(false).await;
    let account_id = account_bearer(&router, &state, "yk-srp@example.com").await;
    register_account_srp(&router, &account_id).await;
    enabled_yubikey(&router, &account_id).await;

    let (status, body, proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mfa_required"], true, "{body}");
    assert!(body["mfa_ticket"].as_str().unwrap().len() > 40, "{body}");
    assert_eq!(body["token"].as_str().unwrap_or(""), "", "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 0);

    // The SRP proof M2 is genuine in the mfa_required branch too.
    let server_proof = B64.decode(body["server_proof"].as_str().unwrap()).unwrap();
    let session_key = proof.verify_server(&server_proof).unwrap();
    assert!((1..=512).contains(&session_key.len()));
}

#[tokio::test]
async fn challenge_issues_a_session_for_a_valid_otp() {
    let (router, state, _clock, capture) = setup_with_yubicloud(false).await;
    let account_id = account_bearer(&router, &state, "yk-challenge@example.com").await;
    register_account_srp(&router, &account_id).await;
    enabled_yubikey(&router, &account_id).await;

    let (status, body, _proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ticket = body["mfa_ticket"].as_str().unwrap().to_string();

    let (status, body) = yubikey_challenge(&router, &account_id, &ticket, GOOD_OTP).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body["token"].as_str().unwrap().is_empty(), "{body}");
    assert_eq!(body["expires_in_secs"], 900, "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 1);
    assert_eq!(pending_tickets(&state).await, 0);

    // The full OTP reached the validator twice (enroll + challenge) and lives
    // in no database row.
    assert_eq!(capture.otps().len(), 2);
    let rows: Vec<String> =
        sqlx::query_scalar("SELECT factor_id FROM account_second_factor WHERE account_id = ?")
            .bind(&account_id)
            .fetch_all(state.db.pool())
            .await
            .unwrap();
    assert!(rows.iter().all(|id| id.len() == 12), "{rows:?}");
}

#[tokio::test]
async fn challenge_refuses_a_wrong_public_id_before_any_network_call() {
    let (router, state, _clock, capture) = setup_with_yubicloud(false).await;
    let account_id = account_bearer(&router, &state, "yk-wrongkey@example.com").await;
    register_account_srp(&router, &account_id).await;
    enabled_yubikey(&router, &account_id).await;

    let (status, body, _proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ticket = body["mfa_ticket"].as_str().unwrap().to_string();
    let calls_before = snapshot_requests(&capture).len();

    let (status, body) = yubikey_challenge(&router, &account_id, &ticket, WRONG_PUBLIC_OTP).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 0);
    assert_eq!(
        snapshot_requests(&capture).len(),
        calls_before,
        "the prefix check refuses offline — the validator is never asked"
    );
}

#[tokio::test]
async fn challenge_refuses_a_validator_rejection_with_the_uniform_401() {
    let (router, state, _clock, capture) = setup_with_yubicloud(false).await;
    let account_id = account_bearer(&router, &state, "yk-badstatus@example.com").await;
    register_account_srp(&router, &account_id).await;
    enabled_yubikey(&router, &account_id).await;
    *capture.verdict.lock().unwrap() = MockVerdict::BadOtp;

    let (status, body, _proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ticket = body["mfa_ticket"].as_str().unwrap().to_string();

    // status != OK from the validator is a refusal, never a fallback.
    let (status, body) = yubikey_challenge(&router, &account_id, &ticket, GOOD_OTP).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 0);

    // A cross-wired answer (status=OK with a wrong OTP echo) is refused too.
    *capture.verdict.lock().unwrap() = MockVerdict::WrongEcho;
    let (status, body, _proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ticket = body["mfa_ticket"].as_str().unwrap().to_string();
    let (status, body) = yubikey_challenge(&router, &account_id, &ticket, GOOD_OTP).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 0);
}

#[tokio::test]
async fn challenge_fails_closed_when_the_validator_is_unreachable() {
    let (router, state, _clock, _capture) = setup_with_yubicloud(false).await;
    let account_id = account_bearer(&router, &state, "yk-outage@example.com").await;
    register_account_srp(&router, &account_id).await;
    enabled_yubikey(&router, &account_id).await;

    // The validator vanished between enrollment and login: the challenge must
    // refuse (503, fail closed) rather than fall back to anything.
    let dead_config = crate::yubikey::YubikeyConfig {
        verify_url: "http://127.0.0.1:1/wsapi/2.0/verify".to_string(),
        client_id: None,
        secret_key: None,
    };
    let dead_router = crate::build_router(state.clone().with_yubikey(dead_config));

    let (status, body, _proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ticket = body["mfa_ticket"].as_str().unwrap().to_string();

    let (status, body) = yubikey_challenge(&dead_router, &account_id, &ticket, GOOD_OTP).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "two_factor_unavailable", "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 0);
}

#[tokio::test]
async fn challenge_refuses_replays_and_bad_tickets_with_one_shape() {
    let (router, state, _clock, _capture) = setup_with_yubicloud(false).await;
    let account_id = account_bearer(&router, &state, "yk-replay@example.com").await;
    register_account_srp(&router, &account_id).await;
    enabled_yubikey(&router, &account_id).await;

    // An unknown ticket.
    let (status, unknown) =
        yubikey_challenge(&router, &account_id, "no-such-ticket", GOOD_OTP).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{unknown}");

    // An expired ticket: the one-shot UPDATE refuses it on expiry.
    let hash = persona_core::auth::oidc::hash_secret("expired-yubikey-ticket");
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
        yubikey_challenge(&router, &account_id, "expired-yubikey-ticket", GOOD_OTP).await;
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
    let (status, body) = yubikey_challenge(&router, &account_id, &ticket, GOOD_OTP).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 1);

    // Reusing the same ticket: refused with the identical 401, no second session.
    let (status, reused) = yubikey_challenge(&router, &account_id, &ticket, GOOD_OTP).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{reused}");
    assert_eq!(
        serde_json::to_string(&unknown).unwrap(),
        serde_json::to_string(&reused).unwrap()
    );
    assert_eq!(login_sessions(&state, &account_id).await, 1);
}

// ---- organization policy ----

#[tokio::test]
async fn org_policy_is_satisfied_by_the_yubikey_factor() {
    let (router, state, _clock, _capture) = setup_with_yubicloud(false).await;
    let account_id = account_bearer(&router, &state, "yk-org@example.com").await;
    register_account_srp(&router, &account_id).await;
    enabled_yubikey(&router, &account_id).await;
    enable_org_policy(&state, &account_id).await;

    // With the YubiKey factor enabled the same password login gets a ticket,
    // not the policy's 403.
    let (status, body, _proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mfa_required"], true, "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 0);
}
