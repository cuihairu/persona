//! MT-RT-001e (DR-10) integration tests: the Duo Security second factor.
//!
//! Mirrors `email_2fa.rs` — a pinned clock, a real account session fixture and
//! real endpoint calls — plus the loopback mock Duo API host from
//! `duo::test_support`. The mock answers passcodes by value, simulates an
//! upstream error for one reserved code, and plays the async push script
//! (first `auth_status` poll `waiting`, later polls `allow`).

use super::totp_2fa::{
    account_bearer, enable_org_policy, login_sessions, pending_tickets, setup_totp_state,
    srp_login, totp_code, totp_enroll, totp_verify, TestClock, ACCOUNT_TOK,
};
use super::*;
use crate::duo::test_support::{
    spawn_mock_duo, DuoCapture, BAD_PASSCODE, ERROR_PASSCODE, GOOD_PASSCODE,
};
use crate::state::AppState;
use serde_json::Value;
use std::sync::Arc;

type TestState = AppState;

const DUO_ENROLL: &str = "/api/v1/accounts/{account_id}/2fa/duo/enroll";
const DUO_STATUS: &str = "/api/v1/accounts/{account_id}/2fa/duo";
const DUO_CHALLENGE: &str = "/api/v1/accounts/{account_id}/2fa/duo/challenge";
const GENERIC_STATUS: &str = "/api/v1/accounts/{account_id}/2fa/";

/// The test secret key the mock config carries. Only its HMAC-SHA512 may
/// travel; the key itself must never appear on the wire.
const TEST_SKEY: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

/// A state with the Duo client attached to a loopback mock API host.
async fn setup_with_duo() -> (axum::Router, TestState, Arc<TestClock>, DuoCapture) {
    let capture = spawn_mock_duo().await;
    let (_base, state, clock) = setup_totp_state().await;
    let duo_state = state.clone().with_duo(capture.config());
    (crate::build_router(duo_state), state, clock, capture)
}

/// A state with no Duo client at all: the factor is disabled (fail-closed).
async fn setup_without_duo() -> (axum::Router, TestState, Arc<TestClock>) {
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

async fn duo_enroll(
    router: &axum::Router,
    account_id: &str,
    username: Option<&str>,
) -> (StatusCode, Value) {
    let body = match username {
        Some(u) => json!({"username": u}).to_string(),
        None => "{}".to_string(),
    };
    send(
        router.clone(),
        bearer_request(
            "POST",
            &DUO_ENROLL.replace("{account_id}", account_id),
            &body,
        ),
    )
    .await
}

async fn duo_challenge(
    router: &axum::Router,
    account_id: &str,
    mfa_ticket: &str,
    code: Option<&str>,
) -> (StatusCode, Value) {
    let body = match code {
        Some(c) => json!({"mfa_ticket": mfa_ticket, "code": c}).to_string(),
        None => json!({"mfa_ticket": mfa_ticket}).to_string(),
    };
    send(
        router.clone(),
        request(
            "POST",
            &DUO_CHALLENGE.replace("{account_id}", account_id),
            None,
            Some("application/json"),
            &body,
        ),
    )
    .await
}

/// Enrolls Duo with the default username mapping, asserting the happy path.
async fn enabled_duo(router: &axum::Router, account_id: &str) {
    let (status, body) = duo_enroll(router, account_id, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], true, "{body}");
}

// ---- enroll ----

#[tokio::test]
async fn enroll_stores_the_username_mapping_defaulted_to_the_account_email() {
    let (router, state, _clock, _capture) = setup_with_duo().await;
    let account_id = account_bearer(&router, &state, "duo-alice@example.com").await;

    let (status, body) = duo_enroll(&router, &account_id, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], true, "{body}");
    assert_eq!(body["username"], "duo-alice@example.com", "{body}");

    let (factor_id, enabled_at): (String, Option<String>) = sqlx::query_as(
        "SELECT factor_id, enabled_at FROM account_second_factor \
         WHERE account_id = ? AND kind = 'duo'",
    )
    .bind(&account_id)
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(factor_id, "duo-alice@example.com");
    assert!(enabled_at.is_some(), "duo enrolls enabled");

    // The per-factor and generic status endpoints both report the live factor.
    let (status, body) = send(
        router.clone(),
        bearer_request("GET", &DUO_STATUS.replace("{account_id}", &account_id), ""),
    )
    .await;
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
    assert_eq!(body["yubikey"], false, "{body}");
    assert_eq!(body["duo"], true, "{body}");
}

#[tokio::test]
async fn enroll_accepts_an_explicit_username_override() {
    let (router, state, _clock, _capture) = setup_with_duo().await;
    let account_id = account_bearer(&router, &state, "duo-override@example.com").await;

    let (status, body) = duo_enroll(&router, &account_id, Some("corp-bob")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["username"], "corp-bob", "{body}");
    let factor_id: String = sqlx::query_scalar(
        "SELECT factor_id FROM account_second_factor WHERE account_id = ? AND kind = 'duo'",
    )
    .bind(&account_id)
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(factor_id, "corp-bob");
}

#[tokio::test]
async fn enroll_is_refused_when_duo_is_not_configured() {
    let (router, state, _clock) = setup_without_duo().await;
    let account_id = account_bearer(&router, &state, "duo-unconfigured@example.com").await;

    let (status, body) = duo_enroll(&router, &account_id, None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "two_factor_unavailable", "{body}");
    let rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM account_second_factor WHERE account_id = ? AND kind = 'duo'",
    )
    .bind(&account_id)
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(rows, 0, "a refused enroll must not create a state row");
}

#[tokio::test]
async fn enroll_when_another_factor_is_enabled_is_409() {
    let (router, state, clock, _capture) = setup_with_duo().await;
    let account_id = account_bearer(&router, &state, "duo-conflict@example.com").await;
    let secret = totp_enroll(&router, &account_id).await;
    let (status, body) = totp_verify(&router, &account_id, &totp_code(&clock, &secret)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = duo_enroll(&router, &account_id, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "conflict", "{body}");
}

#[tokio::test]
async fn a_static_token_cannot_touch_the_duo_factor() {
    let (router, state, _clock, _capture) = setup_with_duo().await;
    let account_id = account_bearer(&router, &state, "duo-static@example.com").await;

    for (method, path) in [
        ("POST", DUO_ENROLL.replace("{account_id}", &account_id)),
        ("GET", DUO_STATUS.replace("{account_id}", &account_id)),
    ] {
        let (status, body) = send(
            router.clone(),
            request(method, &path, Some(&format!("Bearer {TOKEN}")), None, ""),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }
}

// ---- login integration: passcode ----

#[tokio::test]
async fn srp_verify_with_duo_enabled_returns_a_ticket_and_no_session() {
    let (router, state, _clock, _capture) = setup_with_duo().await;
    let account_id = account_bearer(&router, &state, "duo-srp@example.com").await;
    register_account_srp(&router, &account_id).await;
    enabled_duo(&router, &account_id).await;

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
async fn passcode_allow_issues_a_session_and_the_request_is_signed() {
    let (router, state, _clock, capture) = setup_with_duo().await;
    let account_id = account_bearer(&router, &state, "duo-passcode@example.com").await;
    register_account_srp(&router, &account_id).await;
    enabled_duo(&router, &account_id).await;

    let (status, body, _proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ticket = body["mfa_ticket"].as_str().unwrap().to_string();

    let (status, body) = duo_challenge(&router, &account_id, &ticket, Some(GOOD_PASSCODE)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body["token"].as_str().unwrap().is_empty(), "{body}");
    assert_eq!(body["expires_in_secs"], 900, "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 1);
    assert_eq!(pending_tickets(&state).await, 0);

    // The mock saw one signed passcode auth call for the enrolled username.
    let captured = capture.captured();
    assert_eq!(captured.len(), 1, "{captured:?}");
    let call = &captured[0];
    assert_eq!(
        call.params.get("factor").map(String::as_str),
        Some("passcode")
    );
    assert_eq!(
        call.params.get("username").map(String::as_str),
        Some("duo-passcode@example.com")
    );
    assert_eq!(
        call.params.get("passcode").map(String::as_str),
        Some(GOOD_PASSCODE)
    );
    let authorization = call
        .authorization
        .as_deref()
        .expect("every Duo call is signed");
    assert!(authorization.starts_with("Basic "), "{authorization}");
    assert!(call.date.is_some(), "the Date header rides the signature");
    // The secret key itself never travels: not in the params, not in the
    // Authorization header (only its HMAC-SHA512 does).
    for (key, value) in &call.params {
        assert!(
            !value.contains(TEST_SKEY) && key.as_str() != TEST_SKEY,
            "the secret key must never appear on the wire: {key}={value}"
        );
    }
    assert!(
        !authorization.contains(TEST_SKEY),
        "the Authorization header carries only the HMAC: {authorization}"
    );
}

#[tokio::test]
async fn passcode_deny_is_the_uniform_401() {
    let (router, state, _clock, _capture) = setup_with_duo().await;
    let account_id = account_bearer(&router, &state, "duo-deny@example.com").await;
    register_account_srp(&router, &account_id).await;
    enabled_duo(&router, &account_id).await;

    let (status, body, _proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ticket = body["mfa_ticket"].as_str().unwrap().to_string();

    let (status, body) = duo_challenge(&router, &account_id, &ticket, Some(BAD_PASSCODE)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 0);
    assert_eq!(
        pending_tickets(&state).await,
        0,
        "a denied passcode consumes the ticket"
    );
}

#[tokio::test]
async fn a_duo_upstream_error_fails_closed_with_a_clear_reason() {
    let (router, state, _clock, _capture) = setup_with_duo().await;
    let account_id = account_bearer(&router, &state, "duo-error@example.com").await;
    register_account_srp(&router, &account_id).await;
    enabled_duo(&router, &account_id).await;

    let (status, body, _proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ticket = body["mfa_ticket"].as_str().unwrap().to_string();

    // stat=FAIL from Duo: refused with a clear reason, never a fallback.
    let (status, body) = duo_challenge(&router, &account_id, &ticket, Some(ERROR_PASSCODE)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "two_factor_unavailable", "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("validation service"),
        "{body}"
    );
    assert_eq!(login_sessions(&state, &account_id).await, 0);
}

#[tokio::test]
async fn challenge_fails_closed_when_duo_is_unreachable() {
    let (router, state, _clock, _capture) = setup_with_duo().await;
    let account_id = account_bearer(&router, &state, "duo-outage@example.com").await;
    register_account_srp(&router, &account_id).await;
    enabled_duo(&router, &account_id).await;

    // Duo vanished between enrollment and login: refuse, never fall back.
    let dead_config = crate::duo::DuoConfig {
        ikey: "DIXXXXXXXXXXXXXXXXXX".to_string(),
        skey: TEST_SKEY.to_string(),
        host: "127.0.0.1:1".to_string(),
        base_url: "http://127.0.0.1:1".to_string(),
    };
    let dead_router = crate::build_router(state.clone().with_duo(dead_config));

    let (status, body, _proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ticket = body["mfa_ticket"].as_str().unwrap().to_string();

    let (status, body) =
        duo_challenge(&dead_router, &account_id, &ticket, Some(GOOD_PASSCODE)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "two_factor_unavailable", "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 0);
}

// ---- login integration: push (the bounded async boundary) ----

#[tokio::test]
async fn push_still_waiting_after_the_bounded_poll_is_a_refusal_with_a_reason() {
    let (router, state, _clock, capture) = setup_with_duo().await;
    let account_id = account_bearer(&router, &state, "duo-push-wait@example.com").await;
    register_account_srp(&router, &account_id).await;
    enabled_duo(&router, &account_id).await;

    let (status, body, _proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ticket = body["mfa_ticket"].as_str().unwrap().to_string();

    // No code ⇒ factor=push. The mock's first auth_status answers `waiting`:
    // the bounded single poll cannot complete the push, so the login is
    // refused with the honest reason (production push needs client-side
    // polling — this ticket does not fake a synchronous push).
    let (status, body) = duo_challenge(&router, &account_id, &ticket, None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "two_factor_unavailable", "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("client-side polling"),
        "{body}"
    );
    assert_eq!(login_sessions(&state, &account_id).await, 0);

    // The async boundary is visible on the wire: one push start (async=1),
    // then exactly one bounded status poll.
    let captured = capture.captured();
    assert_eq!(captured.len(), 2, "{captured:?}");
    assert_eq!(
        captured[0].params.get("factor").map(String::as_str),
        Some("push")
    );
    assert_eq!(
        captured[0].params.get("async").map(String::as_str),
        Some("1")
    );
    assert!(captured[1].params.contains_key("txid"), "{captured:?}");
}

#[tokio::test]
async fn push_allow_inside_the_bounded_poll_issues_a_session() {
    let (router, state, _clock, capture) = setup_with_duo().await;
    let account_id = account_bearer(&router, &state, "duo-push-ok@example.com").await;
    register_account_srp(&router, &account_id).await;
    enabled_duo(&router, &account_id).await;

    // Burn the mock's first (waiting) auth_status answer with a first attempt
    // so the second login's bounded poll lands on the `allow` step — the
    // shape of a push the user approved promptly.
    let (status, body, _proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ticket = body["mfa_ticket"].as_str().unwrap().to_string();
    let (status, _body) = duo_challenge(&router, &account_id, &ticket, None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    let (status, body, _proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ticket = body["mfa_ticket"].as_str().unwrap().to_string();
    let (status, body) = duo_challenge(&router, &account_id, &ticket, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body["token"].as_str().unwrap().is_empty(), "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 1);
    assert_eq!(
        capture.captured().len(),
        4,
        "two push starts + two status polls"
    );
}

// ---- ticket discipline ----

#[tokio::test]
async fn challenge_refuses_replays_and_bad_tickets_with_one_shape() {
    let (router, state, _clock, _capture) = setup_with_duo().await;
    let account_id = account_bearer(&router, &state, "duo-replay@example.com").await;
    register_account_srp(&router, &account_id).await;
    enabled_duo(&router, &account_id).await;

    // An unknown ticket.
    let (status, unknown) =
        duo_challenge(&router, &account_id, "no-such-ticket", Some(GOOD_PASSCODE)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{unknown}");

    // An expired ticket: the one-shot UPDATE refuses it on expiry.
    let hash = persona_core::auth::oidc::hash_secret("expired-duo-ticket");
    sqlx::query(
        "INSERT INTO mfa_tickets (ticket_hash, account_id, expires_at) \
         VALUES (?, ?, '2020-01-01T00:00:00Z')",
    )
    .bind(hash)
    .bind(&account_id)
    .execute(state.db.pool())
    .await
    .unwrap();
    let (status, expired) = duo_challenge(
        &router,
        &account_id,
        "expired-duo-ticket",
        Some(GOOD_PASSCODE),
    )
    .await;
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
    let (status, body) = duo_challenge(&router, &account_id, &ticket, Some(GOOD_PASSCODE)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 1);

    // Reusing the same ticket: refused with the identical 401, no second session.
    let (status, reused) = duo_challenge(&router, &account_id, &ticket, Some(GOOD_PASSCODE)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{reused}");
    assert_eq!(
        serde_json::to_string(&unknown).unwrap(),
        serde_json::to_string(&reused).unwrap()
    );
    assert_eq!(login_sessions(&state, &account_id).await, 1);
}

// ---- organization policy ----

#[tokio::test]
async fn org_policy_is_satisfied_by_the_duo_factor() {
    let (router, state, _clock, _capture) = setup_with_duo().await;
    let account_id = account_bearer(&router, &state, "duo-org@example.com").await;
    register_account_srp(&router, &account_id).await;
    enabled_duo(&router, &account_id).await;
    enable_org_policy(&state, &account_id).await;

    // With the Duo factor enabled the same password login gets a ticket, not
    // the policy's 403.
    let (status, body, _proof) = srp_login(&router, &account_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mfa_required"], true, "{body}");
    assert_eq!(login_sessions(&state, &account_id).await, 0);
}
