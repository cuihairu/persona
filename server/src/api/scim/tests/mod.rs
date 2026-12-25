//! MT-IAM-001a integration tests: the SCIM provisioning surface and its token
//! management rail, driven against the real router.
//!
//! Identities on the management rail are account session tokens (inserted
//! directly); identities on the provisioning rail are the `psc_` bearers
//! minted through the token management endpoints.

use crate::test_support::{request, send, setup};
use axum::http::StatusCode;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chrono::Utc;
use serde_json::json;

const OWNER: &str = "owner-acct";
const INVITEE: &str = "invitee-acct";
const OUTSIDER: &str = "outsider-acct";
const OWNER_TOK: &str = "scim-sess-owner";
const INVITEE_TOK: &str = "scim-sess-invitee";
const OUTSIDER_TOK: &str = "scim-sess-outsider";

/// An account row + a live session token (the org surface's identity).
async fn insert_account_session(
    state: &crate::AppState,
    account_id: &str,
    token: &str,
    with_public_key: bool,
) {
    sqlx::query("INSERT INTO accounts (id, username, public_key) VALUES (?, ?, ?)")
        .bind(account_id)
        .bind(format!("{account_id}@example.com"))
        .bind(with_public_key.then(|| vec![7u8; 32]))
        .execute(state.db.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO account_sessions (id, account_id, session_token, expires_at, created_at) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(format!("sid-{account_id}"))
    .bind(account_id)
    .bind(token)
    .bind((Utc::now() + chrono::Duration::hours(1)).to_rfc3339())
    .bind(Utc::now().to_rfc3339())
    .execute(state.db.pool())
    .await
    .unwrap();
}

async fn fixture() -> (axum::Router, crate::AppState) {
    let (router, state) = setup(Some("scim-static")).await;
    insert_account_session(&state, OWNER, OWNER_TOK, true).await;
    insert_account_session(&state, INVITEE, INVITEE_TOK, true).await;
    insert_account_session(&state, OUTSIDER, OUTSIDER_TOK, true).await;
    (router, state)
}

/// A management-rail request: an account session Bearer + JSON body.
fn org_req(
    method: &str,
    uri: &str,
    token: &str,
    body: &serde_json::Value,
) -> axum::http::Request<String> {
    request(
        method,
        uri,
        Some(&format!("Bearer {token}")),
        Some("application/json"),
        &body.to_string(),
    )
}

/// A provisioning-rail request: the SCIM bearer, optional JSON body.
fn scim_req(
    method: &str,
    uri: &str,
    bearer: &str,
    body: Option<&serde_json::Value>,
) -> axum::http::Request<String> {
    let mut builder = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {bearer}"));
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    builder
        .body(body.map(serde_json::Value::to_string).unwrap_or_default())
        .unwrap()
}

async fn create_org(router: &axum::Router) -> String {
    let (status, body) = send(
        router.clone(),
        org_req(
            "POST",
            "/api/v1/orgs",
            OWNER_TOK,
            &json!({ "name": "Team Probe", "kind": "team" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["id"].as_str().unwrap().to_owned()
}

/// Mint a SCIM token through the management rail; returns (token_id, bearer).
async fn create_scim_token(router: &axum::Router, org_id: &str) -> (String, String) {
    let (status, body) = send(
        router.clone(),
        org_req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/scim-tokens"),
            OWNER_TOK,
            &json!({ "name": "entra-provisioning" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    (
        body["token"]["id"].as_str().unwrap().to_owned(),
        body["bearer"].as_str().unwrap().to_owned(),
    )
}

/// The full two-step enrollment for a human member (invite → accept →
/// confirm), so privilege tests can use a confirmed regular member.
async fn enroll(router: &axum::Router, org_id: &str, account_id: &str, session_token: &str) {
    let (status, body) = send(
        router.clone(),
        org_req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/members"),
            OWNER_TOK,
            &json!({ "account_id": account_id, "role": "user" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = send(
        router.clone(),
        org_req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/members/accept"),
            session_token,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, body) = send(
        router.clone(),
        org_req(
            "PUT",
            &format!("/api/v1/orgs/{org_id}/members/{account_id}/confirm"),
            OWNER_TOK,
            &json!({ "key_envelope": B64.encode(b"sealed-org-key") }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
}

/// Asserts the body is a valid SCIM error (RFC 7644 §3.12).
fn assert_scim_error(body: &serde_json::Value, status: &str) {
    assert_eq!(
        body["schemas"],
        json!(["urn:ietf:params:scim:api:messages:2.0:Error"]),
        "SCIM error schemas: {body}"
    );
    assert_eq!(body["status"], json!(status), "SCIM error status: {body}");
    assert!(body["detail"].is_string(), "SCIM error detail: {body}");
}

mod groups;
mod tokens;
mod users;
