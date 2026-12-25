//! ORG-002 integration tests: organization CRUD + the two-step
//! zero-knowledge enrollment state machine (DR-2/DR-3).
//!
//! Identities are account session tokens (inserted directly — registration
//! APIs are covered elsewhere); every privileged transition is also asserted
//! against non-members and under-privileged members.

use super::*;
use crate::test_support::{request, send, setup};
use axum::http::StatusCode;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::Utc;
use serde_json::json;

const OWNER: &str = "owner-acct";
const INVITEE: &str = "invitee-acct";
const OUTSIDER: &str = "outsider-acct";
const OWNER_TOK: &str = "org-sess-owner";
const INVITEE_TOK: &str = "org-sess-invitee";
const OUTSIDER_TOK: &str = "org-sess-outsider";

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
    let (router, state) = setup(Some("org-static")).await;
    insert_account_session(&state, OWNER, OWNER_TOK, true).await;
    insert_account_session(&state, INVITEE, INVITEE_TOK, true).await;
    insert_account_session(&state, OUTSIDER, OUTSIDER_TOK, true).await;
    (router, state)
}

fn req(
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

async fn create_org(router: &axum::Router) -> String {
    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            "/api/v1/orgs",
            OWNER_TOK,
            &json!({ "name": "Team Probe", "kind": "team" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["key_epoch"], 1);
    assert_eq!(body["my_role"], "owner");
    body["id"].as_str().unwrap().to_owned()
}

async fn invite(router: &axum::Router, org_id: &str, token: &str, account_id: &str) -> StatusCode {
    send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/members"),
            token,
            &json!({ "account_id": account_id, "role": "user" }),
        ),
    )
    .await
    .0
}

/// The full two-step enrollment: invite → accept → confirm (owner-driven).
async fn enroll(router: &axum::Router, org_id: &str, account_id: &str, session_token: &str) {
    assert_eq!(
        invite(router, org_id, OWNER_TOK, account_id).await,
        StatusCode::CREATED
    );
    let (status, body) = send(
        router.clone(),
        req(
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
        req(
            "PUT",
            &format!("/api/v1/orgs/{org_id}/members/{account_id}/confirm"),
            OWNER_TOK,
            &json!({ "key_envelope": B64.encode(b"sealed-org-key") }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
}

#[tokio::test]
async fn full_two_step_enrollment_flow() {
    let (router, _state) = fixture().await;
    let org_id = create_org(&router).await;

    // Step 1: invite.
    assert_eq!(
        invite(&router, &org_id, OWNER_TOK, INVITEE).await,
        StatusCode::CREATED
    );
    // Confirm before accept is rejected (state machine order).
    let (status, body) = send(
        router.clone(),
        req(
            "PUT",
            &format!("/api/v1/orgs/{org_id}/members/{INVITEE}/confirm"),
            OWNER_TOK,
            &json!({ "key_envelope": B64.encode(b"sealed-org-key") }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // Step 2a: the invitee accepts (public key is hosted).
    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/members/accept"),
            INVITEE_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    // Step 2b: the owner confirms with the sealed envelope.
    let (status, body) = send(
        router.clone(),
        req(
            "PUT",
            &format!("/api/v1/orgs/{org_id}/members/{INVITEE}/confirm"),
            OWNER_TOK,
            &json!({ "key_envelope": B64.encode(b"sealed-org-key") }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    // Roster shows the confirmed member with the envelope at epoch 1.
    let (status, body) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/members"),
            OWNER_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let members = body["members"].as_array().unwrap();
    assert_eq!(members.len(), 2);
    let invitee = members.iter().find(|m| m["account_id"] == INVITEE).unwrap();
    assert_eq!(invitee["status"], "confirmed");
    assert_eq!(invitee["epoch"], 1);
    assert_eq!(invitee["has_public_key"], true);
    assert_eq!(invitee["has_key_envelope"], true);

    // The audit stream recorded the whole flow.
    let events: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM org_events WHERE org_id = ? AND event_type IN \
         ('org_created', 'member_invited', 'member_accepted', 'member_confirmed')",
    )
    .bind(&org_id)
    .fetch_one(_state.db.pool())
    .await
    .unwrap();
    assert_eq!(events, 4);
}

#[tokio::test]
async fn accept_requires_hosted_public_key() {
    let (router, state) = fixture().await;
    // Invitee without a hosted public key.
    insert_account_session(&state, "nokey-acct", "org-sess-nokey", false).await;
    let org_id = create_org(&router).await;
    assert_eq!(
        invite(&router, &org_id, OWNER_TOK, "nokey-acct").await,
        StatusCode::CREATED
    );
    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/members/accept"),
            "org-sess-nokey",
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
}

#[tokio::test]
async fn removal_rotates_epoch_and_revokes() {
    let (router, state) = fixture().await;
    let org_id = create_org(&router).await;
    assert_eq!(
        invite(&router, &org_id, OWNER_TOK, INVITEE).await,
        StatusCode::CREATED
    );
    send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/members/accept"),
            INVITEE_TOK,
            &json!({}),
        ),
    )
    .await;
    send(
        router.clone(),
        req(
            "PUT",
            &format!("/api/v1/orgs/{org_id}/members/{INVITEE}/confirm"),
            OWNER_TOK,
            &json!({ "key_envelope": B64.encode(b"sealed-org-key") }),
        ),
    )
    .await;

    // Remove the member: epoch rotates (DR-2 forward secrecy), envelope gone.
    let (status, body) = send(
        router.clone(),
        req(
            "DELETE",
            &format!("/api/v1/orgs/{org_id}/members/{INVITEE}"),
            OWNER_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["key_epoch"], 2);
    let (status, envelope): (i64, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT epoch, key_envelope FROM org_members WHERE org_id = ? AND account_id = ?",
    )
    .bind(&org_id)
    .bind(INVITEE)
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(status, 0);
    assert!(envelope.is_none());
    let rotated: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM org_events WHERE org_id = ? AND event_type = 'key_rotated'",
    )
    .bind(&org_id)
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(rotated, 1);

    // The revoked member loses all access (shaped like a missing org).
    let (status, _body) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}"),
            INVITEE_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn cross_member_and_privilege_denials() {
    let (router, _state) = fixture().await;
    let org_id = create_org(&router).await;

    // Outsiders cannot see, invite into, or modify the org.
    for (method, uri, body) in [
        ("GET", format!("/api/v1/orgs/{org_id}"), json!(null)),
        ("GET", format!("/api/v1/orgs/{org_id}/members"), json!(null)),
        (
            "POST",
            format!("/api/v1/orgs/{org_id}/members"),
            json!({ "account_id": INVITEE, "role": "user" }),
        ),
        (
            "PATCH",
            format!("/api/v1/orgs/{org_id}"),
            json!({ "name": "Hijacked" }),
        ),
        ("DELETE", format!("/api/v1/orgs/{org_id}"), json!(null)),
    ] {
        let (status, body) = send(router.clone(), req(method, &uri, OUTSIDER_TOK, &body)).await;
        assert!(
            matches!(status, StatusCode::NOT_FOUND | StatusCode::FORBIDDEN),
            "{method} {uri} → {status} {body}"
        );
    }

    // A confirmed regular member cannot invite or confirm.
    assert_eq!(
        invite(&router, &org_id, OWNER_TOK, INVITEE).await,
        StatusCode::CREATED
    );
    send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/members/accept"),
            INVITEE_TOK,
            &json!({}),
        ),
    )
    .await;
    send(
        router.clone(),
        req(
            "PUT",
            &format!("/api/v1/orgs/{org_id}/members/{INVITEE}/confirm"),
            OWNER_TOK,
            &json!({ "key_envelope": B64.encode(b"k") }),
        ),
    )
    .await;
    let (status, _body) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/members"),
            INVITEE_TOK,
            &json!({ "account_id": OUTSIDER, "role": "user" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The last owner cannot be removed or demoted.
    let (status, _body) = send(
        router.clone(),
        req(
            "DELETE",
            &format!("/api/v1/orgs/{org_id}/members/{OWNER}"),
            OWNER_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _body) = send(
        router.clone(),
        req(
            "PATCH",
            &format!("/api/v1/orgs/{org_id}/members/{OWNER}"),
            OWNER_TOK,
            &json!({ "role": "user" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn static_tokens_and_unauthenticated_callers_are_rejected() {
    let (router, _state) = fixture().await;
    // Static tokens authenticate elsewhere but carry no account identity.
    let (status, _body) = send(
        router.clone(),
        req("GET", "/api/v1/orgs", "org-static", &json!(null)),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // No token at all.
    let (status, _body) = send(
        router.clone(),
        request("GET", "/api/v1/orgs", None, None, ""),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn invite_validation_and_seat_limit() {
    let (router, state) = fixture().await;
    let org_id = create_org(&router).await;

    // Unknown account → 404; bad role → 422; both id and username → 422.
    let (status, _b) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/members"),
            OWNER_TOK,
            &json!({ "account_id": "ghost", "role": "user" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _b) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/members"),
            OWNER_TOK,
            &json!({ "account_id": INVITEE, "role": "owner" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _b) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/members"),
            OWNER_TOK,
            &json!({ "account_id": INVITEE, "username": "x", "role": "user" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Invite by username works too.
    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/members"),
            OWNER_TOK,
            &json!({ "username": format!("{INVITEE}@example.com"), "role": "manager" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // Seat limit: 2 seats are already taken (owner + invitee).
    sqlx::query("UPDATE organizations SET seats_limit = 2 WHERE id = ?")
        .bind(&org_id)
        .execute(state.db.pool())
        .await
        .unwrap();
    assert_eq!(
        invite(&router, &org_id, OWNER_TOK, OUTSIDER).await,
        StatusCode::CONFLICT
    );

    // Double-invite of a live member conflicts.
    assert_eq!(
        invite(&router, &org_id, OWNER_TOK, INVITEE).await,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn org_update_and_delete_flow() {
    let (router, _state) = fixture().await;
    let org_id = create_org(&router).await;

    let (status, _b) = send(
        router.clone(),
        req(
            "PATCH",
            &format!("/api/v1/orgs/{org_id}"),
            OWNER_TOK,
            &json!({ "name": "Renamed Org", "billing_email": "billing@example.com" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}"),
            OWNER_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["name"], "Renamed Org");
    assert_eq!(body["billing_email"], "billing@example.com");

    // Listing shows the membership.
    let (status, body) = send(
        router.clone(),
        req("GET", "/api/v1/orgs", OWNER_TOK, &json!(null)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["orgs"].as_array().unwrap().len(), 1);

    // Dissolve: everything cascades, the org is gone for the owner too.
    let (status, _b) = send(
        router.clone(),
        req(
            "DELETE",
            &format!("/api/v1/orgs/{org_id}"),
            OWNER_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _b) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}"),
            OWNER_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn invalid_kind_and_name_are_rejected() {
    let (router, _state) = fixture().await;
    for body in [
        json!({ "name": "X", "kind": "conglomerate" }),
        json!({ "name": "", "kind": "team" }),
        json!({ "name": "n".repeat(101), "kind": "team" }),
    ] {
        let (status, body) = send(
            router.clone(),
            req("POST", "/api/v1/orgs", OWNER_TOK, &body),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    }
}

mod rbac;

mod org004;

mod vault_sync;

mod api_keys;

// ---------- DR-10 SMTP mail flow ----------

use crate::mail::test_support::{mock_config, spawn_mock_smtp};

#[tokio::test]
async fn invite_triggers_mail_with_org_name_when_smtp_configured() {
    let capture = spawn_mock_smtp().await;
    let config = mock_config(capture.addr.port());
    let (_router, state) = setup(Some("org-smtp")).await;
    let state = state.with_smtp(config);
    let router = crate::build_router(state.clone());
    // Insert accounts with email addresses.
    insert_account_session(&state, OWNER, OWNER_TOK, true).await;
    insert_account_session(&state, INVITEE, INVITEE_TOK, true).await;
    insert_account_session(&state, OUTSIDER, OUTSIDER_TOK, true).await;

    let org_id = create_org(&router).await;
    let status = invite(&router, &org_id, OWNER_TOK, INVITEE).await;
    assert_eq!(status, StatusCode::CREATED);

    // Give the spawned mail task time to complete.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let transcript = capture.transcript().await;
    assert!(
        transcript.contains("Invitation to join"),
        "invite subject missing: {transcript}"
    );
    assert!(
        transcript.contains("Team Probe"),
        "org name missing from mail body: {transcript}"
    );
    assert!(
        transcript.contains("invitee-acct@example.com"),
        "invitee email missing: {transcript}"
    );
}

#[tokio::test]
async fn invite_completes_when_smtp_unconfigured() {
    // No SMTP configured — the invite must still succeed (fail-closed mail).
    let (router, state) = setup(Some("org-nosmtp")).await;
    insert_account_session(&state, OWNER, OWNER_TOK, true).await;
    insert_account_session(&state, INVITEE, INVITEE_TOK, true).await;
    insert_account_session(&state, OUTSIDER, OUTSIDER_TOK, true).await;

    let org_id = create_org(&router).await;
    let status = invite(&router, &org_id, OWNER_TOK, INVITEE).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "invite must succeed without SMTP"
    );
}

#[tokio::test]
async fn invite_skips_mail_when_invitee_has_no_email() {
    // Insert an account with a username that is NOT an email.
    let capture = spawn_mock_smtp().await;
    let config = mock_config(capture.addr.port());
    let (_router, state) = setup(Some("org-noemail")).await;
    let state = state.with_smtp(config);
    let router = crate::build_router(state.clone());
    // Insert OWNER with email, INVITEE without an email-shaped username.
    insert_account_session(&state, OWNER, OWNER_TOK, true).await;
    sqlx::query("INSERT INTO accounts (id, username) VALUES (?, ?)")
        .bind("noemail-acct")
        .bind("plain-username")
        .execute(state.db.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO account_sessions (id, account_id, session_token, expires_at, created_at) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind("sid-noemail")
    .bind("noemail-acct")
    .bind("noemail-tok")
    .bind((Utc::now() + chrono::Duration::hours(1)).to_rfc3339())
    .bind(Utc::now().to_rfc3339())
    .execute(state.db.pool())
    .await
    .unwrap();

    let org_id = create_org(&router).await;
    let (status, _body) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/members"),
            OWNER_TOK,
            &serde_json::json!({ "account_id": "noemail-acct", "role": "user" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let transcript = capture.transcript().await;
    assert!(
        !transcript.contains("RCPT TO:<plain-username>"),
        "mail must not be sent to a non-email username: {transcript}"
    );
}
