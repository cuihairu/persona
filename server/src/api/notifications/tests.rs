//! MT-RT-001a (DR-9) integration tests: the ticket handshake, the Bearer
//! rail, channel isolation, the four metadata-only events, and the real
//! session-revocation hook. A real WebSocket client connects to a real server
//! spawned per test (`axum::serve` on an ephemeral port) so the upgrade, the
//! hello frame and the event frames are exercised end to end, not stubbed.

use super::*;
use crate::state::AppState;
use crate::test_support::{request as http_request, send as http_send, setup};
use axum::http::StatusCode;
use futures::StreamExt;
use std::time::Duration;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::AUTHORIZATION;

const ALICE: &str = "nt-alice";
const ALICE_TOK: &str = "nt-sess-alice";
const BOB: &str = "nt-bob";
const BOB_TOK: &str = "nt-sess-bob";
const OUTSIDER: &str = "nt-outsider";
const OUTSIDER_TOK: &str = "nt-sess-outsider";
const ORG: &str = "nt-org-42";
/// A marker that lives only inside vault ciphertext; the DR-9 payload rule
/// forbids it ever crossing the hub, so its absence from a frame is asserted.
const SECRET_MARKER: &str = "SECRET-VAULT-ITEM-9f2a";

const READ_TIMEOUT: Duration = Duration::from_secs(5);
const ABSENT_TIMEOUT: Duration = Duration::from_millis(400);

/// An account row plus a live account session (the account-keyed identity the
/// ticket rail exchanges).
async fn insert_account_session(state: &AppState, account_id: &str, token: &str) {
    sqlx::query("INSERT INTO accounts (id, username) VALUES (?, ?)")
        .bind(account_id)
        .bind(format!("{account_id}@example.com"))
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
    .bind((Utc::now() + ChronoDuration::hours(1)).to_rfc3339())
    .bind(Utc::now().to_rfc3339())
    .execute(state.db.pool())
    .await
    .unwrap();
}

/// A confirmed membership of an active org (what the hub subscribes).
async fn insert_confirmed_membership(state: &AppState, org_id: &str, account_id: &str) {
    sqlx::query("INSERT INTO organizations (id, name, kind) VALUES (?, ?, 'family')")
        .bind(org_id)
        .bind(format!("org-{org_id}"))
        .execute(state.db.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO org_members (org_id, account_id, role, status, epoch) \
         VALUES (?, ?, 'user', 'confirmed', 1)",
    )
    .bind(org_id)
    .bind(account_id)
    .execute(state.db.pool())
    .await
    .unwrap();
}

/// The fixture: state with three accounts + a live server on an ephemeral port.
async fn fixture() -> (String, AppState) {
    let (_router, state) = setup(Some("nt-static")).await;
    insert_account_session(&state, ALICE, ALICE_TOK).await;
    insert_account_session(&state, BOB, BOB_TOK).await;
    insert_account_session(&state, OUTSIDER, OUTSIDER_TOK).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = crate::build_router(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, router.into_make_service())
            .await
            .unwrap();
    });
    (format!("127.0.0.1:{port}"), state)
}

/// Issue a handshake ticket for an account (via the real endpoint).
async fn issue_ticket(state: &AppState, token: &str) -> String {
    let (status, body) = http_send(
        crate::build_router(state.clone()),
        http_request(
            "POST",
            "/api/v1/notifications/ticket",
            Some(&format!("Bearer {token}")),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["expires_in"], serde_json::json!(TICKET_TTL_SECS));
    body["ticket"].as_str().unwrap().to_owned()
}

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Connect to the hub with a ticket, expecting the upgrade to succeed.
async fn ws_connect_ticket(addr: &str, ticket: &str) -> WsStream {
    let url = format!("ws://{addr}/api/v1/notifications/hub?ticket={ticket}");
    let (ws, _response) = tokio_tungstenite::connect_async(url)
        .await
        .expect("upgrade should succeed");
    ws
}

/// Connect to the hub with an account Bearer, expecting the upgrade to succeed.
async fn ws_connect_bearer(addr: &str, token: &str) -> WsStream {
    let url = format!("ws://{addr}/api/v1/notifications/hub");
    let mut request = url.into_client_request().unwrap();
    request
        .headers_mut()
        .insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
    let (ws, _response) = tokio_tungstenite::connect_async(request)
        .await
        .expect("upgrade should succeed");
    ws
}

/// Connect expecting the server to refuse the handshake with an HTTP status.
async fn ws_expect_refused(url: &str, expected: StatusCode) {
    let error = tokio_tungstenite::connect_async(url)
        .await
        .expect_err("upgrade must be refused");
    match error {
        tokio_tungstenite::tungstenite::Error::Http(response) => {
            assert_eq!(response.status(), expected);
        }
        other => panic!("expected an HTTP refusal, got {other:?}"),
    }
}

/// Read the next text frame as JSON (bounded wait).
async fn next_json(ws: &mut WsStream) -> serde_json::Value {
    let frame = timeout(READ_TIMEOUT, ws.next())
        .await
        .expect("timed out waiting for a frame")
        .expect("socket closed before the frame arrived")
        .expect("websocket error");
    match frame {
        tokio_tungstenite::tungstenite::Message::Text(text) => {
            serde_json::from_str(&text).expect("frame is JSON")
        }
        other => panic!("expected a text frame, got {other:?}"),
    }
}

/// Assert that no frame arrives within the short window (isolation checks).
async fn expect_silence(ws: &mut WsStream, what: &str) {
    match timeout(ABSENT_TIMEOUT, ws.next()).await {
        Err(_elapsed) => {}
        Ok(frame) => panic!("{what} should not reach this client, got {frame:?}"),
    }
}

#[tokio::test]
async fn ticket_issue_requires_an_account_bearer() {
    let (_addr, state) = fixture().await;
    // A static token carries no account identity: uniform 401, like every
    // other account-keyed surface.
    let (status, body) = http_send(
        crate::build_router(state.clone()),
        http_request(
            "POST",
            "/api/v1/notifications/ticket",
            Some("Bearer nt-static"),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    // An account session token exchanges for a ticket.
    let ticket = issue_ticket(&state, ALICE_TOK).await;
    assert!(!ticket.is_empty());
}

#[tokio::test]
async fn hub_greets_with_the_subscribed_channels() {
    let (addr, state) = fixture().await;
    insert_confirmed_membership(&state, ORG, ALICE).await;
    let ticket = issue_ticket(&state, ALICE_TOK).await;
    let mut ws = ws_connect_ticket(&addr, &ticket).await;
    let hello = next_json(&mut ws).await;
    assert_eq!(hello["type"], "hello");
    let channels: Vec<&str> = hello["channels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    assert!(channels.contains(&format!("account:{ALICE}").as_str()));
    assert!(channels.contains(&format!("org:{ORG}").as_str()));
}

#[tokio::test]
async fn bearer_rail_also_authenticates() {
    let (addr, _state) = fixture().await;
    let mut ws = ws_connect_bearer(&addr, BOB_TOK).await;
    let hello = next_json(&mut ws).await;
    assert_eq!(hello["type"], "hello");
    assert!(hello["channels"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!(format!("account:{BOB}"))));
}

#[tokio::test]
async fn static_token_and_unknown_ticket_are_refused_before_upgrade() {
    let (addr, _state) = fixture().await;
    ws_expect_refused(
        &format!("ws://{addr}/api/v1/notifications/hub?ticket=unknown-ticket"),
        StatusCode::UNAUTHORIZED,
    )
    .await;
    ws_expect_refused(
        &format!("ws://{addr}/api/v1/notifications/hub?ticket=nt-static"),
        StatusCode::UNAUTHORIZED,
    )
    .await;
}

#[tokio::test]
async fn expired_and_reused_tickets_are_refused() {
    let (addr, state) = fixture().await;
    // An already-expired ticket row: refused exactly like an unknown one.
    let stale = "expired-ticket-value";
    NotificationTicketsRepository::issue(
        &state.db,
        &proto::hash_secret(stale),
        ALICE,
        "2000-01-01T00:00:00Z",
    )
    .await
    .unwrap();
    ws_expect_refused(
        &format!("ws://{addr}/api/v1/notifications/hub?ticket={stale}"),
        StatusCode::UNAUTHORIZED,
    )
    .await;

    // Single use: the first upgrade consumes the ticket, the second is a 401.
    let ticket = issue_ticket(&state, ALICE_TOK).await;
    let mut first = ws_connect_ticket(&addr, &ticket).await;
    let _hello = next_json(&mut first).await;
    let _ = first.close(None).await;
    ws_expect_refused(
        &format!("ws://{addr}/api/v1/notifications/hub?ticket={ticket}"),
        StatusCode::UNAUTHORIZED,
    )
    .await;
}

#[tokio::test]
async fn sync_vault_update_reaches_the_owning_account_and_carries_no_secrets() {
    let (addr, state) = fixture().await;
    // Plant ciphertext containing the marker in the vault's oplog: the hub
    // frame must still carry nothing but the routing metadata.
    sqlx::query(
        "INSERT INTO sync_oplog (op_id, item_id, kind, op, lamport, device_id, ciphertext, \
         wrapped_item_key, vault_type, vault_id) VALUES (?, ?, 'credential', 'put', 1, ?, ?, ?, \
         'personal', ?)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(SECRET_MARKER.as_bytes())
    .bind(SECRET_MARKER.as_bytes())
    .bind(ALICE)
    .execute(state.db.pool())
    .await
    .unwrap();

    let mut alice = ws_connect_ticket(&addr, &issue_ticket(&state, ALICE_TOK).await).await;
    let mut bob = ws_connect_ticket(&addr, &issue_ticket(&state, BOB_TOK).await).await;
    let _ = next_json(&mut alice).await;
    let _ = next_json(&mut bob).await;

    state.hub.publish_vault_update("personal", ALICE, 42);

    let frame = next_json(&mut alice).await;
    let frame_text = serde_json::to_string(&frame).unwrap();
    assert_eq!(frame["type"], "SyncVaultUpdate");
    assert_eq!(frame["vault_type"], "personal");
    assert_eq!(frame["vault_id"], ALICE);
    assert_eq!(frame["head_seq"], 42);
    // Exactly the DR-9 field set — nothing else, and no vault content.
    let keys: std::collections::BTreeSet<&str> = frame
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        ["type", "vault_type", "vault_id", "head_seq"]
            .into_iter()
            .collect()
    );
    assert!(!frame_text.contains(SECRET_MARKER));
    expect_silence(&mut bob, "another account's vault update").await;
}

#[tokio::test]
async fn org_member_changed_reaches_confirmed_members_only() {
    let (addr, state) = fixture().await;
    insert_confirmed_membership(&state, ORG, ALICE).await;

    let mut member = ws_connect_ticket(&addr, &issue_ticket(&state, ALICE_TOK).await).await;
    let mut outsider = ws_connect_ticket(&addr, &issue_ticket(&state, OUTSIDER_TOK).await).await;
    let member_hello = next_json(&mut member).await;
    assert!(member_hello["channels"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!(format!("org:{ORG}"))));
    let outsider_hello = next_json(&mut outsider).await;
    assert!(!outsider_hello["channels"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!(format!("org:{ORG}"))));

    state.hub.publish_org_member_changed(
        ORG,
        Some(BOB),
        "role_changed",
        Some("admin"),
        "confirmed",
        None,
    );

    let frame = next_json(&mut member).await;
    assert_eq!(frame["type"], "OrgMemberChanged");
    assert_eq!(frame["org_id"], ORG);
    assert_eq!(frame["account_id"], BOB);
    assert_eq!(frame["role"], "admin");
    expect_silence(&mut outsider, "an org the client is not a member of").await;
}

#[tokio::test]
async fn emergency_access_initiated_reaches_grantor_and_trustee() {
    let (addr, state) = fixture().await;
    let mut grantor = ws_connect_ticket(&addr, &issue_ticket(&state, ALICE_TOK).await).await;
    let mut trustee = ws_connect_ticket(&addr, &issue_ticket(&state, BOB_TOK).await).await;
    let mut outsider = ws_connect_ticket(&addr, &issue_ticket(&state, OUTSIDER_TOK).await).await;
    let _ = next_json(&mut grantor).await;
    let _ = next_json(&mut trustee).await;
    let _ = next_json(&mut outsider).await;

    state
        .hub
        .publish_emergency_access_initiated("ea-1", ALICE, BOB, "view", 7);

    for ws in [&mut grantor, &mut trustee] {
        let frame = next_json(ws).await;
        assert_eq!(frame["type"], "EmergencyAccessInitiated");
        assert_eq!(frame["id"], "ea-1");
        assert_eq!(frame["grantor_id"], ALICE);
        assert_eq!(frame["trustee_id"], BOB);
        assert_eq!(frame["mode"], "view");
    }
    expect_silence(&mut outsider, "an arrangement they are not a party to").await;
}

#[tokio::test]
async fn a_real_session_revocation_pushes_session_revoked() {
    let (addr, state) = fixture().await;
    // A second live session for ALICE, revoked through the real endpoint while
    // the ticket-established socket stays open.
    sqlx::query(
        "INSERT INTO account_sessions (id, account_id, session_token, expires_at, created_at) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind("sid-alice-2")
    .bind(ALICE)
    .bind("nt-sess-alice-2")
    .bind((Utc::now() + ChronoDuration::hours(1)).to_rfc3339())
    .bind(Utc::now().to_rfc3339())
    .execute(state.db.pool())
    .await
    .unwrap();

    let mut ws = ws_connect_ticket(&addr, &issue_ticket(&state, ALICE_TOK).await).await;
    let _ = next_json(&mut ws).await;

    let (status, body) = http_send(
        crate::build_router(state.clone()),
        http_request(
            "DELETE",
            &format!("/api/v1/accounts/{ALICE}/sessions/nt-sess-alice-2"),
            Some(&format!("Bearer {ALICE_TOK}")),
            None,
            "",
        ),
    )
    .await;
    assert!(
        status == StatusCode::OK || status == StatusCode::NO_CONTENT,
        "{status} {body}"
    );

    let frame = next_json(&mut ws).await;
    assert_eq!(frame["type"], "SessionRevoked");
    assert_eq!(frame["account_id"], ALICE);
    let keys: std::collections::BTreeSet<&str> = frame
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["type", "account_id"].into_iter().collect());
}
