//! MT-COLLAB-002 (DR-8) integration tests: the grantor/trustee state machine,
//! the fail-closed actor gates, the public-key fingerprint anchor, the
//! wait-gate release (driven by an injected server clock), the single-release
//! guarantee, the `view` vs `takeover` key-material boundary, and the Herald
//! fan-out of the `Initiated` alert.

use super::*;
use crate::login_watch::{HeraldNotifier, LoginWatch, PrefixGeoResolver};
use crate::state::AppState;
use crate::test_support::{request, send, setup};
use axum::http::StatusCode;
use chrono::Utc;
use serde_json::json;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

const GRANTOR: &str = "em-grantor";
const GRANTOR_TOK: &str = "em-sess-grantor";
const TRUSTEE: &str = "em-trustee";
const TRUSTEE_TOK: &str = "em-sess-trustee";
const OUTSIDER: &str = "em-outsider";
const OUTSIDER_TOK: &str = "em-sess-outsider";

/// A marker that must never surface raw: it lives only inside the opaque
/// envelope ciphertext the client hands over.
const SECRET_KEY_MARKER: &str = "SECRET-GRANTOR-KEY-4d2a9f";

/// The grantor's sealed key envelope as the client would upload it (base64 of
/// opaque ciphertext). The server stores and returns it verbatim.
fn envelope_b64() -> String {
    B64.encode(format!("sealed:{SECRET_KEY_MARKER}").as_bytes())
}

/// Pinned/advanceable RFC3339 clock for the wait gate (the same injectable
/// clock shape `LoginWatch::with_parts` uses for its `now_ms`).
struct TestClock(AtomicI64);

impl TestClock {
    fn new(initial_ms: i64) -> Self {
        Self(AtomicI64::new(initial_ms))
    }

    fn now(&self) -> String {
        chrono::DateTime::from_timestamp_millis(self.0.load(Ordering::SeqCst))
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    }

    fn advance_days(&self, days: i64) {
        self.0.fetch_add(days * 86_400_000, Ordering::SeqCst);
    }
}

/// An account row + a live session token (the emergency surface's identity),
/// optionally with a hosted X25519 public key.
async fn insert_account_session(state: &AppState, account_id: &str, token: &str, key: Option<u8>) {
    sqlx::query("INSERT INTO accounts (id, username, public_key) VALUES (?, ?, ?)")
        .bind(account_id)
        .bind(format!("{account_id}@example.com"))
        .bind(key.map(|b| vec![b; 32]))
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

/// The emergency-access surface with a pinned clock at `t0` (2026-01-01).
async fn fixture() -> (axum::Router, AppState, Arc<TestClock>) {
    let (_router, state) = setup(Some("em-static")).await;
    let clock = Arc::new(TestClock::new(1_767_225_600_000)); // 2026-01-01T00:00:00Z
    let clock_for_state = Arc::clone(&clock);
    let state = state.with_clock(Arc::new(move || clock_for_state.now()));
    insert_account_session(&state, GRANTOR, GRANTOR_TOK, Some(7)).await;
    insert_account_session(&state, TRUSTEE, TRUSTEE_TOK, Some(9)).await;
    insert_account_session(&state, OUTSIDER, OUTSIDER_TOK, Some(5)).await;
    (crate::build_router(state.clone()), state, clock)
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

/// Grantor invites the trustee and returns the arrangement id.
async fn invite(router: &axum::Router, wait_days: i64, mode: &str) -> String {
    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            "/api/v1/emergency-access",
            GRANTOR_TOK,
            &json!({ "trustee_id": TRUSTEE, "mode": mode, "wait_time_days": wait_days }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["grantor_id"], GRANTOR);
    assert_eq!(body["trustee_id"], TRUSTEE);
    assert_eq!(body["status"], "invited");
    assert!(
        body.get("key_envelope").is_none(),
        "no key material in responses"
    );
    body["id"].as_str().unwrap().to_owned()
}

async fn act(
    router: &axum::Router,
    id: &str,
    action: &str,
    token: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/emergency-access/{id}/{action}"),
            token,
            &body,
        ),
    )
    .await
}

async fn get(router: &axum::Router, id: &str, token: &str) -> (StatusCode, serde_json::Value) {
    send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/emergency-access/{id}"),
            token,
            &json!(null),
        ),
    )
    .await
}

/// Drive the full invited → accepted → confirmed chain.
async fn confirm_chain(router: &axum::Router, id: &str) {
    let (status, body) = act(router, id, "accept", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, body) = act(
        router,
        id,
        "confirm",
        GRANTOR_TOK,
        json!({ "key_envelope": envelope_b64() }),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, body) = get(router, id, GRANTOR_TOK).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "confirmed");
    assert_eq!(body["has_key_envelope"], true);
    assert!(
        body.get("key_envelope").is_none(),
        "the envelope never shows in a response"
    );
}

async fn stored_envelope(state: &AppState, id: &str) -> Option<Vec<u8>> {
    sqlx::query_scalar::<_, Option<Vec<u8>>>(
        "SELECT key_envelope FROM emergency_access WHERE id = ?",
    )
    .bind(id)
    .fetch_one(state.db.pool())
    .await
    .unwrap()
}

// ---------- happy path / single release ----------

#[tokio::test]
async fn happy_path_releases_the_envelope_exactly_once() {
    let (router, _state, clock) = fixture().await;
    let id = invite(&router, 3, "takeover").await;
    confirm_chain(&router, &id).await;

    let (status, body) = act(&router, &id, "initiate", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (_status, body) = get(&router, &id, TRUSTEE_TOK).await;
    assert_eq!(body["status"], "initiated");

    // The wait elapses (server clock), then the trustee collects the envelope.
    clock.advance_days(4);
    let (status, body) = act(&router, &id, "release", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["released"], true);
    assert_eq!(body["status"], "recovery_approved");
    assert_eq!(body["mode"], "takeover");
    assert_eq!(body["key_envelope"], envelope_b64());
    // The raw marker never leaks; only the sealed envelope travels.
    assert!(!body.to_string().contains(SECRET_KEY_MARKER));

    // Exactly once: a second release is refused.
    let (status, body) = act(&router, &id, "release", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
}

// ---------- wait gate ----------

#[tokio::test]
async fn release_before_the_wait_elapses_is_refused_then_allowed() {
    let (router, _state, clock) = fixture().await;
    let id = invite(&router, 5, "takeover").await;
    confirm_chain(&router, &id).await;
    let (status, body) = act(&router, &id, "initiate", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    // Same instant: the 5-day wait has not elapsed and there is no approval.
    let (status, body) = act(&router, &id, "release", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.get("key_envelope").is_none());

    clock.advance_days(6);
    let (status, body) = act(&router, &id, "release", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["key_envelope"], envelope_b64());
}

#[tokio::test]
async fn explicit_grantor_approval_releases_before_the_wait() {
    let (router, _state, _clock) = fixture().await;
    let id = invite(&router, 7, "takeover").await;
    confirm_chain(&router, &id).await;
    let (status, body) = act(&router, &id, "initiate", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    let (status, body) = act(&router, &id, "approve", GRANTOR_TOK, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    // The wait (7 days) has not elapsed, but the explicit approval opens the gate.
    let (status, body) = act(&router, &id, "release", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["key_envelope"], envelope_b64());
}

// ---------- rejection ----------

#[tokio::test]
async fn rejection_during_the_wait_destroys_the_escrow_forever() {
    let (router, state, clock) = fixture().await;
    let id = invite(&router, 3, "takeover").await;
    confirm_chain(&router, &id).await;
    let (status, body) = act(&router, &id, "initiate", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    let (status, body) = act(&router, &id, "reject", GRANTOR_TOK, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(
        stored_envelope(&state, &id).await.is_none(),
        "rejection wipes the escrowed envelope"
    );

    // Long past the wait window, the rejected arrangement still never releases.
    clock.advance_days(30);
    let (status, body) = act(&router, &id, "release", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body.get("key_envelope").is_none());
}

// ---------- actor gates ----------

#[tokio::test]
async fn wrong_actor_at_every_transition_is_indistinguishable_from_a_missing_row() {
    let (router, _state, _clock) = fixture().await;
    let id = invite(&router, 3, "takeover").await;
    confirm_chain(&router, &id).await;
    let (status, body) = act(&router, &id, "initiate", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    // The canonical missing-row shape: the grantor probing a random id.
    let (_missing_status, missing_body) = get(&router, "no-such-id", GRANTOR_TOK).await;
    assert_eq!(missing_body["error"]["message"], NOT_FOUND_MESSAGE);

    // The outsider and the opposite party both look like "not found" on every
    // transition that is not theirs.
    for (action, token) in [
        ("accept", GRANTOR_TOK),
        ("accept", OUTSIDER_TOK),
        ("confirm", TRUSTEE_TOK),
        ("confirm", OUTSIDER_TOK),
        ("initiate", GRANTOR_TOK),
        ("initiate", OUTSIDER_TOK),
        ("approve", TRUSTEE_TOK),
        ("approve", OUTSIDER_TOK),
        ("reject", TRUSTEE_TOK),
        ("reject", OUTSIDER_TOK),
        ("release", GRANTOR_TOK),
        ("release", OUTSIDER_TOK),
    ] {
        // A well-formed body for `confirm`, so the actor gate (not JSON
        // validation) is what fires.
        let body = if action == "confirm" {
            json!({ "key_envelope": envelope_b64() })
        } else {
            json!({})
        };
        let (status, body) = act(&router, &id, action, token, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{action}: {body}");
        assert_eq!(
            body, missing_body,
            "{action}: must share the missing-row shape"
        );
    }

    // Reads: only the two parties see the arrangement.
    let (status, body) = get(&router, &id, OUTSIDER_TOK).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, missing_body);
    let (status, body) = get(&router, &id, TRUSTEE_TOK).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_status, body) = send(
        router.clone(),
        req(
            "GET",
            "/api/v1/emergency-access",
            OUTSIDER_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(body["emergency_access"].as_array().unwrap().len(), 0);
}

// ---------- out-of-order and double transitions ----------

#[tokio::test]
async fn out_of_order_transitions_are_refused() {
    let (router, _state, _clock) = fixture().await;
    let id = invite(&router, 3, "takeover").await;

    // Cannot confirm / initiate / approve / release before the earlier states.
    for (action, token) in [
        ("confirm", GRANTOR_TOK),
        ("initiate", TRUSTEE_TOK),
        ("approve", GRANTOR_TOK),
        ("release", TRUSTEE_TOK),
    ] {
        let body = if action == "confirm" {
            json!({ "key_envelope": envelope_b64() })
        } else {
            json!({})
        };
        let (status, body) = act(&router, &id, action, token, body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{action}: {body}");
    }
    // Double accept is refused.
    let (status, body) = act(&router, &id, "accept", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, body) = act(&router, &id, "accept", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
}

#[tokio::test]
async fn double_initiate_and_double_approve_are_refused() {
    let (router, _state, _clock) = fixture().await;
    let id = invite(&router, 7, "takeover").await;
    confirm_chain(&router, &id).await;

    let (status, body) = act(&router, &id, "initiate", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, body) = act(&router, &id, "initiate", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    let (status, body) = act(&router, &id, "approve", GRANTOR_TOK, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, body) = act(&router, &id, "approve", GRANTOR_TOK, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // One release, then no more.
    let (status, body) = act(&router, &id, "release", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["key_envelope"], envelope_b64());
    let (status, _b) = act(&router, &id, "release", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

// ---------- fingerprint anchor ----------

#[tokio::test]
async fn public_key_change_between_invite_and_confirm_is_refused() {
    let (router, state, _clock) = fixture().await;
    let id = invite(&router, 3, "takeover").await;
    let (status, body) = act(&router, &id, "accept", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    // A (simulated) server-side key swap between invite and confirm.
    sqlx::query("UPDATE accounts SET public_key = ? WHERE id = ?")
        .bind(vec![3u8; 32])
        .bind(TRUSTEE)
        .execute(state.db.pool())
        .await
        .unwrap();

    let (status, body) = act(
        &router,
        &id,
        "confirm",
        GRANTOR_TOK,
        json!({ "key_envelope": envelope_b64() }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(
        stored_envelope(&state, &id).await.is_none(),
        "a MITM-flagged confirmation must not store an envelope"
    );
}

#[tokio::test]
async fn confirm_requires_a_hosted_trustee_public_key() {
    let (router, state, _clock) = fixture().await;
    // A trustee without a hosted public key (a pre-MT-003 account shape).
    insert_account_session(&state, "em-nokey", "em-sess-nokey", None).await;
    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            "/api/v1/emergency-access",
            GRANTOR_TOK,
            &json!({ "trustee_id": "em-nokey", "mode": "view", "wait_time_days": 0 }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let id = body["id"].as_str().unwrap().to_owned();
    let (status, body) = act(&router, &id, "accept", "em-sess-nokey", json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, body) = act(
        &router,
        &id,
        "confirm",
        GRANTOR_TOK,
        json!({ "key_envelope": envelope_b64() }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
}

// ---------- view vs takeover ----------

/// DR-8: the wait gate guards the *release* of the key envelope, for both
/// modes. The envelope is sealed to the trustee's own public key at confirm
/// time, so only the trustee can unwrap it — `view` (read-only decrypt) and
/// `takeover` (master-password reset) consume the same material differently on
/// the client. A `view` arrangement that handed back no envelope would leave
/// the trustee unable to view anything, so both modes release identically.
#[tokio::test]
async fn view_mode_releases_the_envelope_for_read_only_decrypt() {
    let (router, state, clock) = fixture().await;
    let id = invite(&router, 0, "view").await;
    confirm_chain(&router, &id).await;
    let (status, body) = act(&router, &id, "initiate", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    clock.advance_days(1);

    let (status, body) = act(&router, &id, "release", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mode"], "view");
    assert_eq!(body["released"], true);
    assert_eq!(body["status"], "recovery_approved");
    // The sealed envelope travels for `view` exactly as it does for `takeover`.
    assert_eq!(body["key_envelope"], envelope_b64());
    assert!(!body.to_string().contains(SECRET_KEY_MARKER));
    // Exactly once, for both modes: a second release is refused.
    let (status, body) = act(&router, &id, "release", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(!body.to_string().contains(&envelope_b64()));
    // The escrow stays sealed on the server after delivery (it was not
    // transmitted in the clear; the row keeps its opaque bytes).
    assert!(stored_envelope(&state, &id).await.is_some());
}

// ---------- lifecycle ----------

#[tokio::test]
async fn duplicate_invites_conflict_and_cancel_dissolves_the_arrangement() {
    let (router, _state, _clock) = fixture().await;
    let id = invite(&router, 3, "takeover").await;

    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            "/api/v1/emergency-access",
            GRANTOR_TOK,
            &json!({ "trustee_id": TRUSTEE, "mode": "view", "wait_time_days": 1 }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // Cancel dissolves it; afterwards the trustee sees nothing.
    let (status, _b) = send(
        router.clone(),
        request(
            "DELETE",
            &format!("/api/v1/emergency-access/{id}"),
            Some(&format!("Bearer {GRANTOR_TOK}")),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = get(&router, &id, TRUSTEE_TOK).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // After rejection, re-inviting the same trustee works (a fresh cycle).
    let id2 = invite(&router, 3, "view").await;
    let (status, body) = act(&router, &id2, "reject", GRANTOR_TOK, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            "/api/v1/emergency-access",
            GRANTOR_TOK,
            &json!({ "trustee_id": TRUSTEE, "mode": "view", "wait_time_days": 1 }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn invalid_payloads_and_static_tokens_are_refused() {
    let (router, _state, _clock) = fixture().await;
    for body in [
        json!({ "trustee_id": TRUSTEE, "mode": "nope" }),
        json!({ "trustee_id": TRUSTEE, "mode": "view", "wait_time_days": -1 }),
        json!({ "trustee_id": TRUSTEE, "mode": "view", "wait_time_days": 4000 }),
        json!({ "mode": "view" }),
        json!({ "trustee_id": GRANTOR, "mode": "view" }),
        json!({ "trustee_id": TRUSTEE, "mode": "view", "send_key": "k" }),
    ] {
        let (status, body) = send(
            router.clone(),
            req("POST", "/api/v1/emergency-access", GRANTOR_TOK, &body),
        )
        .await;
        assert!(
            matches!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY | StatusCode::CONFLICT
            ),
            "{body}"
        );
    }
    // A missing trustee is a plain 404.
    let (status, _b) = send(
        router.clone(),
        req(
            "POST",
            "/api/v1/emergency-access",
            GRANTOR_TOK,
            &json!({ "trustee_id": "nobody", "mode": "view" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Static tokens carry no account identity.
    let (status, _b) = send(
        router,
        req("GET", "/api/v1/emergency-access", "em-static", &json!(null)),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

// ---------- Herald alert ----------

/// Capturing Herald stub: records posted payloads, answers 200/{"code":0}.
struct CaptureHerald {
    url: String,
    seen: Arc<Mutex<Vec<serde_json::Value>>>,
}

async fn spawn_capture() -> CaptureHerald {
    let seen: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_for_app = Arc::clone(&seen);
    let app = axum::Router::new().route(
        "/api/v1/notify",
        axum::routing::post(move |body: String| async move {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                seen_for_app.lock().unwrap().push(v);
            }
            axum::Json(serde_json::json!({"code": 0}))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.ok() });
    CaptureHerald { url, seen }
}

#[tokio::test]
async fn initiate_fans_out_a_herald_alert_without_any_secret() {
    let capture = spawn_capture().await;
    let (_router, state) = setup(Some("em-static")).await;
    let clock = Arc::new(TestClock::new(1_767_225_600_000));
    let clock_for_state = Arc::clone(&clock);
    let watch = LoginWatch::with_parts(
        Some(Arc::new(HeraldNotifier::new(
            &capture.url,
            vec!["test-channel".to_string()],
            None,
        ))),
        Arc::new(PrefixGeoResolver),
        Box::new(|| 0),
    );
    let state = state
        .with_login_watch(Arc::new(watch))
        .with_clock(Arc::new(move || clock_for_state.now()));
    insert_account_session(&state, GRANTOR, GRANTOR_TOK, Some(7)).await;
    insert_account_session(&state, TRUSTEE, TRUSTEE_TOK, Some(9)).await;
    let router = crate::build_router(state.clone());

    let id = invite(&router, 7, "takeover").await;
    confirm_chain(&router, &id).await;
    let (status, body) = act(&router, &id, "initiate", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    for _ in 0..50 {
        if !capture.seen.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let seen = capture.seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "exactly one Initiated alert: {seen:?}");
    let payload = &seen[0];
    assert_eq!(payload["type"], "persona.emergency_access");
    assert_eq!(payload["level"], "critical");
    assert_eq!(payload["channels"][0], "test-channel");
    let body = payload["body"].as_str().unwrap();
    assert!(body.contains("7 day wait"), "{body}");
    // The alert carries metadata only — never the envelope or any key marker.
    assert!(!payload.to_string().contains(SECRET_KEY_MARKER));
    assert!(!payload.to_string().contains(&envelope_b64()));
}

// ---------- DR-10 SMTP mail flow ----------

use crate::mail::test_support::{mock_config, spawn_mock_smtp};

#[tokio::test]
async fn initiate_triggers_mail_to_grantor_when_smtp_configured() {
    let capture = spawn_mock_smtp().await;
    let config = mock_config(capture.addr.port());
    let (_router, state) = setup(Some("em-smtp")).await;
    let state = state.with_smtp(config);
    let clock = Arc::new(TestClock::new(1_767_225_600_000));
    let clock_for_state = Arc::clone(&clock);
    let state = state.with_clock(Arc::new(move || clock_for_state.now()));
    insert_account_session(&state, GRANTOR, GRANTOR_TOK, Some(7)).await;
    insert_account_session(&state, TRUSTEE, TRUSTEE_TOK, Some(9)).await;
    let router = crate::build_router(state.clone());

    let id = invite(&router, 7, "takeover").await;
    confirm_chain(&router, &id).await;
    let (status, body) = act(&router, &id, "initiate", TRUSTEE_TOK, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    // Give the spawned mail task time to complete.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let transcript = capture.transcript().await;
    assert!(
        transcript.contains("Emergency access initiated"),
        "EA subject missing: {transcript}"
    );
    // The body is quoted-printable soft-wrapped; "mode:" and "7 days" stay
    // on one line even after wrapping.
    assert!(
        transcript.contains("mode:"),
        "mode label missing from mail body: {transcript}"
    );
    assert!(
        transcript.contains("7 days"),
        "wait window missing from mail body: {transcript}"
    );
    assert!(
        transcript.contains("em-grantor@example.com"),
        "grantor email missing: {transcript}"
    );
    // Zero-knowledge: never the envelope or key marker.
    assert!(
        !transcript.contains(SECRET_KEY_MARKER),
        "secret marker must not appear in mail: {transcript}"
    );
    assert!(
        !transcript.contains(&envelope_b64()),
        "envelope must not appear in mail: {transcript}"
    );
}

#[tokio::test]
async fn initiate_completes_when_smtp_unconfigured() {
    // No SMTP configured — the EA initiate must still succeed (fail-closed mail).
    let (_router, state) = setup(Some("em-nosmtp")).await;
    let clock = Arc::new(TestClock::new(1_767_225_600_000));
    let clock_for_state = Arc::clone(&clock);
    let state = state.with_clock(Arc::new(move || clock_for_state.now()));
    insert_account_session(&state, GRANTOR, GRANTOR_TOK, Some(7)).await;
    insert_account_session(&state, TRUSTEE, TRUSTEE_TOK, Some(9)).await;
    let router = crate::build_router(state.clone());

    let id = invite(&router, 7, "takeover").await;
    confirm_chain(&router, &id).await;
    let (status, body) = act(&router, &id, "initiate", TRUSTEE_TOK, json!({})).await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "initiate must succeed without SMTP: {body}"
    );
}
