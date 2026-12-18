//! E2E test RP + zero-trust negatives for the OIDC provider face.
//!
//! The happy path is the 单3 acceptance run: a test relying party registers
//! (pending), the operator activates it, the browser hits /oidc/authorize,
//! the desktop picks the request off its pending queue, runs the E2EE
//! number-matching challenge with the phone through the relay (untouched),
//! posts the NM-bound decision, the browser is redirected with the code, the
//! RP exchanges it (PKCE + client auth), verifies the EdDSA id_token against
//! the JWKS, and reads `sub` from userinfo. The negatives pin the zero-trust
//! posture: pending clients, wrong redirects, plain PKCE, replayed codes,
//! bystander decisions, unreviewed floods, and the fail-closed face.

use crate::auth::AuthTokens;
use crate::metrics::Metrics;
use crate::state::{test_pool, AppState};
use crate::test_support::{request, send};
use axum::http::StatusCode;
use base64::Engine as _;
use serde_json::json;
use tower::ServiceExt as _;

use persona_core::auth::number_matching as nm;
use persona_core::auth::oidc as proto;

const GROUP_KEY: [u8; 32] = [21u8; 32];
const TOKEN_SPEC: &str = "desktop:tok-desktop,phone:tok-phone";
const ISSUER: &str = "https://id.example.test";
const ACCOUNT_ID: &str = "6f1a2b3c-0000-4000-8000-000000000001";
const ACCOUNT_NAME: &str = "alice";
/// RFC 7636 Appendix B verifier/challenge pair (pinned in core too).
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// Router with the OIDC face enabled (review REQUIRED — the zero-trust
/// default) and two devices on the token list.
async fn setup() -> (axum::Router, AppState) {
    setup_with_auto_approve(false).await
}

async fn setup_with_auto_approve(auto: bool) -> (axum::Router, AppState) {
    let state = AppState::new(
        test_pool().await,
        Some(AuthTokens::parse(TOKEN_SPEC).unwrap()),
        std::sync::Arc::new(Metrics::new(0)),
    )
    .with_oidc(ISSUER, auto);
    sqlx::query("INSERT INTO accounts (id, username) VALUES (?, ?)")
        .bind(ACCOUNT_ID)
        .bind(ACCOUNT_NAME)
        .execute(state.db.pool())
        .await
        .unwrap();
    (crate::build_router(state.clone()), state)
}

/// One raw response (status + headers + full body) for HTML/302 endpoints.
async fn send_raw(
    router: &axum::Router,
    req: axum::http::Request<String>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let response = router.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

/// Register a client (JSON RP face). Returns the registration response.
async fn register_client(router: &axum::Router, name: &str) -> serde_json::Value {
    let body = json!({
        "client_name": name,
        "redirect_uris": ["https://rp.example.test/cb"],
        "token_endpoint_auth_method": "client_secret_basic",
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "scope": "openid",
    })
    .to_string();
    let req = request(
        "POST",
        "/oidc/register",
        None,
        Some("application/json"),
        &body,
    );
    let (status, body) = send(router.clone(), req).await;
    assert_eq!(status, StatusCode::CREATED, "register failed: {body}");
    body
}

/// Operator activates the client (management face, desktop token).
async fn activate_client(router: &axum::Router, client_id: &str) -> StatusCode {
    let req = request(
        "POST",
        &format!("/api/v1/oidc/clients/{client_id}/status"),
        Some(&bearer("tok-desktop")),
        Some("application/json"),
        &json!({ "status": "active" }).to_string(),
    );
    send(router.clone(), req).await.0
}

async fn authorize_json(
    router: &axum::Router,
    client_id: &str,
    overrides: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let mut params = vec![
        ("response_type", "code".to_string()),
        ("client_id", client_id.to_string()),
        ("redirect_uri", "https://rp.example.test/cb".to_string()),
        ("scope", "openid".to_string()),
        ("state", "st-xyz".to_string()),
        ("nonce", "n-abc".to_string()),
        ("code_challenge", CHALLENGE.to_string()),
        ("code_challenge_method", "S256".to_string()),
        ("login_hint", ACCOUNT_NAME.to_string()),
    ];
    if let Some(map) = overrides.as_object() {
        for (key, value) in map {
            let value = value.as_str().unwrap_or_default().to_string();
            params.retain(|(k, _)| k != key);
            params.push((key.as_str(), value));
        }
    }
    let query: String = params
        .iter()
        .map(|(k, v)| format!("{k}={}", utf8_query_escape(v)))
        .collect::<Vec<_>>()
        .join("&");
    let builder = axum::http::Request::builder()
        .method("GET")
        .uri(format!("/oidc/authorize?{query}"))
        .header("accept", "application/json");
    let req = builder.body(String::new()).unwrap();
    send(router.clone(), req).await
}

fn utf8_query_escape(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// The NM leg: enroll both devices, desktop creates a challenge bound to the
/// OIDC client context, phone answers the right digit → approved.
async fn approve_via_number_matching(
    router: &axum::Router,
    client_id: &str,
    client_name: &str,
    txid: &str,
) {
    let desktop_key = nm::derive_signing_key(&GROUP_KEY, "desktop");
    let phone_key = nm::derive_signing_key(&GROUP_KEY, "phone");

    for (device, key) in [("desktop", &desktop_key), ("phone", &phone_key)] {
        let req = request(
            "PUT",
            "/api/v1/nm/pubkey",
            Some(&bearer(&format!("tok-{device}"))),
            Some("application/json"),
            &json!({ "verify_key": nm::verify_key_base64(key) }).to_string(),
        );
        let (status, body) = send(router.clone(), req).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "enroll {device}: {body}");
    }

    let ctx = nm::NmContext {
        device_name: "desktop".into(),
        operation: format!("login: {client_name}"),
        initiated_at: "2026-12-03T10:00:00Z".into(),
        relying_party: Some(nm::NmRpContext {
            client_id: client_id.into(),
            client_name: client_name.into(),
            originating_ip: "203.0.113.7".into(),
        }),
    };
    let payload = nm::NmChallengePayload {
        txid: txid.into(),
        number: "427195".into(),
        digits: 6,
        context: ctx.clone(),
        expires_at: 1_800_000_000,
    };
    let sealed = nm::seal_challenge(&GROUP_KEY, &payload).unwrap();
    let req = request(
        "POST",
        "/api/v1/nm/challenges",
        Some(&bearer("tok-desktop")),
        Some("application/json"),
        &json!({
            "txid": txid,
            "approver_device": "phone",
            "number_hash": nm::number_hash("427195"),
            "context_digest": nm::context_digest(&ctx),
            "context": ctx,
            "digits": 6,
            "sealed_challenge": base64::engine::general_purpose::STANDARD.encode(sealed),
        })
        .to_string(),
    );
    let (status, body) = send(router.clone(), req).await;
    assert_eq!(status, StatusCode::CREATED, "nm create: {body}");

    let envelope = nm::sign_response(
        &phone_key,
        txid,
        "427195",
        &ctx,
        nm::NmDecision::Approve,
        false,
    )
    .unwrap();
    let req = request(
        "POST",
        &format!("/api/v1/nm/challenges/{txid}/response"),
        Some(&bearer("tok-phone")),
        Some("application/json"),
        &json!({ "payload": envelope.payload, "signature": envelope.signature }).to_string(),
    );
    let (status, body) = send(router.clone(), req).await;
    assert_eq!(status, StatusCode::OK, "nm respond: {body}");
}

/// The full 单3 acceptance flow, end to end.
#[tokio::test]
async fn full_oidc_login_flow_with_number_matching() {
    let (router, state) = setup().await;

    // 1. dynamic registration lands pending.
    let reg = register_client(&router, "Test RP").await;
    let client_id = reg["client_id"].as_str().unwrap().to_string();
    let secret = reg["client_secret"].as_str().unwrap().to_string();
    assert_eq!(reg["client_status"], "pending");

    // 2. operator review activates it.
    assert_eq!(activate_client(&router, &client_id).await, StatusCode::OK);

    // 3. authorize (JSON RP face).
    let (status, body) = authorize_json(&router, &client_id, json!({})).await;
    assert_eq!(status, StatusCode::OK, "authorize: {body}");
    let authorization_id = body["authorization_id"].as_str().unwrap().to_string();
    assert_eq!(body["status"], "pending");

    // 4. the desktop sees it on the pending queue.
    let req = request(
        "GET",
        &format!("/api/v1/oidc/authorizations/pending?account_id={ACCOUNT_ID}"),
        Some(&bearer("tok-desktop")),
        None,
        "",
    );
    let (status, body) = send(router.clone(), req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["pending"].as_array().unwrap().len(), 1);
    assert_eq!(body["pending"][0]["client_name"], "Test RP");
    assert_eq!(body["pending"][0]["id"], authorization_id.as_str());

    // The unfiltered poll (the OidcManagementClient's default) sees it too.
    let req = request(
        "GET",
        "/api/v1/oidc/authorizations/pending",
        Some(&bearer("tok-desktop")),
        None,
        "",
    );
    let (status, body) = send(router.clone(), req).await;
    assert_eq!(status, StatusCode::OK);
    let unfiltered = body["pending"].as_array().unwrap();
    assert!(
        unfiltered
            .iter()
            .any(|row| row["id"] == authorization_id.as_str()),
        "unfiltered queue must contain {authorization_id}: {body}"
    );

    // 5. the number-matching approval leg through the E2EE relay.
    approve_via_number_matching(&router, &client_id, "Test RP", "tx-oidc-1").await;

    // 6. the desktop posts the NM-bound decision, gets the one-time code.
    let req = request(
        "POST",
        &format!("/api/v1/oidc/authorizations/{authorization_id}/decision"),
        Some(&bearer("tok-desktop")),
        Some("application/json"),
        &json!({
            "decision": "approve",
            "nm_txid": "tx-oidc-1",
            "nm_receipt": { "payload": "test", "signature": "test-sig" },
        })
        .to_string(),
    );
    let (status, body) = send(router.clone(), req).await;
    assert_eq!(status, StatusCode::OK, "decision: {body}");
    let code = body["code"].as_str().unwrap().to_string();
    assert_eq!(body["status"], "approved");

    // 7. the browser polling page is redirected with the code + state.
    let req = axum::http::Request::builder()
        .method("GET")
        .uri(format!("/oidc/authorize/status?id={authorization_id}"))
        .header("accept", "text/html")
        .body(String::new())
        .unwrap();
    let (status, headers, _) = send_raw(&router, req).await;
    assert_eq!(status, StatusCode::FOUND);
    let location = headers["location"].to_str().unwrap();
    assert!(
        location.starts_with("https://rp.example.test/cb?code="),
        "{location}"
    );
    assert!(location.contains("state=st-xyz"), "{location}");

    // 8. the RP exchanges the code (Basic client auth + PKCE).
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"));
    let form = [
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("redirect_uri", "https://rp.example.test/cb"),
        ("code_verifier", VERIFIER),
    ]
    .map(|(k, v)| format!("{k}={}", utf8_query_escape(v)))
    .join("&");
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/oidc/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("authorization", format!("Basic {basic}"))
        .body(form)
        .unwrap();
    let (status, body) = send(router.clone(), req).await;
    assert_eq!(status, StatusCode::OK, "token: {body}");
    let access_token = body["access_token"].as_str().unwrap();
    let id_token = body["id_token"].as_str().unwrap();
    assert_eq!(body["token_type"], "Bearer");

    // 9. the RP verifies the id_token against the JWKS (independent path:
    // fetch the key document, verify, then read claims).
    let req = request("GET", "/.well-known/jwks.json", None, None, "");
    let (_, jwks_body) = send(router.clone(), req).await;
    let x = jwks_body["keys"][0]["x"].as_str().unwrap();
    let point: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(x)
        .unwrap()
        .try_into()
        .unwrap();
    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&point).unwrap();
    let payload = proto::verify_eddsa(&verifying_key, id_token).unwrap();
    let claims: serde_json::Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(claims["iss"], ISSUER);
    assert_eq!(claims["sub"], ACCOUNT_ID);
    assert_eq!(claims["aud"], client_id.as_str());
    assert_eq!(claims["azp"], client_id.as_str());
    assert_eq!(claims["nonce"], "n-abc");
    assert_eq!(claims["amr"], json!(["nm"]));
    let (_status, _headers, discovery) = send_raw(
        &router,
        axum::http::Request::builder()
            .method("GET")
            .uri("/.well-known/openid-configuration")
            .body(String::new())
            .unwrap(),
    )
    .await;
    assert!(discovery.contains(ISSUER));

    // 10. userinfo: the identity is the account id and nothing else.
    let req = request(
        "GET",
        "/oidc/userinfo",
        Some(&bearer(access_token)),
        None,
        "",
    );
    let (status, body) = send(router.clone(), req).await;
    assert_eq!(status, StatusCode::OK, "userinfo: {body}");
    let body_map = body.as_object().unwrap();
    assert_eq!(
        body_map.len(),
        1,
        "userinfo must carry sub only: {body_map:?}"
    );
    assert_eq!(body["sub"], ACCOUNT_ID);

    // 11. the code is single-use: replay is a uniform invalid_grant.
    let form = [
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("redirect_uri", "https://rp.example.test/cb"),
        ("code_verifier", VERIFIER),
    ]
    .map(|(k, v)| format!("{k}={}", utf8_query_escape(v)))
    .join("&");
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/oidc/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("authorization", format!("Basic {basic}"))
        .body(form)
        .unwrap();
    let (status, body) = send(router.clone(), req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], proto::ERR_INVALID_GRANT);

    // 12. the audit trail holds the whole chain.
    let events: Vec<(String,)> = sqlx::query_as("SELECT event FROM oidc_audit ORDER BY at")
        .fetch_all(state.db.pool())
        .await
        .unwrap();
    let events: Vec<String> = events.into_iter().map(|(e,)| e).collect();
    for expected in [
        proto::AUDIT_CLIENT_REGISTERED,
        proto::AUDIT_CLIENT_APPROVED,
        proto::AUDIT_AUTHORIZE_START,
        proto::AUDIT_AUTHORIZE_APPROVED,
        proto::AUDIT_TOKEN_ISSUED,
    ] {
        assert!(
            events.contains(&expected.to_string()),
            "missing {expected} in {events:?}"
        );
    }
}

/// A pending (unreviewed) client cannot start logins — the zero-trust gate.
#[tokio::test]
async fn pending_client_cannot_authorize() {
    let (router, _state) = setup().await;
    let reg = register_client(&router, "Sneaky RP").await;
    let client_id = reg["client_id"].as_str().unwrap();
    let (status, body) = authorize_json(&router, client_id, json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], proto::ERR_INVALID_REQUEST);
}

/// redirect_uri must be an exact registered string.
#[tokio::test]
async fn redirect_uri_must_match_exactly() {
    let (router, _state) = setup().await;
    let reg = register_client(&router, "Exact RP").await;
    let client_id = reg["client_id"].as_str().unwrap().to_string();
    assert_eq!(activate_client(&router, &client_id).await, StatusCode::OK);
    let (status, _body) = authorize_json(
        &router,
        &client_id,
        json!({ "redirect_uri": "https://rp.example.test/cb/extra" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _body) = authorize_json(
        &router,
        &client_id,
        json!({ "redirect_uri": "https://rp.example.test/cb#frag" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// PKCE S256 is mandatory — `plain` and missing challenges are dead.
#[tokio::test]
async fn plain_pkce_is_rejected() {
    let (router, _state) = setup().await;
    let reg = register_client(&router, "PKCE RP").await;
    let client_id = reg["client_id"].as_str().unwrap().to_string();
    assert_eq!(activate_client(&router, &client_id).await, StatusCode::OK);
    let (status, _body) = authorize_json(
        &router,
        &client_id,
        json!({ "code_challenge_method": "plain", "code_challenge": CHALLENGE }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _body) = authorize_json(
        &router,
        &client_id,
        json!({ "code_challenge_method": "", "code_challenge": "" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// A wrong PKCE verifier fails the exchange; the right one then still works
/// (the code was NOT burned by the failed attempt).
#[tokio::test]
async fn wrong_pkce_verifier_fails_but_code_survives() {
    let (router, _state) = setup().await;
    let reg = register_client(&router, "Retry RP").await;
    let client_id = reg["client_id"].as_str().unwrap().to_string();
    let secret = reg["client_secret"].as_str().unwrap().to_string();
    assert_eq!(activate_client(&router, &client_id).await, StatusCode::OK);

    let (status, body) = authorize_json(&router, &client_id, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let authorization_id = body["authorization_id"].as_str().unwrap().to_string();

    approve_via_number_matching(&router, &client_id, "Retry RP", "tx-pkce-1").await;
    let req = request(
        "POST",
        &format!("/api/v1/oidc/authorizations/{authorization_id}/decision"),
        Some(&bearer("tok-desktop")),
        Some("application/json"),
        &json!({ "decision": "approve", "nm_txid": "tx-pkce-1" }).to_string(),
    );
    let (status, body) = send(router.clone(), req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let code = body["code"].as_str().unwrap().to_string();

    let basic = base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"));
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", "https://rp.example.test/cb"),
        (
            "code_verifier",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ), // 43 chars, wrong
    ]
    .map(|(k, v)| format!("{k}={}", utf8_query_escape(v)))
    .join("&");
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/oidc/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("authorization", format!("Basic {basic}"))
        .body(form)
        .unwrap();
    let (status, body) = send(router.clone(), req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], proto::ERR_INVALID_GRANT);

    // The correct verifier still exchanges (the failed attempt must not
    // have consumed the code — only a SUCCESSFUL exchange burns it).
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", "https://rp.example.test/cb"),
        ("code_verifier", VERIFIER),
    ]
    .map(|(k, v)| format!("{k}={}", utf8_query_escape(v)))
    .join("&");
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/oidc/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("authorization", format!("Basic {basic}"))
        .body(form)
        .unwrap();
    let (status, _body) = send(router.clone(), req).await;
    assert_eq!(status, StatusCode::OK);
}

/// A device that did not request the challenge cannot post the decision.
#[tokio::test]
async fn bystander_device_cannot_approve() {
    let (router, _state) = setup().await;
    let reg = register_client(&router, "Bystander RP").await;
    let client_id = reg["client_id"].as_str().unwrap().to_string();
    assert_eq!(activate_client(&router, &client_id).await, StatusCode::OK);
    let (status, body) = authorize_json(&router, &client_id, json!({})).await;
    let authorization_id = body["authorization_id"].as_str().unwrap().to_string();
    assert_eq!(status, StatusCode::OK);

    approve_via_number_matching(&router, &client_id, "Bystander RP", "tx-bystander-1").await;

    // phone (the approver, not the requester) tries to post the decision.
    let req = request(
        "POST",
        &format!("/api/v1/oidc/authorizations/{authorization_id}/decision"),
        Some(&bearer("tok-phone")),
        Some("application/json"),
        &json!({ "decision": "approve", "nm_txid": "tx-bystander-1" }).to_string(),
    );
    let (status, _body) = send(router.clone(), req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The desktop (the challenge requester) can still approve afterwards.
    let req = request(
        "POST",
        &format!("/api/v1/oidc/authorizations/{authorization_id}/decision"),
        Some(&bearer("tok-desktop")),
        Some("application/json"),
        &json!({ "decision": "approve", "nm_txid": "tx-bystander-1" }).to_string(),
    );
    let (status, body) = send(router.clone(), req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A deny decision lands and terminalizes the request.
#[tokio::test]
async fn deny_decision_terminalizes() {
    let (router, _state) = setup().await;
    let reg = register_client(&router, "Denied RP").await;
    let client_id = reg["client_id"].as_str().unwrap().to_string();
    assert_eq!(activate_client(&router, &client_id).await, StatusCode::OK);
    let (status, body) = authorize_json(&router, &client_id, json!({})).await;
    let authorization_id = body["authorization_id"].as_str().unwrap().to_string();
    assert_eq!(status, StatusCode::OK);

    let req = request(
        "POST",
        &format!("/api/v1/oidc/authorizations/{authorization_id}/decision"),
        Some(&bearer("tok-desktop")),
        Some("application/json"),
        &json!({ "decision": "deny" }).to_string(),
    );
    let (status, body) = send(router.clone(), req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "denied");

    // The browser page shows the terminal denial (no code involved).
    let req = axum::http::Request::builder()
        .method("GET")
        .uri(format!("/oidc/authorize/status?id={authorization_id}"))
        .header("accept", "text/html")
        .body(String::new())
        .unwrap();
    let (status, _headers, page) = send_raw(&router, req).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Denied"), "{page}");

    // A second decision is rejected (no longer pending).
    let req = request(
        "POST",
        &format!("/api/v1/oidc/authorizations/{authorization_id}/decision"),
        Some(&bearer("tok-desktop")),
        Some("application/json"),
        &json!({ "decision": "approve" }).to_string(),
    );
    let (status, _body) = send(router.clone(), req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// The authorize endpoint rate cap (10/min per client, audit-ledger based).
#[tokio::test]
async fn authorize_rate_limit_kicks_in() {
    let (router, _state) = setup().await;
    let reg = register_client(&router, "Flood RP").await;
    let client_id = reg["client_id"].as_str().unwrap().to_string();
    assert_eq!(activate_client(&router, &client_id).await, StatusCode::OK);

    for _ in 0..10 {
        let (status, _body) = authorize_json(&router, &client_id, json!({})).await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, body) = authorize_json(&router, &client_id, json!({})).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"], proto::ERR_INVALID_REQUEST);
}

/// The management face is bearer-gated; registration/discovery are
/// fail-closed without an issuer.
#[tokio::test]
async fn management_needs_bearer_and_disabled_face_is_503() {
    let (router, _state) = setup().await;
    let req = request("GET", "/api/v1/oidc/clients", None, None, "");
    let (status, _body) = send(router.clone(), req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Fail-closed: same router shape but no issuer configured.
    let state = AppState::new(
        test_pool().await,
        Some(AuthTokens::parse(TOKEN_SPEC).unwrap()),
        std::sync::Arc::new(Metrics::new(0)),
    );
    let router = crate::build_router(state);
    let req = request("GET", "/.well-known/openid-configuration", None, None, "");
    let (status, _body) = send(router.clone(), req).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let req = request(
        "POST",
        "/oidc/register",
        None,
        Some("application/json"),
        "{}",
    );
    let (status, _body) = send(router.clone(), req).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    // Full valid query — the Query extractor rejects incomplete URLs with a
    // 400 BEFORE the handler's fail-closed check would fire.
    let req = axum::http::Request::builder()
        .method("GET")
        .uri(format!(
            "/oidc/authorize?response_type=code&client_id=x&redirect_uri={}&scope=openid&code_challenge={CHALLENGE}&code_challenge_method=S256",
            "https%3A%2F%2Frp.example.test%2Fcb"
        ))
        .header("accept", "application/json")
        .body(String::new())
        .unwrap();
    let (status, _body) = send(router.clone(), req).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

/// Auto-approve (documented single-operator opt-out) activates at
/// registration, skipping the review hop.
#[tokio::test]
async fn auto_approve_activates_on_registration() {
    let (router, _state) = setup_with_auto_approve(true).await;
    let reg = register_client(&router, "Solo RP").await;
    assert_eq!(reg["client_status"], "active");
    let client_id = reg["client_id"].as_str().unwrap();
    let (status, _body) = authorize_json(&router, client_id, json!({})).await;
    assert_eq!(status, StatusCode::OK);
}

/// An unknown login_hint (account) is a hard stop — the queue is per-account.
#[tokio::test]
async fn unknown_login_hint_is_rejected() {
    let (router, _state) = setup().await;
    let reg = register_client(&router, "Ghost RP").await;
    let client_id = reg["client_id"].as_str().unwrap().to_string();
    assert_eq!(activate_client(&router, &client_id).await, StatusCode::OK);
    let (status, _body) = authorize_json(
        &router,
        &client_id,
        json!({ "login_hint": "no-such-account" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
