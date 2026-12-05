use super::*;

use crate::auth::AuthTokens;

use crate::metrics::Metrics;

use crate::state::{test_pool, AppState};

use crate::test_support::request;

use ed25519_dalek::SigningKey;

use tower::ServiceExt as _;

const GROUP_KEY: [u8; 32] = [11u8; 32];

/// token spec: three devices — desktop (requester), phone (approver),
/// watcher (a bystander enrolled device for the panic fan-out).
const TOKEN_SPEC: &str = "desktop:tok-desktop,phone:tok-phone,watcher:tok-watch";

async fn setup() -> (axum::Router, AppState) {
    let tokens = AuthTokens::parse(TOKEN_SPEC).unwrap();
    let state = AppState::new(
        test_pool().await,
        Some(tokens),
        std::sync::Arc::new(Metrics::new(0)),
    );
    (crate::build_router(state.clone()), state)
}

fn desktop_key() -> SigningKey {
    nm::derive_signing_key(&GROUP_KEY, "desktop")
}

fn phone_key() -> SigningKey {
    nm::derive_signing_key(&GROUP_KEY, "phone")
}

fn context(op: &str) -> nm::NmContext {
    nm::NmContext {
        device_name: "desktop".into(),
        operation: op.into(),
        initiated_at: "2026-12-03T10:00:00Z".into(),
        relying_party: None,
    }
}

async fn enroll(router: &axum::Router, token: &str, verify_key: &str) -> StatusCode {
    let body = json!({ "verify_key": verify_key }).to_string();
    let req = request(
        "PUT",
        "/api/v1/nm/pubkey",
        Some(&format!("Bearer {token}")),
        Some("application/json"),
        &body,
    );
    router.clone().oneshot(req).await.unwrap().status()
}

#[allow(clippy::too_many_arguments)]
async fn create_challenge(
    router: &axum::Router,
    token: &str,
    txid: &str,
    approver: &str,
    number: Option<&str>,
    ctx: &nm::NmContext,
    digits: u8,
) -> (StatusCode, serde_json::Value) {
    let number_hash = number.map(nm::number_hash).unwrap_or_default();
    let payload = nm::NmChallengePayload {
        txid: txid.into(),
        number: number.unwrap_or_default().into(),
        digits,
        context: ctx.clone(),
        expires_at: 1_800_000_000,
    };
    let sealed = nm::seal_challenge(&GROUP_KEY, &payload).unwrap();
    let body = json!({
        "txid": txid,
        "approver_device": approver,
        "number_hash": number_hash,
        "context_digest": nm::context_digest(ctx),
        "context": ctx,
        "digits": digits,
        "sealed_challenge": B64.encode(sealed),
    })
    .to_string();
    let req = request(
        "POST",
        "/api/v1/nm/challenges",
        Some(&format!("Bearer {token}")),
        Some("application/json"),
        &body,
    );
    let response = router.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
    (status, json)
}

#[allow(clippy::too_many_arguments)] // E2E helper; the wire shape genuinely has this many knobs
async fn respond(
    router: &axum::Router,
    token: &str,
    txid: &str,
    signing_key: &SigningKey,
    number: &str,
    decision: nm::NmDecision,
    same_device: bool,
    ctx: &nm::NmContext,
) -> (StatusCode, serde_json::Value) {
    let envelope =
        nm::sign_response(signing_key, txid, number, ctx, decision, same_device).unwrap();
    let body = json!({
        "payload": envelope.payload,
        "signature": envelope.signature,
    })
    .to_string();
    let req = request(
        "POST",
        &format!("/api/v1/nm/challenges/{txid}/response"),
        Some(&format!("Bearer {token}")),
        Some("application/json"),
        &body,
    );
    let response = router.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
    (status, json)
}

async fn get_json(
    router: &axum::Router,
    token: &str,
    uri: &str,
) -> (StatusCode, serde_json::Value) {
    let req = request("GET", uri, Some(&format!("Bearer {token}")), None, "");
    let response = router.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
    (status, json)
}

fn watcher_key_helper() -> SigningKey {
    nm::derive_signing_key(&GROUP_KEY, "watcher")
}

mod device_access;
mod flow;
mod rate_limits;
