use super::*;
use crate::test_support::{request, send, setup};
use axum::http::StatusCode;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::json;

const TOKEN: &str = "test-token";

async fn router() -> axum::Router {
    let (router, _) = setup(Some(TOKEN)).await;
    router
}

fn req(method: &str, uri: &str, body: &str) -> axum::http::Request<String> {
    request(
        method,
        uri,
        Some(&format!("Bearer {TOKEN}")),
        Some("application/json"),
        body,
    )
}

fn get_req(uri: &str) -> axum::http::Request<String> {
    request("GET", uri, Some(&format!("Bearer {TOKEN}")), None, "")
}

fn b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}
// ---- First batch of the M2 verification chain: real account SRP handshake / real passkey attestation / session evidence ----

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use persona_core::crypto::passkey;

const SRP_DEVICE: &str = "primary";
const SRP_PASSWORD: &str = "correct horse battery staple";
const RP_ID: &str = "example.com";
const ORIGIN: &str = "https://example.com";

async fn setup_state() -> (axum::Router, crate::state::AppState) {
    crate::test_support::setup(Some(TOKEN)).await
}

pub(super) async fn create_account(router: &axum::Router, username: &str) -> String {
    let (status, body) = send(
        router.clone(),
        request(
            "POST",
            "/api/v1/accounts/register",
            None,
            Some("application/json"),
            &json!({"username": username}).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["account_id"].as_str().unwrap().to_string()
}

async fn register_account_srp(router: &axum::Router, account_id: &str) {
    let reg = srp::register_verifier(SRP_DEVICE, SRP_PASSWORD).unwrap();
    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/accounts/{account_id}/srp/register"),
            &json!({
                "device_name": SRP_DEVICE,
                "salt": b64(&reg.salt),
                "verifier": b64(&reg.verifier),
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Initiates an account SRP challenge and returns (session_id, salt, server_public).
async fn account_srp_challenge(
    router: &axum::Router,
    account_id: &str,
) -> (String, Vec<u8>, Vec<u8>) {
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
    (
        resp["session_id"].as_str().unwrap().to_owned(),
        B64.decode(resp["salt"].as_str().unwrap()).unwrap(),
        B64.decode(resp["server_public"].as_str().unwrap()).unwrap(),
    )
}

/// Completes a full account SRP handshake once; with a wrong password verify lands on 401 (the
/// client can always compute M1 in SRP math — the rejection happens at the
/// server-side server_verify).
async fn attempt_account_srp_login(
    router: &axum::Router,
    account_id: &str,
    password: &str,
) -> (StatusCode, serde_json::Value) {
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
        .process(SRP_DEVICE, password, &salt, &server_public)
        .unwrap();
    send(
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
    .await
}

async fn account_session_count(state: &crate::state::AppState, account_id: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM account_sessions WHERE account_id = ?")
        .bind(account_id)
        .fetch_one(state.db.pool())
        .await
        .unwrap()
}

async fn account_passkey_count(state: &crate::state::AppState, account_id: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM account_passkeys WHERE account_id = ?")
        .bind(account_id)
        .fetch_one(state.db.pool())
        .await
        .unwrap()
}

// ---- Account SRP: challenge emits a real B, verify checks the client_proof ----

/// Goes through create-options (returns options JSON with the server-issued challenge).
async fn get_create_options(router: &axum::Router, account_id: &str) -> serde_json::Value {
    let (status, body) = send(
        router.clone(),
        request(
            "POST",
            &format!("/api/v1/accounts/{account_id}/passkeys/create-options"),
            None,
            Some("application/json"),
            &json!({
                "rp_id": RP_ID,
                "rp_name": "Example",
                "user_handle": B64URL.encode(b"user-1"),
                "user_name": "alice@example.com",
                "user_display_name": "Alice",
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

fn create_client_data(challenge: &str) -> String {
    format!(r#"{{"type":"webauthn.create","challenge":"{challenge}","origin":"{ORIGIN}"}}"#)
}

/// Completes software-authenticator registration using the server-issued challenge (returns the registration artifacts).
async fn register_account_passkey(
    router: &axum::Router,
    account_id: &str,
) -> passkey::RegistrationOutput {
    let options = get_create_options(router, account_id).await;
    let challenge = options["challenge"].as_str().unwrap();
    let client_data = create_client_data(challenge);
    let reg = passkey::register_passkey(RP_ID, ORIGIN, client_data.as_bytes(), false).unwrap();

    let (status, body) = send(
        router.clone(),
        request(
            "POST",
            &format!("/api/v1/accounts/{account_id}/passkeys/register"),
            None,
            Some("application/json"),
            &json!({
                "attestation_response": {
                    "credentialId": B64URL.encode(&reg.credential_id),
                    "attestationObject": B64URL.encode(&reg.attestation_object),
                },
                "client_data_json": B64URL.encode(client_data.as_bytes()),
                "origin": ORIGIN,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["passkey_id"].as_str().unwrap(),
        B64URL.encode(&reg.credential_id)
    );
    reg
}
/// Goes through login-options and completes one assertion using the returned challenge.
async fn login_options_and_assert(
    router: &axum::Router,
    account_id: &str,
    reg: &passkey::RegistrationOutput,
) -> (String, passkey::AssertionOutput) {
    let (status, body) = send(
        router.clone(),
        request(
            "POST",
            &format!("/api/v1/accounts/{account_id}/passkeys/login-options"),
            None,
            Some("application/json"),
            &json!({"credential_id": B64URL.encode(&reg.credential_id)}).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rp_id"].as_str().unwrap(), RP_ID);
    let challenge = body["challenge"].as_str().unwrap().to_owned();

    let client_data =
        format!(r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{ORIGIN}"}}"#);
    let out = passkey::assert_passkey(
        RP_ID,
        ORIGIN,
        client_data.as_bytes(),
        &reg.signing_key,
        false,
    )
    .unwrap();
    (client_data, out)
}

fn assertion_body(passkey_id: &str, client_data: &str, out: &passkey::AssertionOutput) -> String {
    json!({
        "passkey_assertion": {
            "credential_id": passkey_id,
            "client_data_json": B64URL.encode(client_data.as_bytes()),
            "origin": ORIGIN,
            "authenticator_data": B64URL.encode(&out.authenticator_data),
            "signature": B64URL.encode(&out.signature_der),
        }
    })
    .to_string()
}

mod account_srp;
mod duo_2fa;
mod edge;
mod email_2fa;
mod flow;
mod passkey_ep;
mod public_key;
mod sessions;
mod totp_2fa;
mod yubikey_2fa;
