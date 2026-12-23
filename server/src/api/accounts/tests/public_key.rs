//! MT-003: hosted account X25519 public key (DR-2) — registration-time upload,
//! one-shot immutable initialization, and the owner-scoped info endpoint.

use super::*;

fn account_req(method: &str, uri: &str, body: &str) -> axum::http::Request<String> {
    request(
        method,
        uri,
        Some(&format!("Bearer {TOKEN}")),
        Some("application/json"),
        body,
    )
}

#[tokio::test]
async fn register_accepts_and_echoes_the_public_key() {
    let router = router().await;
    let key = b64(&[9u8; 32]);
    let (status, body) = send(
        router.clone(),
        request(
            "POST",
            "/api/v1/accounts/register",
            None,
            Some("application/json"),
            &json!({"username": "keyed@example.com", "public_key": key}).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["public_key"], key);
    let account_id = body["account_id"].as_str().unwrap();

    // Owner-scoped info endpoint returns the hosted key.
    let (status, body) = send(
        router.clone(),
        account_req("GET", &format!("/api/v1/accounts/{account_id}"), ""),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["public_key"], key);
    assert_eq!(body["username"], "keyed@example.com");
}

#[tokio::test]
async fn register_rejects_malformed_public_key() {
    let router = router().await;
    for (label, key) in [
        ("bad base64", "!!!"),
        (
            "wrong length",
            b64(&[1u8; 16]).as_str().to_owned().leak() as &str,
        ),
    ] {
        let (status, body) = send(
            router.clone(),
            request(
                "POST",
                "/api/v1/accounts/register",
                None,
                Some("application/json"),
                &json!({"username": format!("{label}@example.com"), "public_key": key}).to_string(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{label}: {body}");
    }
}

#[tokio::test]
async fn public_key_is_set_once_and_immutable() {
    let router = router().await;
    let account_id = create_account(&router, "setonce@example.com").await;
    let uri = format!("/api/v1/accounts/{account_id}/public-key");

    // Legacy accounts start with NULL.
    let (status, body) = send(
        router.clone(),
        account_req("GET", &format!("/api/v1/accounts/{account_id}"), ""),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["public_key"].is_null());

    let first = b64(&[1u8; 32]);
    let (status, body) = send(
        router.clone(),
        account_req("PUT", &uri, &json!({ "public_key": first }).to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    // Overwrite attempts conflict (DR-2 anti-tamper: fingerprints anchor on this key).
    let second = b64(&[2u8; 32]);
    let (status, _) = send(
        router.clone(),
        account_req("PUT", &uri, &json!({ "public_key": second }).to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, body) = send(
        router.clone(),
        account_req("GET", &format!("/api/v1/accounts/{account_id}"), ""),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["public_key"], first);
}

#[tokio::test]
async fn public_key_endpoints_require_auth_and_known_account() {
    let router = router().await;
    let account_id = create_account(&router, "guard@example.com").await;

    // No bearer -> 401 on both endpoints.
    let (status, _) = send(
        router.clone(),
        request(
            "GET",
            &format!("/api/v1/accounts/{account_id}"),
            None,
            None,
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send(
        router.clone(),
        request(
            "PUT",
            &format!("/api/v1/accounts/{account_id}/public-key"),
            None,
            Some("application/json"),
            &json!({ "public_key": b64(&[3u8; 32]) }).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Unknown account -> 404.
    let missing = uuid::Uuid::new_v4();
    let (status, _) = send(
        router.clone(),
        account_req(
            "PUT",
            &format!("/api/v1/accounts/{missing}/public-key"),
            &json!({ "public_key": b64(&[3u8; 32]) }).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = send(
        router.clone(),
        account_req("GET", &format!("/api/v1/accounts/{missing}"), ""),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
