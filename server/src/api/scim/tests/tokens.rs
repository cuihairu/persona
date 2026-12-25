//! MT-IAM-001a token tests: management gating, the provisioning bearer's
//! identity semantics, rotation/revocation, and the audit stamp.

use super::*;

#[tokio::test]
async fn create_returns_bearer_once_and_list_is_metadata_only() {
    let (router, state) = fixture().await;
    let org_id = create_org(&router).await;
    let (token_id, bearer) = create_scim_token(&router, &org_id).await;
    assert!(bearer.starts_with("psc_"), "a real random token: {bearer}");

    // The list never carries the plaintext or the digest.
    let (status, body) = send(
        router.clone(),
        org_req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/scim-tokens"),
            OWNER_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let tokens = body["tokens"].as_array().unwrap();
    assert_eq!(tokens.len(), 1);
    assert!(tokens[0].get("bearer").is_none(), "no plaintext in list");
    assert!(tokens[0].get("token_hash").is_none(), "no digest in list");
    assert_eq!(tokens[0]["id"], token_id);
    assert_eq!(tokens[0]["name"], "entra-provisioning");

    // The raw token is absent from the DB row — only the SHA-256 digest is
    // stored, and it never equals the plaintext.
    let stored: String = sqlx::query_scalar("SELECT token_hash FROM org_scim_tokens WHERE id = ?")
        .bind(&token_id)
        .fetch_one(state.db.pool())
        .await
        .unwrap();
    assert_ne!(stored, bearer);
    assert!(!stored.contains(&bearer));
    assert_eq!(
        stored,
        persona_core::auth::oidc::hash_secret(&bearer),
        "base64url SHA-256 at rest"
    );
}

#[tokio::test]
async fn token_management_requires_owner_admin() {
    let (router, _state) = fixture().await;
    let org_id = create_org(&router).await;

    // A confirmed regular member cannot manage tokens.
    enroll(&router, &org_id, INVITEE, INVITEE_TOK).await;
    let (status, _body) = send(
        router.clone(),
        org_req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/scim-tokens"),
            INVITEE_TOK,
            &json!({ "name": "nope" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // An outsider is shaped like a missing org.
    let (status, _body) = send(
        router.clone(),
        org_req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/scim-tokens"),
            OUTSIDER_TOK,
            &json!({ "name": "nope" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Bad names are rejected before any token is created.
    for name in ["", &"n".repeat(101)] {
        let (status, _body) = send(
            router.clone(),
            org_req(
                "POST",
                &format!("/api/v1/orgs/{org_id}/scim-tokens"),
                OWNER_TOK,
                &json!({ "name": name }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }
}

#[tokio::test]
async fn wrong_revoked_and_unknown_tokens_are_identical_401s() {
    let (router, _state) = fixture().await;
    let org_id = create_org(&router).await;
    let (token_id, bearer) = create_scim_token(&router, &org_id).await;

    // Revoke, then compare every failure shape.
    let (status, _body) = send(
        router.clone(),
        org_req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/scim-tokens/{token_id}/revoke"),
            OWNER_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (s1, b1) = send(
        router.clone(),
        scim_req("GET", "/scim/v2/Users", &bearer, None),
    )
    .await;
    let (s2, b2) = send(
        router.clone(),
        scim_req("GET", "/scim/v2/Users", "psc_doesnotexist", None),
    )
    .await;
    let (s3, b3) = send(
        router.clone(),
        scim_req("GET", "/scim/v2/Users", &format!("{bearer}-wrong"), None),
    )
    .await;
    assert_eq!(s1, StatusCode::UNAUTHORIZED);
    assert_eq!(s2, StatusCode::UNAUTHORIZED);
    assert_eq!(s3, StatusCode::UNAUTHORIZED);
    assert_eq!(b1, b2, "identical 401 body for revoked and unknown");
    assert_eq!(b2, b3, "identical 401 body for unknown and wrong");
    assert_scim_error(&b1, "401");
}

#[tokio::test]
async fn rotate_invalidates_the_old_bearer_and_returns_a_new_one_once() {
    let (router, state) = fixture().await;
    let org_id = create_org(&router).await;
    let (token_id, old_bearer) = create_scim_token(&router, &org_id).await;
    let hash_before: String =
        sqlx::query_scalar("SELECT token_hash FROM org_scim_tokens WHERE id = ?")
            .bind(&token_id)
            .fetch_one(state.db.pool())
            .await
            .unwrap();

    let (status, body) = send(
        router.clone(),
        org_req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/scim-tokens/{token_id}/rotate"),
            OWNER_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let new_bearer = body["bearer"].as_str().unwrap().to_owned();
    assert_ne!(new_bearer, old_bearer);

    // The old bearer is dead (same 401 as unknown); the new one works.
    let (status, _) = send(
        router.clone(),
        scim_req("GET", "/scim/v2/Users", &old_bearer, None),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) = send(
        router.clone(),
        scim_req("GET", "/scim/v2/Users", &new_bearer, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The stored digest changed, and it is the digest of the new plaintext.
    let hash_now: String =
        sqlx::query_scalar("SELECT token_hash FROM org_scim_tokens WHERE id = ?")
            .bind(&token_id)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    assert_ne!(hash_now, hash_before);
    assert_eq!(hash_now, persona_core::auth::oidc::hash_secret(&new_bearer));

    // A revoked token cannot be rotated.
    let (status, _body) = send(
        router.clone(),
        org_req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/scim-tokens/{token_id}/revoke"),
            OWNER_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _body) = send(
        router.clone(),
        org_req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/scim-tokens/{token_id}/rotate"),
            OWNER_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_scim_token_cannot_touch_the_org_management_or_vault_routes() {
    let (router, _state) = fixture().await;
    let org_id = create_org(&router).await;
    let (_token_id, bearer) = create_scim_token(&router, &org_id).await;

    // The org management surface is account-keyed: the SCIM bearer fails its
    // identity check like any other wrong credential (uniform 401).
    for uri in [
        format!("/api/v1/orgs/{org_id}/members"),
        format!("/api/v1/orgs/{org_id}/scim-tokens"),
        format!("/api/v1/orgs/{org_id}/key-envelope"),
    ] {
        let (status, _) = send(router.clone(), scim_req("GET", &uri, &bearer, None)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}");
    }
    // The vault/sync surface too.
    let (status, _) = send(
        router.clone(),
        scim_req("GET", "/api/v1/sync/status", &bearer, None),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // And vice versa: an account session token is not a SCIM credential.
    let (status, _) = send(
        router.clone(),
        scim_req("GET", "/scim/v2/Users", OWNER_TOK, None),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn every_authenticated_call_stamps_last_used_at_and_is_audited() {
    let (router, state) = fixture().await;
    let org_id = create_org(&router).await;
    let (token_id, bearer) = create_scim_token(&router, &org_id).await;

    let (status, body) = send(
        router.clone(),
        scim_req("GET", "/scim/v2/Users", &bearer, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let last_used: Option<String> =
        sqlx::query_scalar("SELECT last_used_at FROM org_scim_tokens WHERE id = ?")
            .bind(&token_id)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    assert!(last_used.is_some(), "last_used_at must be stamped");
    let events: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM org_events WHERE org_id = ? AND actor_account_id = ? \
         AND event_type = 'scim_call'",
    )
    .bind(&org_id)
    .bind(format!("scim:{token_id}"))
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(events, 1, "one audit row per authenticated call");
}

#[tokio::test]
async fn management_writes_org_events() {
    let (router, state) = fixture().await;
    let org_id = create_org(&router).await;
    let (token_id, _bearer) = create_scim_token(&router, &org_id).await;
    let (status, _) = send(
        router.clone(),
        org_req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/scim-tokens/{token_id}/rotate"),
            OWNER_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(
        router.clone(),
        org_req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/scim-tokens/{token_id}/revoke"),
            OWNER_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for event in [
        "scim_token_created",
        "scim_token_rotated",
        "scim_token_revoked",
    ] {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM org_events WHERE org_id = ? AND event_type = ?",
        )
        .bind(&org_id)
        .bind(event)
        .fetch_one(state.db.pool())
        .await
        .unwrap();
        assert_eq!(count, 1, "{event} must be audited");
    }
}
