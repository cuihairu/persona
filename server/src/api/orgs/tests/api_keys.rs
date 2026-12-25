//! MT-RT-001f (DR-11) integration tests: the org machine API key management
//! surface and the machine rail's scoped subset.
//!
//! The secret is only ever asserted to exist once (on create/rotate); every
//! other response carries metadata only, and the Argon2id hash is the only form
//! that ever lands in the database row.

use super::*;
use crate::test_support::{send, setup};

async fn machine_fixture() -> (axum::Router, crate::AppState) {
    // The static device token is configured separately: `require_org_bearer`
    // rejects a static token that also names an account session, so the two
    // must not collide (the org surface is account-keyed).
    let (router, state) = setup(Some("api-key-static")).await;
    insert_account_session(&state, OWNER, OWNER_TOK, true).await;
    insert_account_session(&state, INVITEE, INVITEE_TOK, true).await;
    (router, state)
}

/// A machine-rail request: the credential rides the `X-Org-Api-Key` header
/// (`<client_id>:<client_secret>`), not `Authorization`.
fn machine_req(
    method: &str,
    uri: &str,
    client_id: &str,
    client_secret: &str,
    body: Option<&serde_json::Value>,
) -> axum::http::Request<String> {
    let mut builder = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("x-org-api-key", format!("{client_id}:{client_secret}"));
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    builder
        .body(body.map(serde_json::Value::to_string).unwrap_or_default())
        .unwrap()
}

async fn create_org_api(
    router: &axum::Router,
    org_id: &str,
    token: &str,
    scopes: &[&str],
) -> serde_json::Value {
    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/api-keys"),
            token,
            &json!({ "name": "ci-bot", "scopes": scopes }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body
}

#[tokio::test]
async fn create_returns_secret_once_and_list_is_metadata_only() {
    let (router, state) = machine_fixture().await;
    let org_id = create_org(&router).await;

    let body = create_org_api(
        &router,
        &org_id,
        OWNER_TOK,
        &["members.read", "collections.read"],
    )
    .await;
    let secret = body["client_secret"]
        .as_str()
        .expect("secret present exactly once");
    assert!(
        secret.len() >= 32,
        "a real random secret, not a placeholder"
    );
    let client_id = body["key"]["client_id"].as_str().unwrap().to_owned();
    let key_id = body["key"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        body["key"]["scopes"],
        json!(["members.read", "collections.read"])
    );

    // The list never carries the secret or the hash.
    let (status, body) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/api-keys"),
            OWNER_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let keys = body["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert!(keys[0].get("client_secret").is_none(), "no secret in list");
    assert!(keys[0].get("secret_hash").is_none(), "no hash in list");
    assert_eq!(keys[0]["client_id"], client_id);
    assert_eq!(keys[0]["name"], "ci-bot");

    // The raw secret is absent from the DB row — only the Argon2id hash is
    // stored (and the hash itself never equals the secret).
    let stored: String = sqlx::query_scalar("SELECT secret_hash FROM org_api_keys WHERE id = ?")
        .bind(&key_id)
        .fetch_one(state.db.pool())
        .await
        .unwrap();
    assert!(stored.starts_with("$argon2id$"), "Argon2id PHC: {stored}");
    assert_ne!(stored, secret);
    assert!(!stored.contains(secret));
}

#[tokio::test]
async fn rotate_invalidates_the_old_secret_and_returns_a_new_one_once() {
    let (router, state) = machine_fixture().await;
    let org_id = create_org(&router).await;
    let created = create_org_api(&router, &org_id, OWNER_TOK, &["members.read"]).await;
    let key_id = created["key"]["id"].as_str().unwrap().to_owned();
    let old_secret = created["client_secret"].as_str().unwrap().to_owned();
    let client_id = created["key"]["client_id"].as_str().unwrap().to_owned();

    // Remember the stored hash so the rotation is provably a new PHC.
    let hash_before: String =
        sqlx::query_scalar("SELECT secret_hash FROM org_api_keys WHERE id = ?")
            .bind(&key_id)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/api-keys/{key_id}/rotate"),
            OWNER_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let new_secret = body["client_secret"].as_str().unwrap().to_owned();
    assert_ne!(new_secret, old_secret);
    assert_eq!(body["key"]["client_id"], client_id);

    // The old secret is dead: an identical 401 as a wrong secret / unknown id.
    let (status, _) = send(
        router.clone(),
        machine_req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/machine/members"),
            &client_id,
            &old_secret,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The new secret works on the scoped subset.
    let (status, body) = send(
        router.clone(),
        machine_req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/machine/members"),
            &client_id,
            &new_secret,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The stored hash changed: the old secret's PHC is gone, replaced by the new
    // one (and neither equals the plaintext secret).
    let hash_now: String = sqlx::query_scalar("SELECT secret_hash FROM org_api_keys WHERE id = ?")
        .bind(&key_id)
        .fetch_one(state.db.pool())
        .await
        .unwrap();
    assert_ne!(hash_now, hash_before);
    assert!(!hash_now.contains(&new_secret));
}

#[tokio::test]
async fn revoke_and_expiry_refuse_machine_calls() {
    let (router, state) = machine_fixture().await;
    let org_id = create_org(&router).await;

    // A revoked key: a 401 (same shape as every other identity failure).
    let created = create_org_api(&router, &org_id, OWNER_TOK, &["members.read"]).await;
    let cid = created["key"]["client_id"].as_str().unwrap().to_owned();
    let secret = created["client_secret"].as_str().unwrap().to_owned();
    let key_id = created["key"]["id"].as_str().unwrap().to_owned();
    let (status, _) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/api-keys/{key_id}/revoke"),
            OWNER_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(sqlx::query_scalar::<_, Option<String>>(
        "SELECT revoked_at FROM org_api_keys WHERE id = ?"
    )
    .bind(&key_id)
    .fetch_one(state.db.pool())
    .await
    .unwrap()
    .is_some());
    let (status, _) = send(
        router.clone(),
        machine_req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/machine/members"),
            &cid,
            &secret,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // An expired key: refused.
    let expired = create_org_api(&router, &org_id, OWNER_TOK, &["members.read"]).await;
    let ecid = expired["key"]["client_id"].as_str().unwrap().to_owned();
    let esecret = expired["client_secret"].as_str().unwrap().to_owned();
    let expired_id = expired["key"]["id"].as_str().unwrap().to_owned();
    let past = "2020-01-01T00:00:00.000Z";
    sqlx::query("UPDATE org_api_keys SET expires_at = ? WHERE id = ?")
        .bind(past)
        .bind(&expired_id)
        .execute(state.db.pool())
        .await
        .unwrap();
    let (status, _) = send(
        router.clone(),
        machine_req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/machine/members"),
            &ecid,
            &esecret,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // A future-expiry key still works.
    let valid = create_org_api(&router, &org_id, OWNER_TOK, &["members.read"]).await;
    let (status, _) = send(
        router.clone(),
        machine_req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/machine/members"),
            valid["key"]["client_id"].as_str().unwrap(),
            valid["client_secret"].as_str().unwrap(),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn wrong_secret_and_unknown_client_id_are_identical_401s() {
    let (router, _state) = machine_fixture().await;
    let org_id = create_org(&router).await;
    let created = create_org_api(&router, &org_id, OWNER_TOK, &["members.read"]).await;
    let cid = created["key"]["client_id"].as_str().unwrap().to_owned();
    let secret = created["client_secret"].as_str().unwrap().to_owned();

    let (s1, b1) = send(
        router.clone(),
        machine_req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/machine/members"),
            &cid,
            &format!("{secret}-wrong"),
            None,
        ),
    )
    .await;
    let (s2, b2) = send(
        router.clone(),
        machine_req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/machine/members"),
            "ak_doesnotexist",
            "whatever",
            None,
        ),
    )
    .await;
    assert_eq!(s1, StatusCode::UNAUTHORIZED, "{b1}");
    assert_eq!(s2, StatusCode::UNAUTHORIZED, "{b2}");
    assert_eq!(b1, b2, "identical 401 body for wrong secret and unknown id");

    // The management side is human-only: a machine key header on the api-keys
    // management routes is refused with the uniform 401.
    let (status, _body) = send(
        router.clone(),
        machine_req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/api-keys"),
            &cid,
            &secret,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn scope_enforced_per_endpoint() {
    let (router, _state) = machine_fixture().await;
    let org_id = create_org(&router).await;
    let created = create_org_api(&router, &org_id, OWNER_TOK, &["members.read"]).await;
    let cid = created["key"]["client_id"].as_str().unwrap().to_owned();
    let secret = created["client_secret"].as_str().unwrap().to_owned();

    // members.read: can list members...
    let (status, body) = send(
        router.clone(),
        machine_req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/machine/members"),
            &cid,
            &secret,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // ...but a write it lacks is a 403 (authenticated, wrong scope).
    let (status, _body) = send(
        router.clone(),
        machine_req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/machine/members"),
            &cid,
            &secret,
            Some(&json!({ "account_id": INVITEE, "role": "user" })),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "members.write is not granted"
    );

    // A collections.list call without collections.read is a 403 too.
    let (status, _body) = send(
        router.clone(),
        machine_req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/machine/collections"),
            &cid,
            &secret,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_machine_key_cannot_touch_another_orgs_surface() {
    let (router, _state) = machine_fixture().await;
    let org_a = create_org(&router).await;
    let org_b = create_org(&router).await;
    let created = create_org_api(
        &router,
        &org_a,
        OWNER_TOK,
        &["members.read", "members.write"],
    )
    .await;
    let cid = created["key"]["client_id"].as_str().unwrap().to_owned();
    let secret = created["client_secret"].as_str().unwrap().to_owned();

    // The key for org A presented on org B's routes is an identity failure:
    // the identical 401 (no cross-org oracle).
    let (status, body) = send(
        router.clone(),
        machine_req(
            "GET",
            &format!("/api/v1/orgs/{org_b}/machine/members"),
            &cid,
            &secret,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    // The same key on its own org still works.
    let (status, _) = send(
        router.clone(),
        machine_req(
            "GET",
            &format!("/api/v1/orgs/{org_a}/machine/members"),
            &cid,
            &secret,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_machine_key_cannot_read_envelopes_or_vault_content() {
    let (router, _state) = machine_fixture().await;
    let org_id = create_org(&router).await;
    let created = create_org_api(&router, &org_id, OWNER_TOK, &["members.read"]).await;
    let cid = created["key"]["client_id"].as_str().unwrap().to_owned();
    let secret = created["client_secret"].as_str().unwrap().to_owned();

    // The key-envelope surface is the human-account rail: the machine header is
    // not a Bearer, so it never reaches it (uniform 401).
    let (status, _) = send(
        router.clone(),
        machine_req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/key-envelope"),
            &cid,
            &secret,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // There is no machine route for attachments / vault content / org keys:
    // the machine nest only exposes members, collections and groups.
    for path in [
        format!("/api/v1/orgs/{org_id}/machine/attachments"),
        format!("/api/v1/orgs/{org_id}/machine/key-envelope"),
        format!("/api/v1/orgs/{org_id}/machine/vault"),
    ] {
        let (status, _) = send(
            router.clone(),
            machine_req("GET", &path, &cid, &secret, None),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path} must not exist");
    }
}

#[tokio::test]
async fn every_machine_call_is_audited_and_stamps_last_used_at() {
    let (router, state) = machine_fixture().await;
    let org_id = create_org(&router).await;
    let created = create_org_api(
        &router,
        &org_id,
        OWNER_TOK,
        &["members.read", "members.write"],
    )
    .await;
    let cid = created["key"]["client_id"].as_str().unwrap().to_owned();
    let secret = created["client_secret"].as_str().unwrap().to_owned();
    let key_id = created["key"]["id"].as_str().unwrap().to_owned();

    let (status, body) = send(
        router.clone(),
        machine_req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/machine/members"),
            &cid,
            &secret,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // last_used_at is stamped, and the audit stream carries a row under the
    // machine principal — identifiable and distinct from any human account.
    let row = sqlx::query("SELECT last_used_at, revoked_at FROM org_api_keys WHERE id = ?")
        .bind(&key_id)
        .fetch_one(state.db.pool())
        .await
        .unwrap();
    let last_used: Option<String> = row.get("last_used_at");
    assert!(last_used.is_some(), "last_used_at must be stamped");
    let events: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM org_events WHERE org_id = ? AND actor_account_id = ?",
    )
    .bind(&org_id)
    .bind(format!("machine_api_key:{cid}"))
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert!(events >= 1, "machine calls must be audited");
}

#[tokio::test]
async fn a_machine_key_can_manage_members_collections_and_groups() {
    let (router, _state) = machine_fixture().await;
    let org_id = create_org(&router).await;
    let created = create_org_api(
        &router,
        &org_id,
        OWNER_TOK,
        &[
            "members.read",
            "members.write",
            "collections.read",
            "collections.write",
            "groups.read",
            "groups.write",
        ],
    )
    .await;
    let cid = created["key"]["client_id"].as_str().unwrap().to_owned();
    let secret = created["client_secret"].as_str().unwrap().to_owned();

    // Invite the invitee and see them on the roster.
    let (status, body) = send(
        router.clone(),
        machine_req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/machine/members"),
            &cid,
            &secret,
            Some(&json!({ "account_id": INVITEE, "role": "user" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let (status, body) = send(
        router.clone(),
        machine_req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/machine/members"),
            &cid,
            &secret,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["members"].as_array().unwrap().len(), 2);

    // Create a collection (name is org_key-sealed ciphertext).
    let (status, body) = send(
        router.clone(),
        machine_req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/machine/collections"),
            &cid,
            &secret,
            Some(&json!({ "name": "c2VhbGVkLW5hbWU=" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["my_permission"], "manage");
    let collection_id = body["id"].as_str().unwrap().to_owned();

    // Rename and delete the collection.
    let (status, _) = send(
        router.clone(),
        machine_req(
            "PATCH",
            &format!("/api/v1/orgs/{org_id}/machine/collections/{collection_id}"),
            &cid,
            &secret,
            Some(&json!({ "name": "cmVuYW1lZA==" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = send(
        router.clone(),
        machine_req(
            "DELETE",
            &format!("/api/v1/orgs/{org_id}/machine/collections/{collection_id}"),
            &cid,
            &secret,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Create a group, put the invitee in it, rename it, then delete it.
    let (status, body) = send(
        router.clone(),
        machine_req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/machine/groups"),
            &cid,
            &secret,
            Some(&json!({ "name": "deployers" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["member_count"], 0);
    let group_id = body["id"].as_str().unwrap().to_owned();

    let (status, _) = send(
        router.clone(),
        machine_req(
            "PUT",
            &format!("/api/v1/orgs/{org_id}/machine/groups/{group_id}/members"),
            &cid,
            &secret,
            Some(&json!({ "account_ids": [INVITEE] })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = send(
        router.clone(),
        machine_req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/machine/groups/{group_id}/members"),
            &cid,
            &secret,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["account_ids"], json!([INVITEE]));

    let (status, _) = send(
        router.clone(),
        machine_req(
            "PATCH",
            &format!("/api/v1/orgs/{org_id}/machine/groups/{group_id}"),
            &cid,
            &secret,
            Some(&json!({ "name": "renamed" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = send(
        router.clone(),
        machine_req(
            "DELETE",
            &format!("/api/v1/orgs/{org_id}/machine/groups/{group_id}"),
            &cid,
            &secret,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn api_key_management_requires_owner_admin() {
    let (router, _state) = machine_fixture().await;
    let org_id = create_org(&router).await;

    // The invitee (a confirmed regular member) cannot create keys.
    enroll(&router, &org_id, INVITEE, INVITEE_TOK).await;
    let (status, _body) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/api-keys"),
            INVITEE_TOK,
            &json!({ "name": "nope", "scopes": ["members.read"] }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // An outsider is shaped like a missing org.
    let (status, _body) = send(
        router.clone(),
        req(
            "POST",
            "/api/v1/orgs/org-nobody/api-keys",
            INVITEE_TOK,
            &json!({ "name": "nope", "scopes": ["members.read"] }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Bad scope lists are rejected (422) before any key is created.
    let (status, _body) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/api-keys"),
            OWNER_TOK,
            &json!({ "name": "x", "scopes": ["members.read", "org_keys.read"] }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn rotate_and_revoke_write_org_events() {
    let (router, state) = machine_fixture().await;
    let org_id = create_org(&router).await;
    let created = create_org_api(&router, &org_id, OWNER_TOK, &["members.read"]).await;
    let key_id = created["key"]["id"].as_str().unwrap().to_owned();
    let (status, _body) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/api-keys/{key_id}/rotate"),
            OWNER_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _body) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/api-keys/{key_id}/revoke"),
            OWNER_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rotated: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM org_events WHERE org_id = ? AND event_type = 'api_key_rotated'",
    )
    .bind(&org_id)
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(rotated, 1);
    let revoked: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM org_events WHERE org_id = ? AND event_type = 'api_key_revoked'",
    )
    .bind(&org_id)
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(revoked, 1);
    // Rotation is not possible on a revoked key (create a new key instead).
    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/api-keys/{key_id}/rotate"),
            OWNER_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}
