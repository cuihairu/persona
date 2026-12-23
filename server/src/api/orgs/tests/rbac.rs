//! ORG-003 integration tests: collections, RBAC grants, groups, policies and
//! the org audit stream (DR-3).

use super::*;

async fn create_collection(router: &axum::Router, org_id: &str, name: &str) -> String {
    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/collections"),
            OWNER_TOK,
            &json!({ "name": name }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["my_permission"], "manage");
    body["id"].as_str().unwrap().to_owned()
}

async fn list_my_collections(
    router: &axum::Router,
    org_id: &str,
    token: &str,
) -> serde_json::Value {
    let (status, body) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/collections"),
            token,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

#[tokio::test]
async fn collections_crud_and_member_grants() {
    let (router, _state) = fixture().await;
    let org_id = create_org(&router).await;
    enroll(&router, &org_id, INVITEE, INVITEE_TOK).await;
    let col = create_collection(&router, &org_id, "sealed-name-1").await;

    // No grant → the collection is invisible to the member.
    let body = list_my_collections(&router, &org_id, INVITEE_TOK).await;
    assert_eq!(body["collections"].as_array().unwrap().len(), 0);
    // …and the member cannot manage it (404-shaped, no existence oracle).
    let (status, _b) = send(
        router.clone(),
        req(
            "PATCH",
            &format!("/api/v1/orgs/{org_id}/collections/{col}"),
            INVITEE_TOK,
            &json!({ "name": "hijacked" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Grant read_only: visible, but rename is refused (403 — the member can
    // see the collection now, so the denial is a real privilege failure).
    let (status, body) = send(
        router.clone(),
        req(
            "PUT",
            &format!("/api/v1/orgs/{org_id}/collections/{col}/access"),
            OWNER_TOK,
            &json!({ "grants": [
                { "grantee_type": "member", "grantee_id": INVITEE, "permission": "read_only" }
            ] }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let body = list_my_collections(&router, &org_id, INVITEE_TOK).await;
    let collections = body["collections"].as_array().unwrap();
    assert_eq!(collections.len(), 1);
    assert_eq!(collections[0]["my_permission"], "read_only");
    let (status, _b) = send(
        router.clone(),
        req(
            "PATCH",
            &format!("/api/v1/orgs/{org_id}/collections/{col}"),
            INVITEE_TOK,
            &json!({ "name": "hijacked" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Escalate to manage → rename succeeds.
    let (status, _b) = send(
        router.clone(),
        req(
            "PUT",
            &format!("/api/v1/orgs/{org_id}/collections/{col}/access"),
            OWNER_TOK,
            &json!({ "grants": [
                { "grantee_type": "member", "grantee_id": INVITEE, "permission": "manage" }
            ] }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _b) = send(
        router.clone(),
        req(
            "PATCH",
            &format!("/api/v1/orgs/{org_id}/collections/{col}"),
            INVITEE_TOK,
            &json!({ "name": "sealed-name-2" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // The owner reads the grant list back.
    let (status, body) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/collections/{col}/access"),
            OWNER_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["grants"].as_array().unwrap().len(), 1);

    // Deleting the collection cascades its grants away.
    let (status, _b) = send(
        router.clone(),
        req(
            "DELETE",
            &format!("/api/v1/orgs/{org_id}/collections/{col}"),
            OWNER_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let body = list_my_collections(&router, &org_id, OWNER_TOK).await;
    assert_eq!(body["collections"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn grant_validation_rejects_bad_permission_and_grantee() {
    let (router, _state) = fixture().await;
    let org_id = create_org(&router).await;
    let col = create_collection(&router, &org_id, "sealed").await;

    for grants in [
        json!([{ "grantee_type": "member", "grantee_id": INVITEE, "permission": "owner" }]),
        json!([{ "grantee_type": "member", "grantee_id": OUTSIDER, "permission": "read_only" }]),
        json!([{ "grantee_type": "org", "grantee_id": INVITEE, "permission": "read_only" }]),
    ] {
        let (status, body) = send(
            router.clone(),
            req(
                "PUT",
                &format!("/api/v1/orgs/{org_id}/collections/{col}/access"),
                OWNER_TOK,
                &json!({ "grants": grants }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    }
}

#[tokio::test]
async fn groups_batch_authorization() {
    let (router, _state) = fixture().await;
    let org_id = create_org(&router).await;
    enroll(&router, &org_id, INVITEE, INVITEE_TOK).await;
    let col = create_collection(&router, &org_id, "sealed").await;

    // Create the engineering group and put the invitee in it.
    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/groups"),
            OWNER_TOK,
            &json!({ "name": "engineering" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let group = body["id"].as_str().unwrap().to_owned();

    // Duplicate name conflicts.
    let (status, _b) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/groups"),
            OWNER_TOK,
            &json!({ "name": "engineering" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Non-members cannot be assigned.
    let (status, _b) = send(
        router.clone(),
        req(
            "PUT",
            &format!("/api/v1/orgs/{org_id}/groups/{group}/members"),
            OWNER_TOK,
            &json!({ "account_ids": [OUTSIDER] }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let (status, body) = send(
        router.clone(),
        req(
            "PUT",
            &format!("/api/v1/orgs/{org_id}/groups/{group}/members"),
            OWNER_TOK,
            &json!({ "account_ids": [INVITEE] }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, body) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/groups/{group}/members"),
            INVITEE_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["account_ids"], json!([INVITEE]));

    // A group grant authorizes every group member at once.
    let (status, _b) = send(
        router.clone(),
        req(
            "PUT",
            &format!("/api/v1/orgs/{org_id}/collections/{col}/access"),
            OWNER_TOK,
            &json!({ "grants": [
                { "grantee_type": "group", "grantee_id": group, "permission": "hide_passwords" }
            ] }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let body = list_my_collections(&router, &org_id, INVITEE_TOK).await;
    let collections = body["collections"].as_array().unwrap();
    assert_eq!(collections.len(), 1);
    assert_eq!(collections[0]["my_permission"], "hide_passwords");

    // Deleting the group cleans up its grants: access disappears.
    let (status, _b) = send(
        router.clone(),
        req(
            "DELETE",
            &format!("/api/v1/orgs/{org_id}/groups/{group}"),
            OWNER_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let body = list_my_collections(&router, &org_id, INVITEE_TOK).await;
    assert_eq!(body["collections"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn policies_and_audit_stream() {
    let (router, _state) = fixture().await;
    let org_id = create_org(&router).await;
    enroll(&router, &org_id, INVITEE, INVITEE_TOK).await;

    // Unknown policy keys are rejected (typo-safety for enforcement hooks).
    let (status, _b) = send(
        router.clone(),
        req(
            "PUT",
            &format!("/api/v1/orgs/{org_id}/policies/require_passkey"),
            OWNER_TOK,
            &json!({ "value": true }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let (status, _b) = send(
        router.clone(),
        req(
            "PUT",
            &format!("/api/v1/orgs/{org_id}/policies/require_passkey_or_2fa"),
            OWNER_TOK,
            &json!({ "value": true }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Members read policies back; non-admin members cannot set them.
    let (status, body) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/policies"),
            INVITEE_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let policies = body["policies"].as_array().unwrap();
    assert_eq!(policies.len(), 1);
    assert_eq!(policies[0]["policy_key"], "require_passkey_or_2fa");
    assert_eq!(policies[0]["value"], true);
    let (status, _b) = send(
        router.clone(),
        req(
            "PUT",
            &format!("/api/v1/orgs/{org_id}/policies/session_timeout_mins"),
            INVITEE_TOK,
            &json!({ "value": 15 }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The audit stream (owner/admin only) carries the whole history.
    let (status, _b) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/events"),
            INVITEE_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/events"),
            OWNER_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let event_types: Vec<&str> = body["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["event_type"].as_str().unwrap())
        .collect();
    for expected in [
        "org_created",
        "member_invited",
        "member_accepted",
        "member_confirmed",
        "policy_changed",
    ] {
        assert!(
            event_types.contains(&expected),
            "missing {expected}: {event_types:?}"
        );
    }
}
