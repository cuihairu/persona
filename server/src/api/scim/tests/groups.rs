//! MT-IAM-001a SCIM Groups tests: provisioning of `org_groups`, member
//! management, renames (grants survive), and deletion cascading.

use super::*;

/// Provisions the invitee into the org via SCIM and returns nothing (the
/// group tests need a live member).
async fn provision_invitee(router: &axum::Router, bearer: &str) {
    let (status, body) = send(
        router.clone(),
        scim_req(
            "POST",
            "/scim/v2/Users",
            bearer,
            Some(&json!({ "userName": format!("{INVITEE}@example.com") })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn create_list_filter_and_get() {
    let (router, _state) = fixture().await;
    let org_id = create_org(&router).await;
    let (_token_id, bearer) = create_scim_token(&router, &org_id).await;
    provision_invitee(&router, &bearer).await;

    // Create with members: displayName ↔ name, members ↔ org_group_members.
    let (status, body) = send(
        router.clone(),
        scim_req(
            "POST",
            "/scim/v2/Groups",
            &bearer,
            Some(&json!({
                "displayName": "engineering",
                "members": [{ "value": INVITEE }],
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let group_id = body["id"].as_str().unwrap().to_owned();
    assert_eq!(body["displayName"], "engineering");
    assert_eq!(body["meta"]["resourceType"], "Group");
    let members = body["members"].as_array().unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0]["value"], INVITEE);
    assert_eq!(members[0]["display"], format!("{INVITEE}@example.com"));

    // A displayName collision is a 409 uniqueness conflict.
    let (status, body) = send(
        router.clone(),
        scim_req(
            "POST",
            "/scim/v2/Groups",
            &bearer,
            Some(&json!({ "displayName": "engineering" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_scim_error(&body, "409");

    // List and filter.
    let (status, body) = send(
        router.clone(),
        scim_req("GET", "/scim/v2/Groups", &bearer, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["totalResults"], 1);
    let (status, body) = send(
        router.clone(),
        scim_req(
            "GET",
            "/scim/v2/Groups?filter=displayName%20eq%20%22engineering%22",
            &bearer,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["totalResults"], 1);
    assert_eq!(body["Resources"][0]["id"], group_id);
    let (status, body) = send(
        router.clone(),
        scim_req(
            "GET",
            "/scim/v2/Groups?filter=displayName%20eq%20%22nope%22",
            &bearer,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["totalResults"], 0);

    // Get by id; unknown id is a 404 SCIM error.
    let (status, body) = send(
        router.clone(),
        scim_req("GET", &format!("/scim/v2/Groups/{group_id}"), &bearer, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["displayName"], "engineering");
    let (status, body) = send(
        router.clone(),
        scim_req("GET", "/scim/v2/Groups/grp-nobody", &bearer, None),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_scim_error(&body, "404");

    // Unknown / revoked member values are a 400 invalidValue (never skipped).
    for members in [
        json!([{ "value": "ghost-account" }]),
        json!([{ "value": OUTSIDER }]),
    ] {
        let (status, body) = send(
            router.clone(),
            scim_req(
                "POST",
                "/scim/v2/Groups",
                &bearer,
                Some(&json!({ "displayName": "invalid", "members": members })),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{members}: {body}");
        assert_scim_error(&body, "400");
    }
}

#[tokio::test]
async fn patch_add_and_remove_members() {
    let (router, state) = fixture().await;
    let org_id = create_org(&router).await;
    let (_token_id, bearer) = create_scim_token(&router, &org_id).await;
    provision_invitee(&router, &bearer).await;
    let (status, body) = send(
        router.clone(),
        scim_req(
            "POST",
            "/scim/v2/Groups",
            &bearer,
            Some(&json!({ "displayName": "deployers" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let group_id = body["id"].as_str().unwrap().to_owned();

    // PATCH add members.
    let (status, body) = send(
        router.clone(),
        scim_req(
            "PATCH",
            &format!("/scim/v2/Groups/{group_id}"),
            &bearer,
            Some(&json!({
                "Operations": [{ "op": "add", "path": "members", "value": [{ "value": INVITEE }] }]
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["members"].as_array().unwrap().len(), 1);
    let (db_account,): (String,) =
        sqlx::query_as("SELECT account_id FROM org_group_members WHERE group_id = ?")
            .bind(&group_id)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    assert_eq!(db_account, INVITEE);

    // PATCH remove members.
    let (status, body) = send(
        router.clone(),
        scim_req(
            "PATCH",
            &format!("/scim/v2/Groups/{group_id}"),
            &bearer,
            Some(&json!({
                "Operations": [{ "op": "remove", "path": "members", "value": [{ "value": INVITEE }] }]
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["members"].as_array().unwrap().len(), 0);
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM org_group_members WHERE group_id = ?")
            .bind(&group_id)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    assert_eq!(count, 0);

    // An unknown PATCH path is a 400 invalidPath.
    let (status, body) = send(
        router.clone(),
        scim_req(
            "PATCH",
            &format!("/scim/v2/Groups/{group_id}"),
            &bearer,
            Some(&json!({
                "Operations": [{ "op": "replace", "path": "description", "value": "x" }]
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_scim_error(&body, "400");
}

#[tokio::test]
async fn put_renames_and_replaces_members_and_grants_survive_rename() {
    let (router, _state) = fixture().await;
    let org_id = create_org(&router).await;
    let (_token_id, bearer) = create_scim_token(&router, &org_id).await;
    provision_invitee(&router, &bearer).await;

    // Create the group and put the invitee in it.
    let (status, body) = send(
        router.clone(),
        scim_req(
            "POST",
            "/scim/v2/Groups",
            &bearer,
            Some(&json!({ "displayName": "deployers", "members": [{ "value": INVITEE }] })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let group_id = body["id"].as_str().unwrap().to_owned();

    // A collection with a grant for the group.
    let (status, body) = send(
        router.clone(),
        org_req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/collections"),
            OWNER_TOK,
            &json!({ "name": "c2VhbGVkLW5hbWU=" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let collection_id = body["id"].as_str().unwrap().to_owned();
    let (status, body) = send(
        router.clone(),
        org_req(
            "PUT",
            &format!("/api/v1/orgs/{org_id}/collections/{collection_id}/access"),
            OWNER_TOK,
            &json!({ "grants": [
                { "grantee_type": "group", "grantee_id": group_id, "permission": "read_only" }
            ] }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    // PUT rename + replace members.
    let (status, body) = send(
        router.clone(),
        scim_req(
            "PUT",
            &format!("/scim/v2/Groups/{group_id}"),
            &bearer,
            Some(&json!({
                "displayName": "platform",
                "members": [{ "value": INVITEE }],
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["displayName"], "platform");

    // The grant survives the rename: the invitee still resolves read_only
    // through the group.
    let (status, body) = send(
        router.clone(),
        org_req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/collections"),
            INVITEE_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let collections = body["collections"].as_array().unwrap();
    let collection = collections
        .iter()
        .find(|c| c["id"] == collection_id)
        .expect("collection listed");
    assert_eq!(collection["my_permission"], "read_only");

    // PUT with an existing displayName elsewhere is a 409.
    let (status, body) = send(
        router.clone(),
        scim_req(
            "POST",
            "/scim/v2/Groups",
            &bearer,
            Some(&json!({ "displayName": "other" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let other_id = body["id"].as_str().unwrap().to_owned();
    let (status, body) = send(
        router.clone(),
        scim_req(
            "PUT",
            &format!("/scim/v2/Groups/{other_id}"),
            &bearer,
            Some(&json!({ "displayName": "platform" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
}

#[tokio::test]
async fn delete_cascades_grants_and_memberships() {
    let (router, state) = fixture().await;
    let org_id = create_org(&router).await;
    let (_token_id, bearer) = create_scim_token(&router, &org_id).await;
    provision_invitee(&router, &bearer).await;
    let (status, body) = send(
        router.clone(),
        scim_req(
            "POST",
            "/scim/v2/Groups",
            &bearer,
            Some(&json!({ "displayName": "ephemeral", "members": [{ "value": INVITEE }] })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let group_id = body["id"].as_str().unwrap().to_owned();

    // A grant row for the group.
    let (status, body) = send(
        router.clone(),
        org_req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/collections"),
            OWNER_TOK,
            &json!({ "name": "c2VhbGVkLW5hbWU=" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let collection_id = body["id"].as_str().unwrap().to_owned();
    let (status, _) = send(
        router.clone(),
        org_req(
            "PUT",
            &format!("/api/v1/orgs/{org_id}/collections/{collection_id}/access"),
            OWNER_TOK,
            &json!({ "grants": [
                { "grantee_type": "group", "grantee_id": group_id, "permission": "manage" }
            ] }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, _) = send(
        router.clone(),
        scim_req(
            "DELETE",
            &format!("/scim/v2/Groups/{group_id}"),
            &bearer,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    for (table, column) in [("org_groups", "id"), ("org_group_members", "group_id")] {
        let count: i64 = state
            .db
            .query_scalar(&format!("SELECT COUNT(*) FROM {table} WHERE {column} = ?"))
            .bind(&group_id)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
        assert_eq!(count, 0, "{table} must be deleted");
    }
    let grants: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM collection_access WHERE grantee_type = 'group' AND grantee_id = ?",
    )
    .bind(&group_id)
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(grants, 0, "grants must cascade");

    // The collection itself survives.
    let (status, body) = send(
        router.clone(),
        org_req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/collections"),
            OWNER_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["collections"].as_array().unwrap().len(), 1);

    // Deleting again is a 404.
    let (status, body) = send(
        router.clone(),
        scim_req(
            "DELETE",
            &format!("/scim/v2/Groups/{group_id}"),
            &bearer,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

#[tokio::test]
async fn discovery_documents_are_valid_and_authenticated() {
    let (router, _state) = fixture().await;
    let org_id = create_org(&router).await;
    let (_token_id, bearer) = create_scim_token(&router, &org_id).await;

    // Unauthenticated discovery is refused with the SCIM 401.
    let (status, body) = send(
        router.clone(),
        scim_req("GET", "/scim/v2/ServiceProviderConfig", "psc-nope", None),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_scim_error(&body, "401");

    let (status, body) = send(
        router.clone(),
        scim_req("GET", "/scim/v2/ServiceProviderConfig", &bearer, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["patch"]["supported"], true);
    assert_eq!(body["bulk"]["supported"], false);
    assert_eq!(body["filter"]["supported"], true);
    assert_eq!(body["etag"]["supported"], false);

    let (status, body) = send(
        router.clone(),
        scim_req("GET", "/scim/v2/ResourceTypes", &bearer, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let names: Vec<&str> = body["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["name"].as_str())
        .collect();
    assert_eq!(names, ["User", "Group"]);

    let (status, body) = send(
        router.clone(),
        scim_req("GET", "/scim/v2/Schemas", &bearer, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ids: Vec<&str> = body["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["id"].as_str())
        .collect();
    assert!(ids.contains(&"urn:ietf:params:scim:schemas:core:2.0:User"));
    assert!(ids.contains(&"urn:ietf:params:scim:schemas:core:2.0:Group"));
}
