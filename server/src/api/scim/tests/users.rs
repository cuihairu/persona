//! MT-IAM-001a SCIM Users tests: provisioning of organization members,
//! filtering/pagination, PATCH/PUT semantics, deactivation (epoch rotation),
//! cross-org isolation, and the shadow-account claim bridge.

use super::*;
use persona_core::auth::srp;

const SRP_DEVICE: &str = "primary";
const SRP_PASSWORD: &str = "correct horse battery staple";

/// SCIM create for the invitee (an account that already exists) — it must be
/// invited to the org, not duplicated.
#[tokio::test]
async fn create_for_an_existing_account_invites_it() {
    let (router, state) = fixture().await;
    let org_id = create_org(&router).await;
    let (_token_id, bearer) = create_scim_token(&router, &org_id).await;

    let (status, body) = send(
        router.clone(),
        scim_req(
            "POST",
            "/scim/v2/Users",
            &bearer,
            Some(&json!({
                "userName": format!("{INVITEE}@example.com"),
                "displayName": "The Invitee",
                "externalId": "idp-user-42",
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["id"], INVITEE, "SCIM id is the account id");
    assert_eq!(body["userName"], format!("{INVITEE}@example.com"));
    assert_eq!(body["displayName"], "The Invitee");
    assert_eq!(body["externalId"], "idp-user-42");
    assert_eq!(body["active"], true);
    assert_eq!(body["meta"]["resourceType"], "User");
    assert_eq!(
        body["meta"]["location"],
        format!("/scim/v2/Users/{INVITEE}")
    );

    let (status, role, external_id): (String, String, Option<String>) = sqlx::query_as(
        "SELECT status, role, external_id FROM org_members WHERE org_id = ? AND account_id = ?",
    )
    .bind(&org_id)
    .bind(INVITEE)
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(status, "invited");
    assert_eq!(role, "user");
    assert_eq!(external_id.as_deref(), Some("idp-user-42"));

    // A second create for the same live userName is a 409 uniqueness conflict.
    let (status, body) = send(
        router.clone(),
        scim_req(
            "POST",
            "/scim/v2/Users",
            &bearer,
            Some(&json!({ "userName": format!("{INVITEE}@example.com") })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_scim_error(&body, "409");
}

/// SCIM create for an unknown userName makes a shadow account (no credential
/// rows — it cannot log in) and invites it.
#[tokio::test]
async fn create_for_an_unknown_username_makes_a_shadow_account() {
    let (router, state) = fixture().await;
    let org_id = create_org(&router).await;
    let (_token_id, bearer) = create_scim_token(&router, &org_id).await;

    let (status, body) = send(
        router.clone(),
        scim_req(
            "POST",
            "/scim/v2/Users",
            &bearer,
            Some(&json!({ "userName": "shadow@example.com" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let account_id = body["id"].as_str().unwrap().to_owned();
    assert_eq!(body["active"], true);

    // The shadow account exists with no credential rows at all.
    let (status,): (String,) = sqlx::query_as("SELECT status FROM accounts WHERE id = ?")
        .bind(&account_id)
        .fetch_one(state.db.pool())
        .await
        .unwrap();
    assert_eq!(status, "active");
    for table in [
        "account_passkeys",
        "account_srp_credentials",
        "account_recovery_codes",
        "account_two_factor",
        "account_email_2fa",
        "account_second_factor",
    ] {
        let count: i64 = state
            .db
            .query_scalar(&format!(
                "SELECT COUNT(*) FROM {table} WHERE account_id = ?"
            ))
            .bind(&account_id)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
        assert_eq!(count, 0, "shadow account must have no rows in {table}");
    }
    // It is invited to the org.
    let (member_status,): (String,) =
        sqlx::query_as("SELECT status FROM org_members WHERE org_id = ? AND account_id = ?")
            .bind(&org_id)
            .bind(&account_id)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    assert_eq!(member_status, "invited");
}

#[tokio::test]
async fn list_with_filter_and_pagination() {
    let (router, _state) = fixture().await;
    let org_id = create_org(&router).await;
    let (_token_id, bearer) = create_scim_token(&router, &org_id).await;
    for name in ["anna@example.com", "bert@example.com", "celia@example.com"] {
        let (status, body) = send(
            router.clone(),
            scim_req(
                "POST",
                "/scim/v2/Users",
                &bearer,
                Some(&json!({ "userName": name })),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }

    // filter=userName eq returns exactly the matching user.
    let (status, body) = send(
        router.clone(),
        scim_req(
            "GET",
            "/scim/v2/Users?filter=userName%20eq%20%22bert@example.com%22",
            &bearer,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["schemas"],
        json!(["urn:ietf:params:scim:api:messages:2.0:ListResponse"])
    );
    assert_eq!(body["totalResults"], 1);
    assert_eq!(body["itemsPerPage"], 1);
    let resources = body["Resources"].as_array().unwrap();
    assert_eq!(resources.len(), 1);
    assert_eq!(resources[0]["userName"], "bert@example.com");

    // Pagination: owner + 3 provisioned users, 2 per page.
    let (status, body) = send(
        router.clone(),
        scim_req("GET", "/scim/v2/Users?count=2", &bearer, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["totalResults"], 4);
    assert_eq!(body["itemsPerPage"], 2);
    assert_eq!(body["startIndex"], 1);
    let (status, body) = send(
        router.clone(),
        scim_req("GET", "/scim/v2/Users?count=2&startIndex=3", &bearer, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["totalResults"], 4);
    assert_eq!(body["itemsPerPage"], 2);
    assert_eq!(body["startIndex"], 3);
    let (status, body) = send(
        router.clone(),
        scim_req("GET", "/scim/v2/Users?count=2&startIndex=5", &bearer, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["itemsPerPage"], 0);

    // Unsupported filters and invalid pagination are 400 SCIM errors.
    for query in [
        "filter=userName%20co%20%22bert%22", // operator co
        "filter=email%20eq%20%22x%22",       // unknown attribute
        "filter=userName%20eq%20bert",       // unquoted value
        "startIndex=0",
        "count=201",
    ] {
        let (status, body) = send(
            router.clone(),
            scim_req("GET", &format!("/scim/v2/Users?{query}"), &bearer, None),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        assert_scim_error(&body, "400");
    }
}

#[tokio::test]
async fn patch_replaces_display_name_and_active() {
    let (router, state) = fixture().await;
    let org_id = create_org(&router).await;
    let (_token_id, bearer) = create_scim_token(&router, &org_id).await;
    let (status, body) = send(
        router.clone(),
        scim_req(
            "POST",
            "/scim/v2/Users",
            &bearer,
            Some(&json!({ "userName": format!("{INVITEE}@example.com") })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // PATCH replace displayName.
    let (status, body) = send(
        router.clone(),
        scim_req(
            "PATCH",
            &format!("/scim/v2/Users/{INVITEE}"),
            &bearer,
            Some(&json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{ "op": "replace", "path": "displayName", "value": "Renamed" }]
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["displayName"], "Renamed");

    // PATCH active:false (no-path object form) revokes the membership.
    let (status, body) = send(
        router.clone(),
        scim_req(
            "PATCH",
            &format!("/scim/v2/Users/{INVITEE}"),
            &bearer,
            Some(&json!({
                "Operations": [{ "op": "replace", "value": { "active": false } }]
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["active"], false);
    let (member_status,): (String,) =
        sqlx::query_as("SELECT status FROM org_members WHERE org_id = ? AND account_id = ?")
            .bind(&org_id)
            .bind(INVITEE)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    assert_eq!(member_status, "revoked");

    // PATCH active:true re-invites (re-provisioning).
    let (status, body) = send(
        router.clone(),
        scim_req(
            "PATCH",
            &format!("/scim/v2/Users/{INVITEE}"),
            &bearer,
            Some(&json!({
                "Operations": [{ "op": "replace", "path": "active", "value": true }]
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["active"], true);
    let (member_status,): (String,) =
        sqlx::query_as("SELECT status FROM org_members WHERE org_id = ? AND account_id = ?")
            .bind(&org_id)
            .bind(INVITEE)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    assert_eq!(member_status, "invited");

    // Unknown PATCH paths are a 400 invalidPath.
    let (status, body) = send(
        router.clone(),
        scim_req(
            "PATCH",
            &format!("/scim/v2/Users/{INVITEE}"),
            &bearer,
            Some(&json!({
                "Operations": [{ "op": "replace", "path": "emails", "value": "x" }]
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_scim_error(&body, "400");
}

#[tokio::test]
async fn put_and_delete_revoke_the_membership_and_rotate_the_epoch() {
    let (router, state) = fixture().await;
    let org_id = create_org(&router).await;
    let (_token_id, bearer) = create_scim_token(&router, &org_id).await;
    let (status, _body) = send(
        router.clone(),
        scim_req(
            "POST",
            "/scim/v2/Users",
            &bearer,
            Some(&json!({ "userName": format!("{INVITEE}@example.com") })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // PUT active:false revokes; the epoch rotates (DR-2 forward secrecy) and
    // the account row (the user's vault) survives.
    let (status, body) = send(
        router.clone(),
        scim_req(
            "PUT",
            &format!("/scim/v2/Users/{INVITEE}"),
            &bearer,
            Some(&json!({
                "userName": format!("{INVITEE}@example.com"),
                "displayName": "Still Renamed",
                "active": false,
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["active"], false);
    assert_eq!(body["displayName"], "Still Renamed");
    let (member_status, envelope, epoch): (String, Option<Vec<u8>>, i64) = sqlx::query_as(
        "SELECT status, key_envelope, epoch FROM org_members WHERE org_id = ? AND account_id = ?",
    )
    .bind(&org_id)
    .bind(INVITEE)
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(member_status, "revoked");
    assert!(envelope.is_none());
    assert_eq!(epoch, 0);
    let (org_epoch,): (i64,) = sqlx::query_as("SELECT key_epoch FROM organizations WHERE id = ?")
        .bind(&org_id)
        .fetch_one(state.db.pool())
        .await
        .unwrap();
    assert_eq!(org_epoch, 2, "revoke must rotate the org key epoch");
    assert!(
        sqlx::query_scalar::<_, Option<String>>("SELECT id FROM accounts WHERE id = ?")
            .bind(INVITEE)
            .fetch_optional(state.db.pool())
            .await
            .unwrap()
            .is_some()
    );
    let rotated: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM org_events WHERE org_id = ? AND event_type = 'key_rotated'",
    )
    .bind(&org_id)
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(rotated, 1);

    // Re-provision, then DELETE revokes again (epoch 2 → 3).
    let (status, _body) = send(
        router.clone(),
        scim_req(
            "POST",
            "/scim/v2/Users",
            &bearer,
            Some(&json!({ "userName": format!("{INVITEE}@example.com") })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = send(
        router.clone(),
        scim_req(
            "DELETE",
            &format!("/scim/v2/Users/{INVITEE}"),
            &bearer,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (org_epoch,): (i64,) = sqlx::query_as("SELECT key_epoch FROM organizations WHERE id = ?")
        .bind(&org_id)
        .fetch_one(state.db.pool())
        .await
        .unwrap();
    assert_eq!(org_epoch, 3);

    // Deleting again is a 404 (the resource is gone), and the last owner
    // cannot be revoked.
    let (status, body) = send(
        router.clone(),
        scim_req(
            "DELETE",
            &format!("/scim/v2/Users/{INVITEE}"),
            &bearer,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = send(
        router.clone(),
        scim_req("DELETE", &format!("/scim/v2/Users/{OWNER}"), &bearer, None),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
}

#[tokio::test]
async fn get_by_id_and_cross_org_isolation() {
    let (router, _state) = fixture().await;
    let org_a = create_org(&router).await;
    let org_b = create_org(&router).await;
    let (_token_a, bearer_a) = create_scim_token(&router, &org_a).await;
    let (_token_b, bearer_b) = create_scim_token(&router, &org_b).await;

    // Provision the invitee into org A only.
    let (status, _body) = send(
        router.clone(),
        scim_req(
            "POST",
            "/scim/v2/Users",
            &bearer_a,
            Some(&json!({ "userName": format!("{INVITEE}@example.com") })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Org A's token can read it; org B's token gets a 404 (no cross-org
    // visibility — the account id alone never leaks across tenants).
    let (status, body) = send(
        router.clone(),
        scim_req("GET", &format!("/scim/v2/Users/{INVITEE}"), &bearer_a, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["id"], INVITEE);
    let (status, body) = send(
        router.clone(),
        scim_req("GET", &format!("/scim/v2/Users/{INVITEE}"), &bearer_b, None),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    // Org B's list does not contain it.
    let (status, body) = send(
        router.clone(),
        scim_req("GET", "/scim/v2/Users", &bearer_b, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let usernames: Vec<&str> = body["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["userName"].as_str())
        .collect();
    assert!(
        !usernames.contains(&format!("{INVITEE}@example.com").as_str()),
        "org B must not see org A's members: {usernames:?}"
    );
    // Org B cannot revoke org A's member either.
    let (status, _) = send(
        router.clone(),
        scim_req(
            "DELETE",
            &format!("/scim/v2/Users/{INVITEE}"),
            &bearer_b,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// ---- the shadow-account claim bridge (register.rs) ----

/// Claims a shadow account through registration with SRP material and returns
/// the claimed account id.
async fn register_claim(
    router: &axum::Router,
    username: &str,
    password: &str,
) -> (StatusCode, serde_json::Value) {
    let reg = srp::register_verifier(SRP_DEVICE, password).unwrap();
    send(
        router.clone(),
        request(
            "POST",
            "/api/v1/accounts/register",
            None,
            Some("application/json"),
            &json!({
                "username": username,
                "srp": {
                    "device_name": SRP_DEVICE,
                    "salt": B64.encode(&reg.salt),
                    "verifier": B64.encode(&reg.verifier),
                },
            })
            .to_string(),
        ),
    )
    .await
}

/// One full account SRP login attempt; returns the HTTP status and body.
async fn srp_login(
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
            &json!({ "device_name": SRP_DEVICE, "client_public": B64.encode(&a_pub) }).to_string(),
        ),
    )
    .await;
    if status != StatusCode::OK {
        return (status, resp);
    }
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
            &json!({ "session_id": session_id, "client_proof": B64.encode(proof.client_proof()) })
                .to_string(),
        ),
    )
    .await
}

#[tokio::test]
async fn a_shadow_account_can_be_claimed_and_can_log_in_after() {
    let (router, state) = fixture().await;
    let org_id = create_org(&router).await;
    let (_token_id, bearer) = create_scim_token(&router, &org_id).await;
    let (status, body) = send(
        router.clone(),
        scim_req(
            "POST",
            "/scim/v2/Users",
            &bearer,
            Some(&json!({ "userName": "shadow@example.com" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let account_id = body["id"].as_str().unwrap().to_owned();

    // Before the claim the shadow account cannot log in (no credentials).
    let (status, _) = srp_login(&router, &account_id, SRP_PASSWORD).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The claim binds the SRP credential and returns the same account id.
    let (status, body) = register_claim(&router, "shadow@example.com", SRP_PASSWORD).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["account_id"], account_id);
    let srp_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM account_srp_credentials WHERE account_id = ?")
            .bind(&account_id)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    assert_eq!(srp_rows, 1, "the claim binds the SRP credential");

    // And it can log in after.
    let (status, body) = srp_login(&router, &account_id, SRP_PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body["token"].as_str().unwrap_or_default().is_empty());

    // A claimed account can never be claimed again.
    let (status, _body) = register_claim(&router, "shadow@example.com", "other password").await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn an_account_with_credentials_can_never_be_claimed() {
    let (router, state) = fixture().await;

    // A self-registered account (with SRP material) is not claimable.
    let (status, body) = register_claim(&router, "selfreg@example.com", SRP_PASSWORD).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, _body) = register_claim(&router, "selfreg@example.com", "other password").await;
    assert_eq!(status, StatusCode::CONFLICT);

    // A shadow account that gained a credential row outside the claim path
    // is not claimable either (fail closed, never overwrite credentials).
    sqlx::query("INSERT INTO accounts (id, username) VALUES ('manual-acct', 'manual@example.com')")
        .execute(state.db.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO account_srp_credentials (id, account_id, device_name, salt, verifier) \
         VALUES ('srp-manual', 'manual-acct', 'primary', ?, ?)",
    )
    .bind(vec![1u8; 64])
    .bind(vec![2u8; 544])
    .execute(state.db.pool())
    .await
    .unwrap();
    let (status, _body) = register_claim(&router, "manual@example.com", SRP_PASSWORD).await;
    assert_eq!(status, StatusCode::CONFLICT);
    // And the pre-existing credential was not replaced.
    let (salt,): (Vec<u8>,) =
        sqlx::query_as("SELECT salt FROM account_srp_credentials WHERE account_id = 'manual-acct'")
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    assert_eq!(salt, vec![1u8; 64]);

    // A shadow account claimed without credential material (the passkey
    // dance binds them afterwards) is claimed — and cannot be claimed again.
    sqlx::query(
        "INSERT INTO accounts (id, username) VALUES ('passkey-acct', 'passkey@example.com')",
    )
    .execute(state.db.pool())
    .await
    .unwrap();
    let (status, body) = send(
        router.clone(),
        request(
            "POST",
            "/api/v1/accounts/register",
            None,
            Some("application/json"),
            &json!({ "username": "passkey@example.com" }).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["account_id"], "passkey-acct");
    let (status, _body) = send(
        router.clone(),
        request(
            "POST",
            "/api/v1/accounts/register",
            None,
            Some("application/json"),
            &json!({ "username": "passkey@example.com" }).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}
