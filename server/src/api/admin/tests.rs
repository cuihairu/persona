//! ADMIN-001 integration tests: token rail auth, re-auth gate on high-risk
//! ops, tenant/user governance, audit search & export.

use super::*;
use crate::test_support::{request, send};
use chrono::Utc;
use serde_json::json;

const ADMIN_TOK: &str = "test-admin-token";
const SESSION_TOK: &str = "admin-sess-member";
const ACCOUNT: &str = "admin-target-acct";

/// A state with the admin surface enabled + one account/session (the org
/// surface's identity for tenant fixtures).
async fn admin_fixture() -> (axum::Router, crate::AppState) {
    let state = crate::state::test_state(Some("static-filler"))
        .await
        .with_admin_token(ADMIN_TOK);
    sqlx::query("INSERT INTO accounts (id, username) VALUES (?, ?)")
        .bind(ACCOUNT)
        .bind(format!("{ACCOUNT}@example.com"))
        .execute(state.db.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO account_sessions (id, account_id, session_token, expires_at, created_at) \
         VALUES ('sid-admin-target', ?, ?, ?, ?)",
    )
    .bind(ACCOUNT)
    .bind(SESSION_TOK)
    .bind((Utc::now() + chrono::Duration::hours(1)).to_rfc3339())
    .bind(Utc::now().to_rfc3339())
    .execute(state.db.pool())
    .await
    .unwrap();
    (crate::build_router(state.clone()), state)
}

fn admin_req(
    method: &str,
    uri: &str,
    token: Option<&str>,
    reauth: bool,
    body: &serde_json::Value,
) -> axum::http::Request<String> {
    let mut builder = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    if reauth {
        builder = builder.header("x-admin-reauth", ADMIN_TOK);
    }
    builder.body(body.to_string()).unwrap()
}

/// Create an org through the member surface (returns org id).
async fn seed_org(router: &axum::Router) -> String {
    let (status, body) = send(
        router.clone(),
        request(
            "POST",
            "/api/v1/orgs",
            Some(&format!("Bearer {SESSION_TOK}")),
            Some("application/json"),
            &json!({ "name": "Governed Org", "kind": "enterprise" }).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn token_rail_gates_everything() {
    let (router, _state) = admin_fixture().await;
    // No token → 401; wrong token → 401; the member session token is NOT an
    // admin credential either.
    for token in [None, Some("wrong"), Some(SESSION_TOK)] {
        let (status, _b) = send(
            router.clone(),
            admin_req("GET", "/api/v1/admin/overview", token, false, &json!(null)),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, body) = send(
        router.clone(),
        admin_req(
            "GET",
            "/api/v1/admin/overview",
            Some(ADMIN_TOK),
            false,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["accounts_total"], 1);
    assert_eq!(body["orgs_total"], 0);
}

#[tokio::test]
async fn surface_is_fail_closed_without_configuration() {
    let state = crate::state::test_state(None).await; // no admin token
    let router = crate::build_router(state);
    let (status, _b) = send(
        router,
        admin_req(
            "GET",
            "/api/v1/admin/overview",
            Some(ADMIN_TOK),
            false,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn org_governance_quota_and_suspension() {
    let (router, _state) = admin_fixture().await;
    let org_id = seed_org(&router).await;

    // List shows the org with its live member.
    let (status, body) = send(
        router.clone(),
        admin_req(
            "GET",
            "/api/v1/admin/orgs",
            Some(ADMIN_TOK),
            false,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let orgs = body["orgs"].as_array().unwrap();
    assert_eq!(orgs.len(), 1);
    assert_eq!(orgs[0]["members_live"], 1);

    // Quota adjustment.
    let (status, body) = send(
        router.clone(),
        admin_req(
            "PATCH",
            &format!("/api/v1/admin/orgs/{org_id}/quota"),
            Some(ADMIN_TOK),
            false,
            &json!({ "seats_limit": 10, "storage_quota_bytes": 1024 }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    // High-risk: suspension requires X-Admin-Reauth.
    let (status, _b) = send(
        router.clone(),
        admin_req(
            "POST",
            &format!("/api/v1/admin/orgs/{org_id}/suspend"),
            Some(ADMIN_TOK),
            false,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _b) = send(
        router.clone(),
        admin_req(
            "POST",
            &format!("/api/v1/admin/orgs/{org_id}/suspend"),
            Some(ADMIN_TOK),
            true,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // The suspended org fails closed on the member surface.
    let (status, _b) = send(
        router.clone(),
        request(
            "GET",
            &format!("/api/v1/orgs/{org_id}"),
            Some(&format!("Bearer {SESSION_TOK}")),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Unsuspend revives it.
    let (status, _b) = send(
        router.clone(),
        admin_req(
            "POST",
            &format!("/api/v1/admin/orgs/{org_id}/unsuspend"),
            Some(ADMIN_TOK),
            true,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _b) = send(
        router.clone(),
        request(
            "GET",
            &format!("/api/v1/orgs/{org_id}"),
            Some(&format!("Bearer {SESSION_TOK}")),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn user_governance_lock_and_session_revocation() {
    let (router, state) = admin_fixture().await;

    // Search finds the account; a bogus status filter is rejected.
    let (status, body) = send(
        router.clone(),
        admin_req(
            "GET",
            "/api/v1/admin/users?username=admin-target",
            Some(ADMIN_TOK),
            false,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["users"].as_array().unwrap().len(), 1);
    let (status, _b) = send(
        router.clone(),
        admin_req(
            "GET",
            "/api/v1/admin/users?status=bogus",
            Some(ADMIN_TOK),
            false,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Lock (high-risk → reauth).
    let (status, _b) = send(
        router.clone(),
        admin_req(
            "POST",
            &format!("/api/v1/admin/users/{ACCOUNT}/lock"),
            Some(ADMIN_TOK),
            false,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _b) = send(
        router.clone(),
        admin_req(
            "POST",
            &format!("/api/v1/admin/users/{ACCOUNT}/lock"),
            Some(ADMIN_TOK),
            true,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let status_row: String = sqlx::query_scalar("SELECT status FROM accounts WHERE id = ?")
        .bind(ACCOUNT)
        .fetch_one(state.db.pool())
        .await
        .unwrap();
    assert_eq!(status_row, "locked");

    // Revoke every session (high-risk → reauth).
    let (status, body) = send(
        router.clone(),
        admin_req(
            "DELETE",
            &format!("/api/v1/admin/users/{ACCOUNT}/sessions"),
            Some(ADMIN_TOK),
            true,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["revoked"], 1);
    // The revoked session no longer authenticates on the org surface.
    let (status, _b) = send(
        router.clone(),
        request(
            "GET",
            "/api/v1/orgs",
            Some(&format!("Bearer {SESSION_TOK}")),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_actions_are_audited_and_exportable() {
    let (router, _state) = admin_fixture().await;
    // Drive a few actions.
    send(
        router.clone(),
        admin_req(
            "GET",
            "/api/v1/admin/overview",
            Some(ADMIN_TOK),
            false,
            &json!(null),
        ),
    )
    .await;
    send(
        router.clone(),
        admin_req(
            "POST",
            &format!("/api/v1/admin/users/{ACCOUNT}/lock"),
            Some(ADMIN_TOK),
            true,
            &json!({}),
        ),
    )
    .await;

    // Search: filter by the admin resource's actions.
    let (status, body) = send(
        router.clone(),
        admin_req(
            "GET",
            "/api/v1/admin/audit?action=admin.users.lock",
            Some(ADMIN_TOK),
            false,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let events = body["events"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["resource_id"], ACCOUNT);
    assert_eq!(events[0]["resource_type"], "admin");

    // CSV export carries the header and the rows.
    let (status, _headers, bytes) = crate::test_support::send_binary(
        router.clone(),
        admin_req(
            "GET",
            "/api/v1/admin/audit/export",
            Some(ADMIN_TOK),
            false,
            &json!(null),
        )
        .map(axum::body::Body::from),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let csv = String::from_utf8(bytes).unwrap();
    assert!(csv.starts_with("id,received_at,action,"));
    assert!(csv.contains("admin.users.lock"));
    assert!(csv.contains("admin.overview"));
}

// ---------- ADMIN-001 completion: dual-rail SSO, policies, devices, login ledger ----------

fn raw_req(
    method: &str,
    uri: &str,
    bearer: &str,
    reauth_token: Option<&str>,
    body: &serde_json::Value,
) -> axum::http::Request<String> {
    let mut builder = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if !bearer.is_empty() {
        builder = builder.header("authorization", format!("Bearer {bearer}"));
    }
    if let Some(r) = reauth_token {
        builder = builder.header("x-admin-reauth", r);
    }
    builder.body(body.to_string()).unwrap()
}

async fn insert_test_account(state: &crate::AppState, id: &str, username: &str, is_sa: bool) {
    sqlx::query("INSERT INTO accounts (id, username, is_super_admin) VALUES (?, ?, ?)")
        .bind(id)
        .bind(username)
        .bind(if is_sa { 1i64 } else { 0i64 })
        .execute(state.db.pool())
        .await
        .unwrap();
}

async fn insert_test_session(
    state: &crate::AppState,
    id: &str,
    account_id: &str,
    token: &str,
    method: &str,
    age_secs: i64,
) {
    sqlx::query(
        "INSERT INTO account_sessions (id, account_id, session_token, expires_at, created_at, auth_method) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(id)
    .bind(account_id)
    .bind(token)
    .bind((Utc::now() + chrono::Duration::hours(1)).to_rfc3339())
    .bind((Utc::now() - chrono::Duration::seconds(age_secs)).to_rfc3339())
    .bind(method)
    .execute(state.db.pool())
    .await
    .unwrap();
}

async fn public_register(
    router: &axum::Router,
    username: &str,
    invite: Option<&str>,
) -> StatusCode {
    let mut payload = json!({ "username": username });
    if let Some(code) = invite {
        payload["invite_code"] = json!(code);
    }
    let (status, _body) = send(
        router.clone(),
        request(
            "POST",
            "/api/v1/accounts/register",
            None,
            Some("application/json"),
            &payload.to_string(),
        ),
    )
    .await;
    status
}

#[tokio::test]
async fn instance_policies_gate_registration_and_audit() {
    let (router, state) = admin_fixture().await;

    // Default policy is open: anyone can register.
    let (status, body) = send(
        router.clone(),
        admin_req(
            "GET",
            "/api/v1/admin/policies",
            Some(ADMIN_TOK),
            false,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["registration_mode"], "open");
    assert_eq!(
        public_register(&router, "open.user@any.example", None).await,
        StatusCode::CREATED
    );

    // High-risk: policy change without re-auth is forbidden.
    let (status, _b) = send(
        router.clone(),
        admin_req(
            "PUT",
            "/api/v1/admin/policies/registration_mode",
            Some(ADMIN_TOK),
            false,
            &json!({ "value": "domain_allowlist" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Switch to domain_allowlist and set domains (case-insensitive, @ stripped).
    let (status, body) = send(
        router.clone(),
        admin_req(
            "PUT",
            "/api/v1/admin/policies/registration_mode",
            Some(ADMIN_TOK),
            true,
            &json!({ "value": "domain_allowlist" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["registration_mode"], "domain_allowlist");

    let (status, body) = send(
        router.clone(),
        admin_req(
            "PUT",
            "/api/v1/admin/policies/registration_allowed_domains",
            Some(ADMIN_TOK),
            true,
            &json!({ "value": ["Corp.com", "@Example.org"] }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["registration_allowed_domains"],
        json!(["corp.com", "example.org"])
    );

    assert_eq!(
        public_register(&router, "alice@corp.com", None).await,
        StatusCode::CREATED
    );
    assert_eq!(
        public_register(&router, "sub.user@example.org", None).await,
        StatusCode::CREATED
    );
    assert_eq!(
        public_register(&router, "mallory@evil.com", None).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        public_register(&router, "no-email-handle", None).await,
        StatusCode::FORBIDDEN
    );

    // Switch to invite_only + invite code.
    let (status, _b) = send(
        router.clone(),
        admin_req(
            "PUT",
            "/api/v1/admin/policies/registration_mode",
            Some(ADMIN_TOK),
            true,
            &json!({ "value": "invite_only" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = send(
        router.clone(),
        admin_req(
            "PUT",
            "/api/v1/admin/policies/registration_invite_code",
            Some(ADMIN_TOK),
            true,
            &json!({ "value": "s3cret-invite-code" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    assert_eq!(
        public_register(&router, "nocode@example.org", None).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        public_register(&router, "wrongcode@example.org", Some("guess")).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        public_register(&router, "invited@elsewhere.net", Some("s3cret-invite-code")).await,
        StatusCode::CREATED
    );

    // Unknown policy key -> 404; invalid value -> 422; domain syntax -> 422.
    for (uri, val, expected) in [
        (
            "/api/v1/admin/policies/typo_mode",
            json!({"value": "open"}),
            StatusCode::NOT_FOUND,
        ),
        (
            "/api/v1/admin/policies/registration_mode",
            json!({"value": "sometimes"}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "/api/v1/admin/policies/registration_allowed_domains",
            json!({"value": ["bad domain!.com"]}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ] {
        let (status, _b) = send(
            router.clone(),
            admin_req("PUT", uri, Some(ADMIN_TOK), true, &val),
        )
        .await;
        assert_eq!(status, expected, "{uri}");
    }

    // Audit rows exist for policy updates and NEVER leak the invite code.
    let (status, body) = send(
        router.clone(),
        admin_req(
            "GET",
            "/api/v1/admin/audit?action=admin.policies.update",
            Some(ADMIN_TOK),
            false,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let events = body["events"].as_array().unwrap();
    assert!(events.len() >= 4);
    for ev in events {
        let meta = ev["metadata"].as_str().unwrap();
        assert!(
            !meta.contains("s3cret-invite-code"),
            "secret leaked in audit: {meta}"
        );
    }

    // Empty invite code closes public invite-only registration completely.
    let (status, _b) = send(
        router.clone(),
        admin_req(
            "PUT",
            "/api/v1/admin/policies/registration_invite_code",
            Some(ADMIN_TOK),
            true,
            &json!({ "value": "" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        public_register(&router, "closed@elsewhere.net", Some("")).await,
        StatusCode::FORBIDDEN
    );

    drop(state);
}

#[tokio::test]
async fn passkey_sso_super_admin_rail_and_step_up() {
    let (router, state) = admin_fixture().await;
    insert_test_account(
        &state,
        "sa-passkey-acct",
        "super.passkey@corp.example",
        false,
    )
    .await;
    insert_test_session(
        &state,
        "s-sa-pk",
        "sa-passkey-acct",
        "pk-sa-fresh",
        "passkey",
        10,
    )
    .await;
    insert_test_session(
        &state,
        "s-sa-old",
        "sa-passkey-acct",
        "pk-sa-stale",
        "passkey",
        900,
    )
    .await;
    insert_test_session(
        &state,
        "s-sa-srp",
        "sa-passkey-acct",
        "srp-sa-fresh",
        "srp",
        10,
    )
    .await;

    // Not yet a Super-Admin -> session token is 401 on admin surface.
    let (status, _b) = send(
        router.clone(),
        raw_req(
            "GET",
            "/api/v1/admin/overview",
            "pk-sa-fresh",
            None,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Bootstrap grant via token rail (high-risk reauth enforced).
    let (status, _b) = send(
        router.clone(),
        admin_req(
            "PUT",
            "/api/v1/admin/super-admins/sa-passkey-acct",
            Some(ADMIN_TOK),
            false,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _b) = send(
        router.clone(),
        admin_req(
            "PUT",
            "/api/v1/admin/super-admins/sa-passkey-acct",
            Some(ADMIN_TOK),
            true,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Read-only admin endpoints work with any live Super-Admin session.
    for tok in ["pk-sa-fresh", "pk-sa-stale", "srp-sa-fresh"] {
        let (status, body) = send(
            router.clone(),
            raw_req("GET", "/api/v1/admin/overview", tok, None, &json!(null)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{tok}: {body}");
    }

    // list_users exposes is_super_admin.
    let (status, body) = send(
        router.clone(),
        admin_req(
            "GET",
            "/api/v1/admin/users",
            Some(ADMIN_TOK),
            false,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let users = body["users"].as_array().unwrap();
    assert!(users
        .iter()
        .any(|u| u["id"] == "sa-passkey-acct" && u["is_super_admin"] == true));

    // High-risk step-up on SSO rail:
    // 1. fresh passkey session + matching re-presented token -> succeeds.
    let (status, body) = send(
        router.clone(),
        raw_req(
            "POST",
            &format!("/api/v1/admin/users/{ACCOUNT}/lock"),
            "pk-sa-fresh",
            Some("pk-sa-fresh"),
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    // 2. locked account's pre-existing member session is rejected on org surface immediately.
    let (status, _b) = send(
        router.clone(),
        request(
            "GET",
            "/api/v1/orgs",
            Some(&format!("Bearer {SESSION_TOK}")),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 3. missing/wrong re-auth -> 403; stale passkey -> 403; fresh srp -> 403.
    for (bearer, reauth) in [
        ("pk-sa-fresh", None),
        ("pk-sa-fresh", Some("wrong-reauth")),
        ("pk-sa-stale", Some("pk-sa-stale")),
        ("srp-sa-fresh", Some("srp-sa-fresh")),
    ] {
        let (status, _b) = send(
            router.clone(),
            raw_req(
                "POST",
                &format!("/api/v1/admin/users/{ACCOUNT}/unlock"),
                bearer,
                reauth,
                &json!({}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{bearer} / {reauth:?}");
    }

    // 4. unlock via fresh passkey step-up -> the member session works on orgs again.
    let (status, _b) = send(
        router.clone(),
        raw_req(
            "POST",
            &format!("/api/v1/admin/users/{ACCOUNT}/unlock"),
            "pk-sa-fresh",
            Some("pk-sa-fresh"),
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _b) = send(
        router.clone(),
        request(
            "GET",
            "/api/v1/orgs",
            Some(&format!("Bearer {SESSION_TOK}")),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 5. Audit rows for SSO actions record the real Super-Admin account id as actor.
    let (status, body) = send(
        router.clone(),
        admin_req(
            "GET",
            "/api/v1/admin/audit?action=admin.users.lock",
            Some(ADMIN_TOK),
            false,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["events"][0]["user_id"], "sa-passkey-acct");

    // 6. Revoking Super-Admin grant cuts off admin access immediately.
    let (status, _b) = send(
        router.clone(),
        admin_req(
            "DELETE",
            "/api/v1/admin/super-admins/sa-passkey-acct",
            Some(ADMIN_TOK),
            true,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _b) = send(
        router.clone(),
        raw_req(
            "GET",
            "/api/v1/admin/overview",
            "pk-sa-fresh",
            None,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn oidc_token_rail_env_bootstrap_and_last_super_admin_guard() {
    // Pure SSO admin deployment: PERSONA_ADMIN_TOKEN is NOT configured at all.
    let state = crate::state::test_state(None).await;
    insert_test_account(&state, "env-sa", "env.boss@corp.example", false).await;
    insert_test_session(&state, "s-env-sa", "env-sa", "env-sa-sess", "passkey", 5).await;
    insert_test_account(&state, "db-sa", "db.sa@corp.example", true).await;
    insert_test_session(&state, "s-db-sa", "db-sa", "db-sa-sess", "passkey", 5).await;

    // OIDC access token row for the DB super admin.
    let oidc_token = "test-oidc-access-token-admin";
    let token_hash = persona_core::auth::oidc::hash_secret(oidc_token);
    sqlx::query(
        "INSERT INTO oidc_access_tokens (token_hash, authorization_id, account_id, client_id, expires_at) \
         VALUES (?, 'authz-test', 'db-sa', 'client-test', ?)",
    )
    .bind(&token_hash)
    .bind((Utc::now() + chrono::Duration::hours(1)).to_rfc3339())
    .execute(state.db.pool())
    .await
    .unwrap();

    // Env-bootstrap an additional admin by username.
    let state = state.with_admin_accounts(&["env.boss@corp.example"]);
    let router = crate::build_router(state.clone());

    // Without any super-admin session, requests get 401 (surface enabled via SSO rails, not 503).
    let (status, _b) = send(
        router.clone(),
        raw_req("GET", "/api/v1/admin/overview", "nope", None, &json!(null)),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Env allowlist member authenticates by username without DB is_super_admin flag.
    let (status, _b) = send(
        router.clone(),
        raw_req(
            "GET",
            "/api/v1/admin/overview",
            "env-sa-sess",
            None,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // OIDC provider access token authenticates read-only calls, but high-risk
    // demands a fresh Passkey session -> 403 even with matching reauth header.
    let (status, _b) = send(
        router.clone(),
        raw_req(
            "GET",
            "/api/v1/admin/overview",
            oidc_token,
            None,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _b) = send(
        router.clone(),
        raw_req(
            "POST",
            &format!("/api/v1/admin/users/{ACCOUNT}/lock"),
            oidc_token,
            Some(oidc_token),
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Revoking env-bootstrap admin via API -> 409 (must edit env config).
    let (status, _b) = send(
        router.clone(),
        raw_req(
            "DELETE",
            "/api/v1/admin/super-admins/env-sa",
            "env-sa-sess",
            Some("env-sa-sess"),
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Separate state with NO token, NO env allowlist and exactly ONE DB super admin:
    // revoking them must fail with 409 (lockout prevention).
    let solo_state = crate::state::test_state(None).await;
    insert_test_account(&solo_state, "solo-sa", "solo@corp.example", true).await;
    insert_test_session(&solo_state, "s-solo", "solo-sa", "solo-sess", "passkey", 5).await;
    let solo_router = crate::build_router(solo_state);
    let (status, _b) = send(
        solo_router,
        raw_req(
            "DELETE",
            "/api/v1/admin/super-admins/solo-sa",
            "solo-sess",
            Some("solo-sess"),
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn devices_and_login_watch_governance() {
    let (router, state) = admin_fixture().await;
    sqlx::query(
        "INSERT INTO account_devices (id, account_id, device_id, device_name, public_key, status) \
         VALUES ('ad-1', ?, 'dev-001', 'work-laptop', X'0102', 'authorized')",
    )
    .bind(ACCOUNT)
    .execute(state.db.pool())
    .await
    .unwrap();

    let (status, body) = send(
        router.clone(),
        admin_req(
            "GET",
            &format!("/api/v1/admin/users/{ACCOUNT}/devices"),
            Some(ADMIN_TOK),
            false,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["devices"].as_array().unwrap().len(), 1);
    assert_eq!(body["devices"][0]["status"], "authorized");

    // Device revoke is high-risk: requires re-auth.
    let revoke_uri = format!("/api/v1/admin/users/{ACCOUNT}/devices/dev-001/revoke");
    let (status, _b) = send(
        router.clone(),
        admin_req("POST", &revoke_uri, Some(ADMIN_TOK), false, &json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _b) = send(
        router.clone(),
        admin_req("POST", &revoke_uri, Some(ADMIN_TOK), true, &json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, body) = send(
        router.clone(),
        admin_req(
            "GET",
            &format!("/api/v1/admin/users/{ACCOUNT}/devices"),
            Some(ADMIN_TOK),
            false,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["devices"][0]["status"], "revoked");
    assert!(body["devices"][0]["revoked_at"].is_string());

    // Non-existent account devices -> 404.
    let (status, _b) = send(
        router.clone(),
        admin_req(
            "GET",
            "/api/v1/admin/users/no-such-account/devices",
            Some(ADMIN_TOK),
            false,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // login_watch ledger exposes real login records and tier filtering.
    state
        .login_watch
        .record_login("laptop-dev", false, "203.0.113.9");
    state
        .login_watch
        .record_login("laptop-dev", true, "203.0.113.9");
    let (status, body) = send(
        router.clone(),
        admin_req(
            "GET",
            "/api/v1/admin/login-watch?anomalies_only=0&limit=50",
            Some(ADMIN_TOK),
            false,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["devices"].is_array());
    assert!(body["events"].as_array().unwrap().len() >= 2);

    let (status, body) = send(
        router.clone(),
        admin_req(
            "GET",
            "/api/v1/admin/login-watch?anomalies_only=1",
            Some(ADMIN_TOK),
            false,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for ev in body["events"].as_array().unwrap() {
        assert_ne!(ev["tier"], "info");
    }

    // Audited.
    let (status, body) = send(
        router,
        admin_req(
            "GET",
            "/api/v1/admin/audit?action=admin.login_watch.list",
            Some(ADMIN_TOK),
            false,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body["events"].as_array().unwrap().is_empty());
}
