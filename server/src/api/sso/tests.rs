//! MT-IAM-001b integration tests: the enterprise SSO (OIDC relying-party) face,
//! driven end-to-end against a loopback mock IdP (`crate::sso::test_support`).
//!
//! Coverage: the happy path (login redirect → authorize → callback → session
//! with `auth_method = 'sso'`), every id_token verification failure (wrong
//! signature / wrong iss / wrong aud / expired / wrong nonce / unsupported
//! alg / unknown kid) plus the RS256 happy path, state failures (unknown /
//! expired / reused), JIT provisioning, the group-mapping re-sync (add +
//! revoke with epoch rotation, interactive rows untouched), the fail-closed
//! 503 on an unreachable IdP, and the mapping CRUD's owner-only gate.

use crate::auth::AuthTokens;
use crate::metrics::Metrics;
use crate::sso::test_support::{MockIdp, Signing};
use crate::sso::{SsoClient, SsoConfig};
use crate::state::{test_pool, AppState};
use crate::test_support::{request, send};
use axum::http::StatusCode;
use chrono::Utc;
use serde_json::json;
use tower::ServiceExt as _;

const TOKEN: &str = "test-token";
/// The account the mock-issued SSO login produces; every test
/// looks it up through this so the assertions read like a client would.
const SSO_EMAIL: &str = "sso-alice@example.com";

/// A router with the SSO client pointed at the loopback mock IdP.
async fn setup_with_mock() -> (axum::Router, AppState, MockIdp) {
    let mock = crate::sso::test_support::spawn_mock_idp().await;
    let state = AppState::new(
        test_pool().await,
        Some(AuthTokens::single(TOKEN)),
        std::sync::Arc::new(Metrics::new(0)),
    )
    .with_sso(SsoClient::new(SsoConfig {
        issuer: mock.issuer.clone(),
        client_id: crate::sso::test_support::MOCK_CLIENT_ID.to_string(),
        client_secret: Some(crate::sso::test_support::MOCK_CLIENT_SECRET.to_string()),
        redirect_uri: crate::sso::test_support::MOCK_REDIRECT_URI.to_string(),
    }));
    (crate::build_router(state.clone()), state, mock)
}

/// A router with the SSO client pointed at a dead port (the IdP is
/// unreachable: every discovery fetch fails).
async fn setup_with_dead_idp() -> (axum::Router, AppState) {
    let state = AppState::new(
        test_pool().await,
        Some(AuthTokens::single(TOKEN)),
        std::sync::Arc::new(Metrics::new(0)),
    )
    .with_sso(SsoClient::new(SsoConfig {
        issuer: "http://127.0.0.1:1".to_string(),
        client_id: "persona".to_string(),
        client_secret: Some("secret".to_string()),
        redirect_uri: crate::sso::test_support::MOCK_REDIRECT_URI.to_string(),
    }));
    (crate::build_router(state.clone()), state)
}

/// One raw response (status + headers + body) for the 302/JSON endpoints.
async fn send_raw(
    router: &axum::Router,
    req: axum::http::Request<String>,
) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
    let response = router.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        headers,
        serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
    )
}

/// The login → authorize → callback round trip: starts the flow, lets the mock
/// IdP consent (minting a code for the state we issued), and completes the
/// login. Returns the callback's (status, body).
async fn sso_login_flow(router: &axum::Router, mock: &MockIdp) -> (StatusCode, serde_json::Value) {
    let params = login_redirect(router).await;
    let code = mock_authorize(mock, &params).await;
    callback(router, &code, &params["state"]).await
}

/// The browser leg: the mock IdP consents to exactly what the login asked
/// for and mints an authorization code. This is a real HTTP request to the
/// mock's own server (it is not a route on the persona router).
async fn mock_authorize(
    mock: &MockIdp,
    params: &std::collections::HashMap<String, String>,
) -> String {
    let response = reqwest::Client::new()
        .post(format!("{}/authorize", mock.issuer))
        .json(&json!({
            "nonce": params["nonce"],
            "code_challenge": params["code_challenge"],
            "client_id": params["client_id"],
            "redirect_uri": params["redirect_uri"],
        }))
        .send()
        .await
        .expect("the mock IdP must be reachable");
    assert!(
        response.status().is_success(),
        "the mock IdP must mint a code (HTTP {})",
        response.status()
    );
    let body: serde_json::Value = response.json().await.unwrap();
    body["code"]
        .as_str()
        .expect("the mock must return a code")
        .to_string()
}

/// GET /api/v1/auth/sso/login → the parsed authorize query parameters.
async fn login_redirect(router: &axum::Router) -> std::collections::HashMap<String, String> {
    let (status, headers, _) = send_raw(
        router,
        request("GET", "/api/v1/auth/sso/login", None, None, ""),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND, "the login must 302 to the IdP");
    let location = headers
        .get("location")
        .expect("the redirect must carry a Location")
        .to_str()
        .unwrap()
        .to_string();
    let parsed = url::Url::parse(&location).expect("the redirect must be a URL");
    parsed.query_pairs().into_owned().collect()
}

/// GET /api/v1/auth/sso/callback?code&state.
async fn callback(
    router: &axum::Router,
    code: &str,
    state: &str,
) -> (StatusCode, serde_json::Value) {
    send(
        router.clone(),
        request(
            "GET",
            &format!("/api/v1/auth/sso/callback?code={code}&state={state}"),
            None,
            None,
            "",
        ),
    )
    .await
}

/// GET /api/v1/auth/sso/callback with no parameters at all.
async fn callback_bare(router: &axum::Router) -> (StatusCode, serde_json::Value) {
    send(
        router.clone(),
        request("GET", "/api/v1/auth/sso/callback", None, None, ""),
    )
    .await
}

/// A live account session token (the org surface's identity).
async fn insert_account_session(state: &AppState, account_id: &str, token: &str) {
    sqlx::query("INSERT INTO accounts (id, username) VALUES (?, ?)")
        .bind(account_id)
        .bind(format!("{account_id}@example.com"))
        .execute(state.db.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO account_sessions (id, account_id, session_token, expires_at, created_at) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(format!("sid-{account_id}"))
    .bind(account_id)
    .bind(token)
    .bind((Utc::now() + chrono::Duration::hours(1)).to_rfc3339())
    .bind(Utc::now().to_rfc3339())
    .execute(state.db.pool())
    .await
    .unwrap();
}

async fn create_org(router: &axum::Router, token: &str) -> String {
    let (status, body) = send(
        router.clone(),
        request(
            "POST",
            "/api/v1/orgs",
            Some(&format!("Bearer {token}")),
            Some("application/json"),
            &json!({ "name": "Enterprise Probe", "kind": "enterprise" }).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["id"].as_str().unwrap().to_owned()
}

async fn create_collection(router: &axum::Router, token: &str, org_id: &str) -> String {
    let (status, body) = send(
        router.clone(),
        request(
            "POST",
            &format!("/api/v1/orgs/{org_id}/collections"),
            Some(&format!("Bearer {token}")),
            Some("application/json"),
            &json!({ "name": "c2VhbGVkLW9yZw==" }).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["id"].as_str().unwrap().to_owned()
}

async fn create_mapping(
    router: &axum::Router,
    token: &str,
    org_id: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    send(
        router.clone(),
        request(
            "POST",
            &format!("/api/v1/orgs/{org_id}/sso-mappings"),
            Some(&format!("Bearer {token}")),
            Some("application/json"),
            &body.to_string(),
        ),
    )
    .await
}

async fn create_member(
    router: &axum::Router,
    owner_token: &str,
    org_id: &str,
    account_id: &str,
    role: &str,
) -> StatusCode {
    let (status, _) = send(
        router.clone(),
        request(
            "POST",
            &format!("/api/v1/orgs/{org_id}/members"),
            Some(&format!("Bearer {owner_token}")),
            Some("application/json"),
            &json!({ "account_id": account_id, "role": role }).to_string(),
        ),
    )
    .await;
    status
}

/// Reads one column (`AS v`) of a row that must exist.
async fn scalar(state: &AppState, sql: &str) -> serde_json::Value {
    use sqlx::Row;
    let row = state
        .db
        .query(sql)
        .fetch_optional(state.db.pool())
        .await
        .unwrap();
    match row {
        Some(row) => serde_json::Value::String(row.get::<String, _>("v")),
        None => serde_json::Value::Null,
    }
}

/// Counts rows (the SQL must project `COUNT(*)`).
async fn count(state: &AppState, sql: &str) -> i64 {
    state
        .db
        .query_scalar::<i64>(sql)
        .fetch_one(state.db.pool())
        .await
        .unwrap()
}

// ---------------- happy path ----------------

#[tokio::test]
async fn happy_path_login_redirect_issues_an_sso_session() {
    let (router, state, mock) = setup_with_mock().await;

    // The login redirects to the IdP with the full authorization request.
    let (status, headers, _) = send_raw(
        &router,
        request("GET", "/api/v1/auth/sso/login", None, None, ""),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    let location = headers["location"].to_str().unwrap();
    assert!(
        location.starts_with(&format!("{}/authorize", mock.issuer)),
        "{location}"
    );
    for expected in [
        "response_type=code",
        "code_challenge_method=S256",
        "scope=openid+email+profile",
        "client_id=persona-mock-client",
    ] {
        assert!(
            location.contains(expected),
            "missing {expected} in {location}"
        );
    }
    assert!(
        location.contains("state="),
        "the redirect must carry a state"
    );
    assert!(
        location.contains("nonce="),
        "the redirect must carry a nonce"
    );
    assert!(
        location.contains("code_challenge="),
        "the redirect must carry the PKCE challenge"
    );

    let (status, body) = sso_login_flow(&router, &mock).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["token"].as_str().unwrap().len() >= 32, "{body}");
    assert_eq!(body["expires_in_secs"], 900);

    // The session row carries auth_method = 'sso'.
    let account_id = body["account_id"].as_str().unwrap();
    assert_eq!(
        count(&state, &format!(
            "SELECT COUNT(*) AS v FROM account_sessions WHERE account_id = '{account_id}' AND auth_method = 'sso'"
        ))
        .await,
        1
    );
    // The JIT shadow account was created for the IdP's email.
    assert_eq!(
        scalar(
            &state,
            &format!("SELECT username AS v FROM accounts WHERE id = '{account_id}'")
        )
        .await,
        json!(SSO_EMAIL)
    );
    // The pending entry was consumed (single use).
    assert_eq!(
        count(
            &state,
            "SELECT COUNT(*) AS v FROM sso_pending WHERE consumed_at IS NOT NULL"
        )
        .await,
        1
    );
    // The token request authenticated with Basic and carried the code + verifier,
    // never the client secret in the form.
    let token_requests = mock.token_requests();
    assert!(token_requests.iter().any(|req| req.has_basic_auth));
    assert!(
        token_requests
            .iter()
            .all(|req| !req.form_keys.iter().any(|k| k.contains("secret"))),
        "the client secret must never travel in the form: {token_requests:?}"
    );
}

#[tokio::test]
async fn existing_account_logs_in_without_a_duplicate() {
    let (router, state, mock) = setup_with_mock().await;
    // The account already exists (registered locally, with a real password path).
    let (status, _) = send(
        router.clone(),
        request(
            "POST",
            "/api/v1/accounts/register",
            None,
            Some("application/json"),
            &json!({ "username": SSO_EMAIL }).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, body) = sso_login_flow(&router, &mock).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let account_id = body["account_id"].as_str().unwrap();
    assert_eq!(
        count(
            &state,
            &format!("SELECT COUNT(*) AS v FROM accounts WHERE username = '{SSO_EMAIL}'")
        )
        .await,
        1,
        "the existing account must be reused, not duplicated"
    );
    assert_eq!(
        count(
            &state,
            &format!("SELECT COUNT(*) AS v FROM account_sessions WHERE account_id = '{account_id}' AND auth_method = 'sso'")
        )
        .await,
        1
    );
}

/// A JIT-provisioned SSO account is already claimed by the IdP: a later
/// password registration for the same username conflicts instead of binding
/// credentials to it (that would bypass the IdP).
#[tokio::test]
async fn a_jit_account_cannot_be_claimed_by_registration() {
    let (router, state, mock) = setup_with_mock().await;
    let (status, body) = sso_login_flow(&router, &mock).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        count(
            &state,
            &format!(
                "SELECT COUNT(*) AS v FROM accounts WHERE username = '{SSO_EMAIL}' AND claimed_at IS NOT NULL"
            )
        )
        .await,
        1,
        "the JIT account must be marked claimed by the IdP"
    );
    let (status, body) = send(
        router,
        request(
            "POST",
            "/api/v1/accounts/register",
            None,
            Some("application/json"),
            &json!({ "username": SSO_EMAIL }).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
}

// ---------------- id_token verification failures ----------------

/// Every id_token verification failure answers the identical uniform 401 and
/// issues no session: a bad signature, a wrong `iss`, a wrong `aud`, an
/// expired token, a wrong `nonce`, an unsupported alg, and an unknown `kid`.
#[tokio::test]
async fn id_token_verification_failures_are_refused_without_a_session() {
    use crate::sso::test_support::Behavior;

    let cases: Vec<(&str, Behavior)> = vec![
        (
            "wrong signature",
            Behavior {
                signing: Signing::WrongKey,
                ..Behavior::default()
            },
        ),
        (
            "wrong iss",
            Behavior {
                iss: Some("https://evil.example".to_string()),
                ..Behavior::default()
            },
        ),
        (
            "wrong aud",
            Behavior {
                aud: Some("someone-else".to_string()),
                ..Behavior::default()
            },
        ),
        (
            "expired",
            Behavior {
                exp_offset_secs: -120,
                ..Behavior::default()
            },
        ),
        (
            "wrong nonce",
            Behavior {
                nonce_override: Some("a-different-nonce".to_string()),
                ..Behavior::default()
            },
        ),
        (
            "unsupported alg",
            Behavior {
                alg_header: Some("ES256".to_string()),
                ..Behavior::default()
            },
        ),
        (
            "unknown kid",
            Behavior {
                kid_override: Some("nope".to_string()),
                ..Behavior::default()
            },
        ),
    ];

    for (label, behavior) in cases {
        let (router, state, mock) = setup_with_mock().await;
        mock.set_behavior(|b| *b = behavior);
        let (status, body) = sso_login_flow(&router, &mock).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{label}: {body}");
        assert_eq!(body["error"]["code"], "sso_unauthorized", "{label}: {body}");
        assert_eq!(
            count(&state, "SELECT COUNT(*) AS v FROM account_sessions").await,
            0,
            "{label} must not issue a session"
        );
    }
}

/// An IdP that signs only with ES256 (or any alg the RP does not verify) is
/// refused with a clear reason, never accepted unverified.
#[tokio::test]
async fn an_es256_only_idp_is_refused() {
    let (router, state, mock) = setup_with_mock().await;
    mock.set_behavior(|b| {
        b.alg_header = Some("ES256".to_string());
    });
    let (status, _) = sso_login_flow(&router, &mock).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        count(&state, "SELECT COUNT(*) AS v FROM account_sessions").await,
        0
    );
}

/// RS256 id_tokens verify end-to-end (the mock IdP signs with its RSA key and
/// the RP verifies it against the JWKS `n`/`e`).
#[tokio::test]
async fn rs256_id_tokens_verify_end_to_end() {
    let (router, state, mock) = setup_with_mock().await;
    mock.set_behavior(|b| b.signing = Signing::Rs256);
    let (status, body) = sso_login_flow(&router, &mock).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let account_id = body["account_id"].as_str().unwrap();
    assert_eq!(
        count(&state, &format!("SELECT COUNT(*) AS v FROM account_sessions WHERE account_id = '{account_id}' AND auth_method = 'sso'")).await,
        1
    );
}

// ---------------- state failures ----------------

/// An unknown, an expired and a missing `state` all answer the same uniform
/// 401 and issue no session.
#[tokio::test]
async fn state_failures_are_refused() {
    let (router, state, _mock) = setup_with_mock().await;
    let (status, _) = callback(&router, "some-code", "never-issued-state").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        count(&state, "SELECT COUNT(*) AS v FROM account_sessions").await,
        0
    );

    // no parameters at all
    let (status, _) = callback_bare(&router).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // an expired state (a pending entry whose TTL has long passed)
    let stale = "stale-state";
    sqlx::query(
        "INSERT INTO sso_pending (state_hash, nonce, code_verifier, issuer, expires_at, created_at) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(crate::sso::test_support::hash_for_test(stale))
    .bind("nonce")
    .bind("verifier")
    .bind("https://id.example")
    .bind("2000-01-01T00:00:00.000Z")
    .bind("2000-01-01T00:00:00.000Z")
    .execute(state.db.pool())
    .await
    .unwrap();
    let (status, _) = callback(&router, "some-code", stale).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        count(&state, "SELECT COUNT(*) AS v FROM account_sessions").await,
        0
    );
}

/// A state is single-use: the first callback consumes it, a replay of the
/// same state loses the race and answers the same 401.
#[tokio::test]
async fn a_state_is_single_use() {
    let (router, state, mock) = setup_with_mock().await;
    let params = login_redirect(&router).await;
    let code = mock_authorize(&mock, &params).await;
    // First redemption succeeds.
    let (status, _) = callback(&router, &code, &params["state"]).await;
    assert_eq!(status, StatusCode::OK);
    // The replay is refused, and no second session is issued.
    let (status, _) = callback(&router, &code, &params["state"]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        count(&state, "SELECT COUNT(*) AS v FROM account_sessions").await,
        1,
        "the replay must not issue a second session"
    );
}

// ---------------- fail closed: unreachable IdP ----------------

/// The IdP being unreachable answers 503 (never a passwordless fallback) and
/// issues no session.
#[tokio::test]
async fn an_unreachable_idp_answers_503_without_a_session() {
    let (router, state) = setup_with_dead_idp().await;
    let (status, body) = send(
        router,
        request("GET", "/api/v1/auth/sso/login", None, None, ""),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "sso_unavailable", "{body}");
    assert_eq!(
        count(&state, "SELECT COUNT(*) AS v FROM account_sessions").await,
        0
    );
}

// ---------------- JIT provisioning ----------------

/// A locked/inactive account never gets an SSO session (423, like SRP verify).
#[tokio::test]
async fn a_locked_account_is_refused() {
    let (router, state, mock) = setup_with_mock().await;
    sqlx::query("INSERT INTO accounts (id, username, status) VALUES (?, ?, 'locked')")
        .bind("locked-acct")
        .bind(SSO_EMAIL)
        .execute(state.db.pool())
        .await
        .unwrap();
    let (status, body) = sso_login_flow(&router, &mock).await;
    assert_eq!(status, StatusCode::LOCKED, "{body}");
    assert_eq!(
        count(&state, "SELECT COUNT(*) AS v FROM account_sessions").await,
        0
    );
}

/// An IdP that carries no `groups` claim at all must not re-sync (and thus
/// must not revoke every SSO-sourced membership as a login side effect).
#[tokio::test]
async fn an_absent_groups_claim_does_not_re_sync() {
    let (router, state, mock) = setup_with_mock().await;
    insert_account_session(&state, "owner-acct", "owner-tok").await;
    let org_id = create_org(&router, "owner-tok").await;
    let (status, _) = create_mapping(
        &router,
        "owner-tok",
        &org_id,
        json!({ "idp_group": "vault-users", "role": "user" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    mock.set_behavior(|b| b.groups = vec!["vault-users".to_string()]);
    let (status, body) = sso_login_flow(&router, &mock).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let account_id = body["account_id"].as_str().unwrap().to_string();
    assert_eq!(
        count(
            &state,
            &format!("SELECT COUNT(*) AS v FROM org_members WHERE org_id = '{org_id}' AND account_id = '{account_id}' AND status = 'invited'")
        )
        .await,
        1
    );
    // Now the IdP stops emitting `groups` entirely (neither the id_token nor
    // userinfo carries the claim): the re-sync must not run, so the membership
    // survives — an IdP that omits the claim is not the same as "no groups".
    mock.set_behavior(|b| {
        b.groups = Vec::new();
        b.userinfo_groups = None;
    });
    let (status, _) = sso_login_flow(&router, &mock).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        count(
            &state,
            &format!(
                "SELECT COUNT(*) AS v FROM org_members WHERE org_id = '{org_id}' \
                 AND account_id = '{account_id}' AND status = 'invited'"
            )
        )
        .await,
        1,
        "an absent groups claim must not revoke the SSO-sourced membership"
    );
}

// ---------------- group mapping: add + revoke ----------------

/// A mapping adds the membership (role + sso flag) and the collection grant on
/// login; a later login without the group revokes the SSO-sourced membership
/// with epoch rotation and drops the SSO-owned grant.
#[tokio::test]
async fn a_mapping_grants_and_revokes_on_login() {
    let (router, state, mock) = setup_with_mock().await;
    insert_account_session(&state, "owner-acct", "owner-tok").await;
    let org_id = create_org(&router, "owner-tok").await;
    let collection_id = create_collection(&router, "owner-tok", &org_id).await;
    let (status, body) = create_mapping(
        &router,
        "owner-tok",
        &org_id,
        json!({
            "idp_group": "vault-users",
            "role": "manager",
            "collection_id": collection_id,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["collection_id"], collection_id.as_str());

    // Login WITH the group: membership + role + grant appear.
    mock.set_behavior(|b| b.groups = vec!["vault-users".to_string()]);
    let (status, body) = sso_login_flow(&router, &mock).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let account_id = body["account_id"].as_str().unwrap().to_string();
    assert_eq!(
        count(
            &state,
            &format!(
                "SELECT COUNT(*) AS v FROM org_members WHERE org_id = '{org_id}' \
                 AND account_id = '{account_id}' AND role = 'manager' AND status = 'invited' AND sso = 1"
            )
        )
        .await,
        1,
        "the mapping must add an SSO-sourced invited membership with the mapped role"
    );
    assert_eq!(
        count(
            &state,
            &format!(
                "SELECT COUNT(*) AS v FROM collection_access WHERE collection_id = '{collection_id}' \
                 AND grantee_type = 'member' AND grantee_id = '{account_id}' AND permission = 'hide_passwords'"
            )
        )
        .await,
        1,
        "the mapping must add the collection grant with the role-derived permission"
    );
    assert_eq!(
        count(
            &state,
            &format!("SELECT COUNT(*) AS v FROM sso_grants WHERE account_id = '{account_id}'")
        )
        .await,
        1,
        "the SSO ownership ledger must record the grant"
    );
    let epoch_before = count(
        &state,
        &format!("SELECT key_epoch AS v FROM organizations WHERE id = '{org_id}'"),
    )
    .await;

    // Login WITHOUT the group: the SSO-sourced membership is revoked (epoch
    // rotates) and the SSO-owned grant disappears.
    mock.set_behavior(|b| {
        b.groups = Vec::new();
        // An explicit empty claim (not an absent one): the IdP says "no groups".
        b.userinfo_groups = Some(Vec::new());
    });
    let (status, _) = sso_login_flow(&router, &mock).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        count(
            &state,
            &format!(
                "SELECT COUNT(*) AS v FROM org_members WHERE org_id = '{org_id}' \
                 AND account_id = '{account_id}' AND status = 'revoked' AND key_envelope IS NULL"
            )
        )
        .await,
        1,
        "the SSO-sourced membership must be revoked"
    );
    assert_eq!(
        count(
            &state,
            &format!("SELECT key_epoch AS v FROM organizations WHERE id = '{org_id}'")
        )
        .await,
        epoch_before + 1,
        "revocation must rotate the org_key epoch (DR-2)"
    );
    assert_eq!(
        count(&state, &format!("SELECT COUNT(*) AS v FROM collection_access WHERE collection_id = '{collection_id}' AND grantee_id = '{account_id}'")).await,
        0,
        "the SSO-owned grant must be removed"
    );
    assert_eq!(
        count(
            &state,
            &format!("SELECT COUNT(*) AS v FROM sso_grants WHERE account_id = '{account_id}'")
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &state,
            &format!("SELECT COUNT(*) AS v FROM org_events WHERE org_id = '{org_id}' AND event_type = 'member_revoked'")
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &state,
            &format!("SELECT COUNT(*) AS v FROM org_events WHERE org_id = '{org_id}' AND event_type = 'key_rotated'")
        )
        .await,
        1
    );
}

/// An interactive membership is never touched by the re-sync: the IdP's role
/// does not override it and its absence from the claim does not revoke it.
#[tokio::test]
async fn an_interactive_membership_survives_the_re_sync() {
    let (router, state, mock) = setup_with_mock().await;
    insert_account_session(&state, "owner-acct", "owner-tok").await;
    let org_id = create_org(&router, "owner-tok").await;
    // The account exists locally and is invited interactively (sso = 0).
    let (status, _) = send(
        router.clone(),
        request(
            "POST",
            "/api/v1/accounts/register",
            None,
            Some("application/json"),
            &json!({ "username": SSO_EMAIL }).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = send(
        router.clone(),
        request(
            "POST",
            &format!("/api/v1/orgs/{org_id}/members"),
            Some("Bearer owner-tok"),
            Some("application/json"),
            &json!({ "username": SSO_EMAIL, "role": "user" }).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    // A mapping pointing the same group at the org with a stronger role.
    let (status, _) = create_mapping(
        &router,
        "owner-tok",
        &org_id,
        json!({ "idp_group": "vault-users", "role": "admin" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    mock.set_behavior(|b| b.groups = vec!["vault-users".to_string()]);
    let (status, body) = sso_login_flow(&router, &mock).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let account_id = body["account_id"].as_str().unwrap();
    // The interactive role is not overridden by the IdP mapping.
    assert_eq!(
        count(
            &state,
            &format!(
                "SELECT COUNT(*) AS v FROM org_members WHERE org_id = '{org_id}' \
                 AND account_id = '{account_id}' AND role = 'user' AND sso = 0"
            )
        )
        .await,
        1,
        "an interactive membership keeps its role and its sso = 0 marker"
    );
    let epoch_before = count(
        &state,
        &format!("SELECT key_epoch AS v FROM organizations WHERE id = '{org_id}'"),
    )
    .await;
    // The group disappears: the interactive membership stays.
    mock.set_behavior(|b| {
        b.groups = Vec::new();
        // An explicit empty claim (not an absent one): the IdP says "no groups".
        b.userinfo_groups = Some(Vec::new());
    });
    let (status, _) = sso_login_flow(&router, &mock).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        count(
            &state,
            &format!(
                "SELECT COUNT(*) AS v FROM org_members WHERE org_id = '{org_id}' \
                 AND account_id = '{account_id}' AND status = 'invited'"
            )
        )
        .await,
        1,
        "an interactive membership is never revoked by the IdP"
    );
    assert_eq!(
        count(
            &state,
            &format!("SELECT key_epoch AS v FROM organizations WHERE id = '{org_id}'")
        )
        .await,
        epoch_before,
        "no revocation, so no epoch rotation"
    );
}

// ---------------- mapping CRUD ----------------

/// The mapping surface is owner/admin only, refuses a bad role, a duplicate
/// and a collection of another org, and its PATCH/DELETE selectors address a
/// row exactly.
#[tokio::test]
async fn mapping_crud_is_owner_admin_only() {
    let (router, state, _mock) = setup_with_mock().await;
    insert_account_session(&state, "owner-acct", "owner-tok").await;
    insert_account_session(&state, "member-acct", "member-tok").await;
    insert_account_session(&state, "outsider-acct", "outsider-tok").await;
    let org_id = create_org(&router, "owner-tok").await;
    assert_eq!(
        create_member(&router, "owner-tok", &org_id, "member-acct", "user").await,
        StatusCode::CREATED
    );

    let (status, body) = create_mapping(
        &router,
        "owner-tok",
        &org_id,
        json!({ "idp_group": "vault-users", "role": "manager" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["role"], "manager");
    assert_eq!(body["collection_id"], serde_json::Value::Null);

    // A duplicate (same org, group, collection) conflicts.
    let (status, _) = create_mapping(
        &router,
        "owner-tok",
        &org_id,
        json!({ "idp_group": "vault-users", "role": "user" }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // SSO never grants owner.
    let (status, _) = create_mapping(
        &router,
        "owner-tok",
        &org_id,
        json!({ "idp_group": "vault-owners", "role": "owner" }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // A collection of another org is refused.
    let other_org = create_org(&router, "owner-tok").await;
    let other_collection = create_collection(&router, "owner-tok", &other_org).await;
    let (status, _) = create_mapping(
        &router,
        "owner-tok",
        &org_id,
        json!({ "idp_group": "foreign", "role": "user", "collection_id": other_collection }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // A plain (unconfirmed) member is not an admin: 403.
    let (status, _) = create_mapping(
        &router,
        "member-tok",
        &org_id,
        json!({ "idp_group": "nope", "role": "user" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // A non-member cannot even tell the org exists: 404 (same as absent).
    let (status, _) = create_mapping(
        &router,
        "outsider-tok",
        &org_id,
        json!({ "idp_group": "nope", "role": "user" }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // List shows the one mapping.
    let (status, body) = send(
        router.clone(),
        request(
            "GET",
            &format!("/api/v1/orgs/{org_id}/sso-mappings"),
            Some("Bearer owner-tok"),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mappings"].as_array().unwrap().len(), 1);

    // PATCH the role (selector = the role-only row).
    let (status, body) = send(
        router.clone(),
        request(
            "PATCH",
            &format!("/api/v1/orgs/{org_id}/sso-mappings?idp_group=vault-users"),
            Some("Bearer owner-tok"),
            Some("application/json"),
            &json!({ "role": "user" }).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, body) = send(
        router.clone(),
        request(
            "GET",
            &format!("/api/v1/orgs/{org_id}/sso-mappings"),
            Some("Bearer owner-tok"),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["mappings"][0]["role"], "user");

    // DELETE, then a second DELETE is a 404.
    let (status, _) = send(
        router.clone(),
        request(
            "DELETE",
            &format!("/api/v1/orgs/{org_id}/sso-mappings?idp_group=vault-users"),
            Some("Bearer owner-tok"),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = send(
        router.clone(),
        request(
            "DELETE",
            &format!("/api/v1/orgs/{org_id}/sso-mappings?idp_group=vault-users"),
            Some("Bearer owner-tok"),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, body) = send(
        router.clone(),
        request(
            "GET",
            &format!("/api/v1/orgs/{org_id}/sso-mappings"),
            Some("Bearer owner-tok"),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(body["mappings"].as_array().unwrap().len(), 0);
}

/// The SSO surface is disabled (503, no fake endpoints) when unconfigured.
#[tokio::test]
async fn sso_is_disabled_when_unconfigured() {
    let state = AppState::new(
        test_pool().await,
        Some(AuthTokens::single(TOKEN)),
        std::sync::Arc::new(Metrics::new(0)),
    );
    let router = crate::build_router(state);
    let (status, body) = send(
        router,
        request("GET", "/api/v1/auth/sso/login", None, None, ""),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"]["code"], "sso_disabled");
}
