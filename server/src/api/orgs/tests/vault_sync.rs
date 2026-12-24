//! MT-CLIENT-001 server-side tests: member self-service org key-envelope fetch
//! (`GET /orgs/{org_id}/key-envelope`) and explicit org `VaultScope` selection
//! via `X-Persona-Vault` on `/sync/*` and `/backups`.

use super::{
    create_org, insert_account_session, invite, req, OUTSIDER, OUTSIDER_TOK, OWNER, OWNER_TOK,
};
use crate::test_support::{
    delete_backup, get_backup_download, get_backups, request, send, send_binary, setup_with_backups,
};
use axum::http::{HeaderValue, Request, StatusCode};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::json;
use uuid::Uuid;

const STATIC_TOK: &str = "static-tok";
const MEMBER: &str = "vs-member";
const MEMBER_TOK: &str = "vs-sess-member";
const PENDING: &str = "vs-pending";
const PENDING_TOK: &str = "vs-sess-pending";

async fn local_fixture() -> (axum::Router, crate::AppState, tempfile::TempDir) {
    let (router, state, dir) =
        setup_with_backups(&format!("legacy:{STATIC_TOK}"), 0, 1024 * 1024).await;
    insert_account_session(&state, OWNER, OWNER_TOK, true).await;
    insert_account_session(&state, MEMBER, MEMBER_TOK, true).await;
    insert_account_session(&state, PENDING, PENDING_TOK, true).await;
    insert_account_session(&state, OUTSIDER, OUTSIDER_TOK, true).await;
    (router, state, dir)
}

fn with_vault<B>(mut r: Request<B>, vault: Option<&str>) -> Request<B> {
    if let Some(v) = vault {
        r.headers_mut()
            .insert("x-persona-vault", HeaderValue::from_str(v).unwrap());
    }
    r
}

fn vreq(method: &str, uri: &str, token: &str, vault: Option<&str>, body: &str) -> Request<String> {
    with_vault(
        request(
            method,
            uri,
            Some(&format!("Bearer {token}")),
            Some("application/json"),
            body,
        ),
        vault,
    )
}

async fn invite_and_accept(router: &axum::Router, org_id: &str, account_id: &str, token: &str) {
    assert_eq!(
        invite(router, org_id, OWNER_TOK, account_id).await,
        StatusCode::CREATED
    );
    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/members/accept"),
            token,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
}

async fn confirm_with_envelope(
    router: &axum::Router,
    org_id: &str,
    account_id: &str,
    envelope_b64: &str,
) {
    let (status, body) = send(
        router.clone(),
        req(
            "PUT",
            &format!("/api/v1/orgs/{org_id}/members/{account_id}/confirm"),
            OWNER_TOK,
            &json!({ "key_envelope": envelope_b64 }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
}

async fn register_device(
    router: &axum::Router,
    token: &str,
    vault: Option<&str>,
    name: &str,
) -> Uuid {
    let (status, body) = send(
        router.clone(),
        vreq(
            "POST",
            "/api/v1/sync/devices",
            token,
            vault,
            &json!({
                "device_name": name,
                "public_key": B64.encode([7u8; 32]),
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    Uuid::parse_str(body["device_id"].as_str().unwrap()).unwrap()
}

async fn push_op(
    router: &axum::Router,
    token: &str,
    vault: Option<&str>,
    op_id: &str,
    device: &Uuid,
    tag: &[u8],
) {
    let op = json!({
        "op_id": op_id,
        "item_id": Uuid::new_v4().to_string(),
        "kind": "credential",
        "op": "put",
        "lamport": 1,
        "device_id": device.to_string(),
        "timestamp": "2026-09-22T00:00:00Z",
        "payload": {
            "ciphertext": B64.encode(tag),
            "wrapped_item_key": B64.encode([1u8; 32]),
        }
    });
    let (status, body) = send(
        router.clone(),
        vreq(
            "POST",
            "/api/v1/sync/oplog",
            token,
            vault,
            &json!({ "ops": [op] }).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["accepted"], 1, "{body}");
}

async fn pull_op_ids(router: &axum::Router, token: &str, vault: Option<&str>) -> Vec<String> {
    let (status, body) = send(
        router.clone(),
        vreq("GET", "/api/v1/sync/oplog", token, vault, ""),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["ops"]
        .as_array()
        .unwrap()
        .iter()
        .map(|op| op["op_id"].as_str().unwrap().to_owned())
        .collect()
}

async fn head_seq(router: &axum::Router, token: &str, vault: Option<&str>) -> i64 {
    let (status, body) = send(
        router.clone(),
        vreq("GET", "/api/v1/sync/status", token, vault, ""),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["head_seq"].as_i64().unwrap()
}

fn put_op_ids_sorted(mut ids: Vec<String>) -> Vec<String> {
    ids.sort();
    ids
}

#[tokio::test]
async fn key_envelope_self_fetch_returns_envelope_epochs_and_guards_access() {
    let (router, state, _dir) = local_fixture().await;
    let org_id = create_org(&router).await;

    // PENDING accepts but is not confirmed yet -> 403.
    invite_and_accept(&router, &org_id, PENDING, PENDING_TOK).await;
    let (status, _) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/key-envelope"),
            PENDING_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // MEMBER completes two-step enrollment with a known 80-byte envelope.
    let envelope = vec![0x5au8; 80];
    invite_and_accept(&router, &org_id, MEMBER, MEMBER_TOK).await;
    confirm_with_envelope(&router, &org_id, MEMBER, &B64.encode(&envelope)).await;

    let (status, body) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/key-envelope"),
            MEMBER_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["org_id"], org_id);
    assert_eq!(body["account_id"], MEMBER);
    assert_eq!(body["status"], "confirmed");
    assert_eq!(body["key_envelope"], B64.encode(&envelope));
    assert_eq!(body["member_epoch"], 1);
    assert_eq!(body["org_key_epoch"], 1);

    // Outsider gets a uniform 404 (no org existence oracle).
    let (status, _) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/key-envelope"),
            OUTSIDER_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Missing envelope ciphertext on a confirmed row surfaces as 409, never empty key.
    sqlx::query("UPDATE org_members SET key_envelope = NULL WHERE org_id = ? AND account_id = ?")
        .bind(&org_id)
        .bind(MEMBER)
        .execute(state.db.pool())
        .await
        .unwrap();
    let (status, _) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/key-envelope"),
            MEMBER_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn x_persona_vault_isolates_oplog_status_and_devices_across_personal_and_orgs() {
    let (router, _state, _dir) = local_fixture().await;
    let org_a = create_org(&router).await;
    let org_b = {
        let (status, body) = send(
            router.clone(),
            req(
                "POST",
                "/api/v1/orgs",
                OWNER_TOK,
                &json!({ "name": "Second Vault Team", "kind": "team" }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["id"].as_str().unwrap().to_owned()
    };
    invite_and_accept(&router, &org_a, MEMBER, MEMBER_TOK).await;
    confirm_with_envelope(&router, &org_a, MEMBER, &B64.encode(vec![1u8; 80])).await;

    let scope_a = format!("org:{org_a}");
    let scope_b = format!("org:{org_b}");

    // Personal device and org-A devices (member + owner) live in distinct vaults.
    let dev_personal = register_device(&router, MEMBER_TOK, None, "member-personal-dev").await;
    let dev_org_a = register_device(&router, MEMBER_TOK, Some(&scope_a), "member-org-a-dev").await;
    let dev_org_a_owner =
        register_device(&router, OWNER_TOK, Some(&scope_a), "owner-org-a-dev").await;
    let dev_org_b = register_device(&router, OWNER_TOK, Some(&scope_b), "owner-org-b-dev").await;

    let personal_op = Uuid::new_v4().to_string();
    let org_a_op1 = Uuid::new_v4().to_string();
    let org_a_op2 = Uuid::new_v4().to_string();
    let org_b_op = Uuid::new_v4().to_string();

    push_op(&router, MEMBER_TOK, None, &personal_op, &dev_personal, b"p").await;
    push_op(
        &router,
        MEMBER_TOK,
        Some(&scope_a),
        &org_a_op1,
        &dev_org_a,
        b"a1",
    )
    .await;
    push_op(
        &router,
        OWNER_TOK,
        Some(&scope_a),
        &org_a_op2,
        &dev_org_a_owner,
        b"a2",
    )
    .await;
    push_op(
        &router,
        OWNER_TOK,
        Some(&scope_b),
        &org_b_op,
        &dev_org_b,
        b"b",
    )
    .await;

    // Personal vault (implicit header and explicit "personal") sees only its op.
    assert_eq!(
        pull_op_ids(&router, MEMBER_TOK, None).await,
        vec![personal_op.clone()]
    );
    assert_eq!(
        pull_op_ids(&router, MEMBER_TOK, Some("personal")).await,
        vec![personal_op]
    );
    assert_eq!(head_seq(&router, MEMBER_TOK, None).await, 1);

    // Both confirmed members of org A see org A's two ops, never personal/org B ops.
    let expected_a = put_op_ids_sorted(vec![org_a_op1, org_a_op2]);
    assert_eq!(
        put_op_ids_sorted(pull_op_ids(&router, MEMBER_TOK, Some(&scope_a)).await),
        expected_a
    );
    assert_eq!(
        put_op_ids_sorted(pull_op_ids(&router, OWNER_TOK, Some(&scope_a)).await),
        expected_a
    );
    // seq is a global monotonic cursor; org A owns seq 2 and 3, so its max(seq) is 3
    // (org B's later write at seq 4 must not push org A's head_seq to 4).
    assert_eq!(head_seq(&router, OWNER_TOK, Some(&scope_a)).await, 3);
    assert_eq!(head_seq(&router, OWNER_TOK, Some(&scope_b)).await, 4);

    // Org B is isolated from org A.
    assert_eq!(
        pull_op_ids(&router, OWNER_TOK, Some(&scope_b)).await,
        vec![org_b_op]
    );

    // Device registry is scoped to the selected vault too.
    let (status, body) = send(
        router.clone(),
        vreq(
            "GET",
            "/api/v1/sync/devices",
            MEMBER_TOK,
            Some(&scope_a),
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let org_devices = body["devices"].as_array().unwrap();
    assert_eq!(org_devices.len(), 2, "{body}");
    assert!(org_devices
        .iter()
        .all(|d| d["id"] != dev_personal.to_string()));

    // Non-member cannot pull/push/read status in org A's vault.
    for (method, uri, body_str) in [
        ("GET", "/api/v1/sync/oplog", ""),
        ("GET", "/api/v1/sync/status", ""),
        ("GET", "/api/v1/sync/devices", ""),
        ("POST", "/api/v1/sync/oplog", r#"{"ops":[]}"#),
    ] {
        let (status, _) = send(
            router.clone(),
            vreq(method, uri, OUTSIDER_TOK, Some(&scope_a), body_str),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {uri}");
    }

    // Revoked member loses org vault access (404, same as non-member).
    let (status, _) = send(
        router.clone(),
        req(
            "DELETE",
            &format!("/api/v1/orgs/{org_a}/members/{MEMBER}"),
            OWNER_TOK,
            &json!({}),
        ),
    )
    .await;
    assert!(
        status == StatusCode::NO_CONTENT || status == StatusCode::OK,
        "{status}"
    );
    let (status, _) = send(
        router.clone(),
        vreq("GET", "/api/v1/sync/oplog", MEMBER_TOK, Some(&scope_a), ""),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn x_persona_vault_rejects_static_unconfirmed_suspended_and_malformed_selectors() {
    let (router, state, _dir) = local_fixture().await;
    let org_id = create_org(&router).await;
    let scope = format!("org:{org_id}");
    invite_and_accept(&router, &org_id, PENDING, PENDING_TOK).await;
    invite_and_accept(&router, &org_id, MEMBER, MEMBER_TOK).await;
    confirm_with_envelope(&router, &org_id, MEMBER, &B64.encode(vec![2u8; 80])).await;

    // Static token is not account-bound -> 403 when selecting an org vault; legacy still works.
    let (status, _) = send(
        router.clone(),
        vreq("GET", "/api/v1/sync/status", STATIC_TOK, Some(&scope), ""),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(head_seq(&router, STATIC_TOK, None).await, 0);

    // Unenrolled SRP token has no owning account -> 403 for org vault.
    let unenrolled_srp = state
        .srp
        .as_ref()
        .expect("srp enabled in test state")
        .issue_token("unenrolled-srp-dev");
    let (status, _) = send(
        router.clone(),
        vreq(
            "GET",
            "/api/v1/sync/status",
            &unenrolled_srp,
            Some(&scope),
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Enrolled SRP device token resolves its owning account and can select org vault.
    sqlx::query(
        "INSERT INTO account_devices (id, account_id, device_id, device_name, public_key, status) \
         VALUES (?, ?, ?, ?, ?, 'authorized')",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(MEMBER)
    .bind(Uuid::new_v4().to_string())
    .bind("member-srp-dev")
    .bind(vec![7u8; 32])
    .execute(state.db.pool())
    .await
    .unwrap();
    let member_srp = state.srp.as_ref().unwrap().issue_token("member-srp-dev");
    assert_eq!(
        head_seq(&router, &member_srp, Some(&scope)).await,
        head_seq(&router, MEMBER_TOK, Some(&scope)).await
    );

    // Accepted-but-unconfirmed member gets 403 on org vault and on key-envelope.
    let (status, _) = send(
        router.clone(),
        vreq("GET", "/api/v1/sync/status", PENDING_TOK, Some(&scope), ""),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/key-envelope"),
            PENDING_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Unknown org -> 404.
    let (status, _) = send(
        router.clone(),
        vreq(
            "GET",
            "/api/v1/sync/status",
            MEMBER_TOK,
            Some(&format!("org:{}", Uuid::new_v4())),
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Malformed selector values -> 400.
    for bad in ["org:", "org:   ", "team:abc", "ORG:"] {
        let (status, _) = send(
            router.clone(),
            vreq("GET", "/api/v1/sync/status", MEMBER_TOK, Some(bad), ""),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "header value {bad:?}");
    }

    // Non-UTF8 header bytes -> 400 (not panic, not ignored).
    let mut non_utf8 = vreq("GET", "/api/v1/sync/status", MEMBER_TOK, None, "");
    non_utf8
        .headers_mut()
        .insert("x-persona-vault", HeaderValue::from_bytes(&[0xff]).unwrap());
    let (status, _) = send(router.clone(), non_utf8).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Suspended org -> 403 for both sync scope and envelope fetch.
    sqlx::query("UPDATE organizations SET status = 'suspended' WHERE id = ?")
        .bind(&org_id)
        .execute(state.db.pool())
        .await
        .unwrap();
    let (status, _) = send(
        router.clone(),
        vreq("GET", "/api/v1/sync/status", MEMBER_TOK, Some(&scope), ""),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/key-envelope"),
            MEMBER_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn org_backups_are_isolated_from_personal_legacy_and_other_orgs() {
    let (router, _state, _dir) = local_fixture().await;
    let org_a = create_org(&router).await;
    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            "/api/v1/orgs",
            OWNER_TOK,
            &json!({ "name": "Backup Org B", "kind": "team" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let org_b = body["id"].as_str().unwrap().to_owned();

    invite_and_accept(&router, &org_a, MEMBER, MEMBER_TOK).await;
    confirm_with_envelope(&router, &org_a, MEMBER, &B64.encode(vec![3u8; 80])).await;

    let scope_a = Some(format!("org:{org_a}"));
    let scope_b = Some(format!("org:{org_b}"));

    // Upload an org-A backup and a personal backup under the same account token.
    let mut org_up = request(
        "POST",
        "/api/v1/backups",
        Some(&format!("Bearer {MEMBER_TOK}")),
        Some("application/octet-stream"),
        "org-a-ciphertext",
    );
    org_up = with_vault(org_up, scope_a.as_deref());
    let (status, uploaded) = send(router.clone(), org_up).await;
    assert_eq!(status, StatusCode::CREATED, "{uploaded}");
    let org_backup_id = uploaded["id"].as_str().unwrap().to_owned();

    let (status, personal_up) = send(
        router.clone(),
        request(
            "POST",
            "/api/v1/backups",
            Some(&format!("Bearer {MEMBER_TOK}")),
            Some("application/octet-stream"),
            "personal-ciphertext",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{personal_up}");
    let personal_id = personal_up["id"].as_str().unwrap().to_owned();

    // Fellow org-A member (owner) lists and downloads the org-A backup.
    let (status, page) = send(
        router.clone(),
        with_vault(
            get_backups("/api/v1/backups", OWNER_TOK),
            scope_a.as_deref(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["backups"].as_array().unwrap().len(), 1);
    assert_eq!(page["backups"][0]["id"], org_backup_id);

    let (status, _, bytes) = send_binary(
        router.clone(),
        with_vault(
            get_backup_download(&org_backup_id, OWNER_TOK),
            scope_a.as_deref(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, b"org-a-ciphertext".to_vec());

    // Personal list contains only the personal backup; org-A id is invisible there.
    let (status, page) = send(router.clone(), get_backups("/api/v1/backups", MEMBER_TOK)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["backups"].as_array().unwrap().len(), 1);
    assert_eq!(page["backups"][0]["id"], personal_id);
    let (status, _, _) = send_binary(
        router.clone(),
        get_backup_download(&org_backup_id, MEMBER_TOK),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Org B and legacy static token cannot see or download org A's backup.
    for token in [OWNER_TOK, STATIC_TOK] {
        let scope = if token == OWNER_TOK {
            scope_b.as_deref()
        } else {
            None
        };
        let (status, page) = send(
            router.clone(),
            with_vault(get_backups("/api/v1/backups", token), scope),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(page["backups"].as_array().unwrap().len(), 0);
        let (status, _, _) = send_binary(
            router.clone(),
            with_vault(get_backup_download(&org_backup_id, token), scope),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    // Non-member of org A cannot upload into org A's vault (404).
    let (status, _) = send(
        router.clone(),
        with_vault(
            request(
                "POST",
                "/api/v1/backups",
                Some(&format!("Bearer {OUTSIDER_TOK}")),
                Some("application/octet-stream"),
                "evil",
            ),
            scope_a.as_deref(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Delete inside org A scope cleans it up.
    let (status, _) = send(
        router.clone(),
        with_vault(delete_backup(&org_backup_id, OWNER_TOK), scope_a.as_deref()),
    )
    .await;
    assert!(
        status == StatusCode::NO_CONTENT || status == StatusCode::OK,
        "{status}"
    );
}
