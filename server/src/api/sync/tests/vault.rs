//! MT-002 cross-tenant isolation regression tests (MULTI_TENANT_ORG_DESIGN DR-1).
//!
//! Vaults under test: the legacy bucket (static `PERSONA_SERVER_TOKEN` path), two
//! account personal vaults (account session tokens), and the SRP device-token →
//! owning-account mapping. Every assertion below is a cross-tenant denial or an
//! isolation invariant; the legacy single-tenant surface is covered by the
//! pre-existing modules (devices/oplog/rotate/snapshot/status).

use super::*;
use crate::test_support::{
    get_backup_download, get_backups, post_backup, send_binary, setup_with_backups,
};

const SESSION_A: &str = "vault-sess-a";
const SESSION_B: &str = "vault-sess-b";

/// Inserts an account row + a live session token directly (account registration APIs
/// are exercised elsewhere; here a session is just a vault-scoped identity).
async fn insert_session(state: &crate::AppState, account_id: &str, token: &str) {
    let now = Utc::now().to_rfc3339();
    let future = (Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
    sqlx::query("INSERT INTO accounts (id, username) VALUES (?, ?)")
        .bind(account_id)
        .bind(format!("{account_id}@example.com"))
        .execute(state.db.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO account_sessions (id, account_id, session_token, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(format!("sid-{account_id}"))
    .bind(account_id)
    .bind(token)
    .bind(&future)
    .bind(&now)
    .execute(state.db.pool())
    .await
    .unwrap();
}

fn session_req(method: &str, uri: &str, token: &str, body: &str) -> axum::http::Request<String> {
    request(
        method,
        uri,
        Some(&format!("Bearer {token}")),
        Some("application/json"),
        body,
    )
}

async fn push_op(router: &axum::Router, token: &str, op_id: &str, item_id: &str, device: &Uuid) {
    let (status, body) = send(
        router.clone(),
        session_req(
            "POST",
            "/api/v1/sync/oplog",
            token,
            &json!({ "ops": [put_op_json(op_id, item_id, 1, device, b"vault-payload")] })
                .to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["accepted"], 1, "{body}");
}

async fn pull_op_ids(router: &axum::Router, token: &str) -> Vec<String> {
    let (status, body) = send(
        router.clone(),
        session_req("GET", "/api/v1/sync/oplog", token, ""),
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

async fn head_seq(router: &axum::Router, token: &str) -> i64 {
    let (status, body) = send(
        router.clone(),
        session_req("GET", "/api/v1/sync/status", token, ""),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["head_seq"].as_i64().unwrap()
}

#[tokio::test]
async fn oplog_push_pull_and_status_are_isolated_per_vault() {
    let (router, state) = setup(Some(TOKEN)).await;
    insert_session(&state, "acct-a", SESSION_A).await;
    insert_session(&state, "acct-b", SESSION_B).await;

    let legacy_dev = register_device(&router, "legacy-dev").await;
    let dev_a = register_device_with_token(&router, "a-dev", SESSION_A).await;

    let legacy_op = Uuid::new_v4().to_string();
    let a_op = Uuid::new_v4().to_string();
    push_op(
        &router,
        TOKEN,
        &legacy_op,
        &Uuid::new_v4().to_string(),
        &legacy_dev,
    )
    .await;
    push_op(
        &router,
        SESSION_A,
        &a_op,
        &Uuid::new_v4().to_string(),
        &dev_a,
    )
    .await;

    // Each vault sees exactly its own ops — cross-tenant reads are empty, and the
    // legacy bucket does not leak into account vaults either.
    assert_eq!(pull_op_ids(&router, TOKEN).await, vec![legacy_op.clone()]);
    assert_eq!(pull_op_ids(&router, SESSION_A).await, vec![a_op.clone()]);
    assert!(pull_op_ids(&router, SESSION_B).await.is_empty());

    // Cursor isolation: the head water level is computed strictly per vault.
    assert_eq!(head_seq(&router, TOKEN).await, 1);
    assert_eq!(head_seq(&router, SESSION_A).await, 2);
    assert_eq!(head_seq(&router, SESSION_B).await, 0);
}

#[tokio::test]
async fn same_device_name_and_op_id_coexist_across_vaults() {
    let (router, state) = setup(Some(TOKEN)).await;
    insert_session(&state, "acct-a", SESSION_A).await;

    // DR-1 acceptance: two vaults may use the same device name ...
    let legacy_dev = register_device(&router, "shared-name").await;
    let a_dev = register_device_with_token(&router, "shared-name", SESSION_A).await;
    assert_ne!(legacy_dev, a_dev);

    // ... and the same op_id (the dedup key is (vault_type, vault_id, op_id)).
    let shared_op = Uuid::new_v4().to_string();
    let item = Uuid::new_v4().to_string();
    push_op(&router, TOKEN, &shared_op, &item, &legacy_dev).await;
    push_op(&router, SESSION_A, &shared_op, &item, &a_dev).await;

    assert_eq!(
        pull_op_ids(&router, TOKEN).await.len(),
        1,
        "legacy vault holds its own copy"
    );
    assert_eq!(
        pull_op_ids(&router, SESSION_A).await.len(),
        1,
        "account vault holds its own copy"
    );

    // The device list is per vault as well.
    let (status, body) = send(
        router.clone(),
        session_req("GET", "/api/v1/sync/devices", SESSION_A, ""),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let names: Vec<&str> = body["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["device_name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["shared-name"]);
}

#[tokio::test]
async fn snapshots_are_stored_per_vault() {
    let (router, state) = setup(Some(TOKEN)).await;
    insert_session(&state, "acct-a", SESSION_A).await;
    insert_session(&state, "acct-b", SESSION_B).await;
    let dev_a = register_device_with_token(&router, "a-dev", SESSION_A).await;
    let legacy_dev = register_device(&router, "legacy-dev").await;

    // A stores a snapshot at seq 5; the legacy vault's lower water level (2) must not
    // trip A's monotonic gate, and the other vaults must not see A's snapshot.
    let (status, body) = send(
        router.clone(),
        session_req(
            "PUT",
            "/api/v1/sync/snapshot",
            SESSION_A,
            &put_snapshot_json(5, &dev_a, &b64(b"snap-a")).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = send(
        router.clone(),
        session_req(
            "PUT",
            "/api/v1/sync/snapshot",
            TOKEN,
            &put_snapshot_json(2, &legacy_dev, &b64(b"snap-legacy")).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    for token in [SESSION_B] {
        let (status, _) = send(
            router.clone(),
            session_req("GET", "/api/v1/sync/snapshot", token, ""),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    let (status, body) = send(
        router.clone(),
        session_req("GET", "/api/v1/sync/snapshot", SESSION_A, ""),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["seq"], 5);
    let (status, body) = send(
        router.clone(),
        session_req("GET", "/api/v1/sync/snapshot", TOKEN, ""),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["seq"], 2);
}

#[tokio::test]
async fn group_keys_and_rotation_epoch_are_per_vault() {
    let (router, state) = setup(Some(TOKEN)).await;
    insert_session(&state, "acct-a", SESSION_A).await;
    let legacy_dev = register_device(&router, "legacy-dev").await;
    let dev_a = register_device_with_token(&router, "a-dev", SESSION_A).await;

    // Envelope upload is scoped: A's vault cannot attach an envelope to the legacy
    // device (the enrollment check is per vault).
    let (status, _) = send(
        router.clone(),
        session_req(
            "PUT",
            "/api/v1/sync/group-keys",
            SESSION_A,
            &json!({ "device_id": legacy_dev.to_string(), "envelope": b64(&[3u8; 80]) })
                .to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    for (token, dev) in [(TOKEN, legacy_dev), (SESSION_A, dev_a)] {
        let (status, _) = send(
            router.clone(),
            session_req(
                "PUT",
                "/api/v1/sync/group-keys",
                token,
                &json!({ "device_id": dev.to_string(), "envelope": b64(&[3u8; 80]) }).to_string(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }
    let group_key_count = |body: &Value| body["keys"].as_array().unwrap().len();
    let (_, legacy_keys) = send(
        router.clone(),
        session_req("GET", "/api/v1/sync/group-keys", TOKEN, ""),
    )
    .await;
    let (_, a_keys) = send(
        router.clone(),
        session_req("GET", "/api/v1/sync/group-keys", SESSION_A, ""),
    )
    .await;
    assert_eq!(group_key_count(&legacy_keys), 1);
    assert_eq!(group_key_count(&a_keys), 1);

    // The rotation epoch is per vault: rotating the legacy group leaves A at 0.
    let (status, body) = send(
        router.clone(),
        session_req(
            "POST",
            "/api/v1/sync/group-key/rotate-begin",
            TOKEN,
            &json!({ "if_epoch": 0 }).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["epoch"], 1);

    let (_, a_keys) = send(
        router.clone(),
        session_req("GET", "/api/v1/sync/group-keys", SESSION_A, ""),
    )
    .await;
    assert_eq!(a_keys["epoch"], 0);
    // A's first rotation still starts from its own 0.
    let (status, body) = send(
        router.clone(),
        session_req(
            "POST",
            "/api/v1/sync/group-key/rotate-begin",
            SESSION_A,
            &json!({ "if_epoch": 0 }).to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["epoch"], 1);
}

#[tokio::test]
async fn backups_are_isolated_per_vault() {
    let (router, state, _dir) = setup_with_backups("legacy:legacy-tok", 0, 1024).await;
    insert_session(&state, "acct-a", SESSION_A).await;
    insert_session(&state, "acct-b", SESSION_B).await;

    let (status, uploaded) = send(router.clone(), post_backup("a-secret-backup", SESSION_A)).await;
    assert_eq!(status, StatusCode::CREATED, "{uploaded}");
    let id = uploaded["id"].as_str().unwrap();

    // Other vaults cannot list, download, or delete A's backup (uniform 404/empty —
    // no existence leak).
    for token in [SESSION_B, "legacy-tok"] {
        let (status, page) = send(router.clone(), get_backups("/api/v1/backups", token)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(page["backups"].as_array().unwrap().len(), 0, "{token}");

        let (status, _, _) = send_binary(
            router.clone(),
            crate::test_support::get_backup_download(id, token),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{token}");

        let (status, _) = send(
            router.clone(),
            crate::test_support::delete_backup(id, token),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{token}");
    }

    // The owning vault sees and downloads it.
    let (status, page) = send(router.clone(), get_backups("/api/v1/backups", SESSION_A)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["backups"].as_array().unwrap().len(), 1);
    let (status, _, bytes) = send_binary(router.clone(), get_backup_download(id, SESSION_A)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, b"a-secret-backup".to_vec());
}

#[tokio::test]
async fn srp_device_token_follows_the_devices_account_vault() {
    let (router, state) = setup(Some(TOKEN)).await;
    insert_session(&state, "acct-a", SESSION_A).await;

    // Enroll a sync device under account A (authorized), keyed by device name — the
    // SRP token for that name must resolve into A's personal vault.
    let dev_a = register_device_with_token(&router, "a-enrolled", SESSION_A).await;
    sqlx::query(
        "INSERT INTO account_devices (id, account_id, device_id, device_name, public_key, status)
         VALUES (?, ?, ?, ?, ?, 'authorized')",
    )
    .bind(Uuid::new_v4().to_string())
    .bind("acct-a")
    .bind(dev_a.to_string())
    .bind("a-enrolled")
    .bind(vec![7u8; 32])
    .execute(state.db.pool())
    .await
    .unwrap();
    let srp_token = state
        .srp
        .as_ref()
        .expect("test state has SRP enabled")
        .issue_token("a-enrolled");

    // The SRP token now reads/writes A's vault, not the legacy bucket.
    let op_id = Uuid::new_v4().to_string();
    push_op(
        &router,
        &srp_token,
        &op_id,
        &Uuid::new_v4().to_string(),
        &dev_a,
    )
    .await;
    assert_eq!(pull_op_ids(&router, &srp_token).await, vec![op_id.clone()]);
    assert_eq!(pull_op_ids(&router, SESSION_A).await, vec![op_id]);
    assert!(pull_op_ids(&router, TOKEN).await.is_empty());

    // An unenrolled SRP device stays in the legacy bucket.
    let legacy_srp = state.srp.as_ref().unwrap().issue_token("never-enrolled");
    assert!(pull_op_ids(&router, &legacy_srp).await.is_empty());
}
