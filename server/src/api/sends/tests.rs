//! MT-COLLAB-001 (DR-7) integration tests: authed CRUD + cross-account
//! isolation, the anonymous/password access gates, the uniform refusal shape,
//! the `#fragment` zero-knowledge contract, the cleanup task and the
//! no-plaintext/no-send_key guarantee.

use super::*;
use crate::api::sends::{cleanup_expired_sends, send_blob_path, SEND_DENIED_MESSAGE};
use crate::state::{self, AppState};
use crate::test_support::{request, send, setup};
use axum::http::StatusCode;
use chrono::Utc;
use serde_json::json;

const OWNER: &str = "send-owner";
const OWNER_TOK: &str = "send-sess-owner";
const OTHER: &str = "send-other";
const OTHER_TOK: &str = "send-sess-other";

/// A deterministic "plaintext" that must never surface: the server only ever
/// sees its encrypted form (and must not echo the plaintext back).
const SECRET_PLAINTEXT: &str = "TOP-SECRET-PLAINTEXT-8f3a1c";
/// A deterministic "send_key" that must never reach a stored row or response.
const SECRET_SEND_KEY: &str = "sendkey-fragment-only-9b2d4e7c";

/// The client-encrypted form of [`SECRET_PLAINTEXT`] (base64, as it rides the
/// wire). A server that leaked the plaintext would stand out against this.
fn ciphertext_of(plaintext: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(format!("sealed:{plaintext}").as_bytes())
}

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

/// The sends surface plus a tempdir for blob storage.
async fn fixture() -> (axum::Router, AppState, tempfile::TempDir) {
    let (_router, state) = setup(Some("sends-static")).await;
    let dir = tempfile::tempdir().unwrap();
    let state = state.with_backup_settings(dir.path().to_path_buf(), 0);
    insert_account_session(&state, OWNER, OWNER_TOK).await;
    insert_account_session(&state, OTHER, OTHER_TOK).await;
    (crate::build_router(state.clone()), state, dir)
}

fn req(
    method: &str,
    uri: &str,
    token: &str,
    body: &serde_json::Value,
) -> axum::http::Request<String> {
    request(
        method,
        uri,
        Some(&format!("Bearer {token}")),
        Some("application/json"),
        &body.to_string(),
    )
}

/// Create a text Send and return its id.
async fn create_text_send(
    router: &axum::Router,
    token: &str,
    ciphertext: &str,
    extra: serde_json::Value,
) -> String {
    let mut body = json!({ "send_type": "text", "ciphertext": ciphertext });
    for (key, value) in extra.as_object().unwrap() {
        body[key] = value.clone();
    }
    let (status, response) = send(router.clone(), req("POST", "/api/v1/sends", token, &body)).await;
    assert_eq!(status, StatusCode::CREATED, "{response}");
    response["id"].as_str().unwrap().to_owned()
}

/// `POST /api/v1/sends/access/{id}` with no bearer.
async fn access(
    router: &axum::Router,
    id: &str,
    password: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let body = match password {
        Some(password) => json!({ "password": password }),
        None => json!({}),
    };
    send(
        router.clone(),
        request(
            "POST",
            &format!("/api/v1/sends/access/{id}"),
            None,
            Some("application/json"),
            &body.to_string(),
        ),
    )
    .await
}

// ---------- authed CRUD ----------

#[tokio::test]
async fn create_text_send_returns_ciphertext_only() {
    let (router, _state, _dir) = fixture().await;
    let ciphertext = ciphertext_of(SECRET_PLAINTEXT);
    let id = create_text_send(&router, OWNER_TOK, &ciphertext, json!({})).await;

    let (status, body) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/sends/{id}"),
            OWNER_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["type"], "text");
    assert_eq!(body["ciphertext"], ciphertext);
    assert_eq!(body["has_password"], false);
    assert_eq!(body["disabled"], false);
    assert!(
        body.get("send_key").is_none(),
        "no send_key field may exist"
    );
}

#[tokio::test]
async fn create_file_send_roundtrips_bytes() {
    let (router, _state, dir) = fixture().await;
    let blob = b"opaque-file-ciphertext";
    let (status, body) = send(
        router.clone(),
        request(
            "POST",
            "/api/v1/sends/file?file_name=sealed-name",
            Some(&format!("Bearer {OWNER_TOK}")),
            Some("application/octet-stream"),
            std::str::from_utf8(blob).unwrap(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let file_id = body["id"].as_str().unwrap().to_owned();
    assert!(dir
        .path()
        .join("sends")
        .join(format!("{file_id}.bin"))
        .exists());

    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            "/api/v1/sends",
            OWNER_TOK,
            &json!({ "send_type": "file", "file_id": file_id, "file_name": "sealed-name" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let send_id = body["id"].as_str().unwrap().to_owned();
    assert_eq!(body["type"], "file");
    assert_eq!(body["size_bytes"], blob.len() as i64);
    assert_eq!(body["file_name"], "sealed-name");
    assert!(body["file_path"].as_str().unwrap().ends_with(".bin"));
    assert!(dir
        .path()
        .join("sends")
        .join(body["file_path"].as_str().unwrap())
        .exists());

    // The anonymous delivery returns the ciphertext blob (base64) verbatim.
    let (status, body) = access(&router, &send_id, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(body["ciphertext"].as_str().unwrap())
        .unwrap();
    assert_eq!(raw, blob);
}

#[tokio::test]
async fn list_update_disable_delete() {
    let (router, _state, dir) = fixture().await;
    let id = create_text_send(&router, OWNER_TOK, &ciphertext_of("one"), json!({})).await;

    let (status, body) = send(
        router.clone(),
        req("GET", "/api/v1/sends", OWNER_TOK, &json!(null)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["sends"].as_array().unwrap().len(), 1);

    // PATCH: extend the lifetime and bound the accesses.
    let (status, body) = send(
        router.clone(),
        req(
            "PATCH",
            &format!("/api/v1/sends/{id}"),
            OWNER_TOK,
            &json!({ "max_access_count": 5, "expires_at": "2999-01-01T00:00:00.000Z" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["max_access_count"], 5);
    assert_eq!(body["expires_at"], "2999-01-01T00:00:00.000Z");

    // Disable hides it from the default list and refuses access.
    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/sends/{id}/disable"),
            OWNER_TOK,
            &json!({ "disabled": true }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["disabled"], true);
    let (_status, body) = send(
        router.clone(),
        req("GET", "/api/v1/sends", OWNER_TOK, &json!(null)),
    )
    .await;
    assert_eq!(body["sends"].as_array().unwrap().len(), 0);
    let (status, body) = access(&router, &id, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // Re-enable, then DELETE removes the row.
    send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/sends/{id}/disable"),
            OWNER_TOK,
            &json!({ "disabled": false }),
        ),
    )
    .await;
    let (status, _b) = send(
        router.clone(),
        request(
            "DELETE",
            &format!("/api/v1/sends/{id}"),
            Some(&format!("Bearer {OWNER_TOK}")),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _b) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/sends/{id}"),
            OWNER_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Deleting a file Send also unlinks its blob.
    let (status, body) = send(
        router.clone(),
        request(
            "POST",
            "/api/v1/sends/file?file_name=x",
            Some(&format!("Bearer {OWNER_TOK}")),
            Some("application/octet-stream"),
            "blob",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let file_id = body["id"].as_str().unwrap();
    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            "/api/v1/sends",
            OWNER_TOK,
            &json!({ "send_type": "file", "file_id": file_id, "file_name": "x" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let send_id = body["id"].as_str().unwrap().to_owned();
    // The blob is named by the file id (the server's storage convention), not
    // by the send id.
    let blob_path = dir.path().join("sends").join(format!("{file_id}.bin"));
    assert!(blob_path.exists());
    send(
        router.clone(),
        request(
            "DELETE",
            &format!("/api/v1/sends/{send_id}"),
            Some(&format!("Bearer {OWNER_TOK}")),
            None,
            "",
        ),
    )
    .await;
    assert!(!blob_path.exists(), "the file Send's blob must be unlinked");
}

#[tokio::test]
async fn cross_account_isolation() {
    let (router, _state, _dir) = fixture().await;
    let id = create_text_send(&router, OWNER_TOK, &ciphertext_of("mine"), json!({})).await;

    // Another account cannot read, list, mutate or delete it.
    let (status, body) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/sends/{id}"),
            OTHER_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = send(
        router.clone(),
        req("GET", "/api/v1/sends", OTHER_TOK, &json!(null)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["sends"].as_array().unwrap().len(), 0);
    let (status, _b) = send(
        router.clone(),
        req(
            "PATCH",
            &format!("/api/v1/sends/{id}"),
            OTHER_TOK,
            &json!({ "max_access_count": 1 }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _b) = send(
        router.clone(),
        request(
            "DELETE",
            &format!("/api/v1/sends/{id}"),
            Some(&format!("Bearer {OTHER_TOK}")),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Static tokens carry no account identity.
    let (status, _b) = send(
        router,
        req("GET", "/api/v1/sends", "sends-static", &json!(null)),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

// ---------- anonymous access ----------

#[tokio::test]
async fn anonymous_access_returns_ciphertext_without_a_bearer() {
    let (router, _state, _dir) = fixture().await;
    let ciphertext = ciphertext_of("anonymous-read");
    let id = create_text_send(&router, OWNER_TOK, &ciphertext, json!({})).await;

    let (status, body) = access(&router, &id, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ciphertext"], ciphertext);
    assert_eq!(body["type"], "text");
    assert_eq!(body["access_count"], 1);
    // The anonymous response never names the owner.
    assert!(body.get("account_id").is_none());
    assert!(body.get("created_at").is_none());
}

#[tokio::test]
async fn password_gate_refuses_without_the_password() {
    let (router, _state, _dir) = fixture().await;
    let id = create_text_send(
        &router,
        OWNER_TOK,
        &ciphertext_of("gated"),
        json!({ "password": "correct horse battery staple" }),
    )
    .await;

    let (status, body) = access(&router, &id, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = access(&router, &id, Some("wrong password")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = access(&router, &id, Some("correct horse battery staple")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ciphertext"], ciphertext_of("gated"));
}

/// The core fail-closed property: a wrong password and an expired Send must be
/// indistinguishable (same status, same code, same message).
#[tokio::test]
async fn wrong_password_and_expired_are_indistinguishable() {
    let (router, _state, _dir) = fixture().await;
    let gated = create_text_send(
        &router,
        OWNER_TOK,
        &ciphertext_of("gated"),
        json!({ "password": "the right one" }),
    )
    .await;
    let expired = create_text_send(
        &router,
        OWNER_TOK,
        &ciphertext_of("expired"),
        json!({ "expires_at": "2000-01-01T00:00:00.000Z" }),
    )
    .await;
    let unknown = "00000000-0000-4000-8000-000000000000";

    let (wrong_status, wrong_body) = access(&router, &gated, Some("nope")).await;
    let (expired_status, expired_body) = access(&router, &expired, None).await;
    let (unknown_status, unknown_body) = access(&router, unknown, None).await;

    assert_eq!(wrong_status, StatusCode::NOT_FOUND);
    assert_eq!(expired_status, StatusCode::NOT_FOUND);
    assert_eq!(unknown_status, StatusCode::NOT_FOUND);
    // Byte-for-byte the same error envelope.
    assert_eq!(wrong_body, expired_body);
    assert_eq!(wrong_body, unknown_body);
    assert_eq!(wrong_body["error"]["message"], SEND_DENIED_MESSAGE);
}

#[tokio::test]
async fn every_refusal_gate_shares_one_shape() {
    let (router, state, _dir) = fixture().await;
    // disabled
    let disabled = create_text_send(&router, OWNER_TOK, &ciphertext_of("x"), json!({})).await;
    send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/sends/{disabled}/disable"),
            OWNER_TOK,
            &json!({ "disabled": true }),
        ),
    )
    .await;
    // exhausted (max_access_count = 1, consumed once below)
    let exhausted = create_text_send(
        &router,
        OWNER_TOK,
        &ciphertext_of("y"),
        json!({ "max_access_count": 1 }),
    )
    .await;
    let (status, _b) = access(&router, &exhausted, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = access(&router, &exhausted, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["message"], SEND_DENIED_MESSAGE);

    // deletion_date already passed
    let due = create_text_send(
        &router,
        OWNER_TOK,
        &ciphertext_of("z"),
        json!({ "deletion_date": "2000-01-01T00:00:00.000Z" }),
    )
    .await;
    let (status, _b) = access(&router, &due, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // the disabled one
    let (status, _b) = access(&router, &disabled, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A long denial streak throttles the peer, still with the uniform body.
    for _ in 0..SEND_ACCESS_MAX_DENIALS {
        access(&router, "missing-id", None).await;
    }
    let (status, body) = access(&router, "missing-id", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["message"], SEND_DENIED_MESSAGE);
    // The ledger is real (not just the generic response).
    let denials: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM send_access_throttle WHERE consecutive_denials > 0",
    )
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert!(denials > 0);
}

// ---------- #fragment zero-knowledge contract ----------

#[tokio::test]
async fn send_key_never_reaches_the_server_or_a_stored_row() {
    let (router, state, _dir) = fixture().await;
    // The ciphertext the client uploads is sealed with SECRET_SEND_KEY, but the
    // key itself is never a field of the payload.
    let ciphertext = ciphertext_of(SECRET_PLAINTEXT);
    let id = create_text_send(&router, OWNER_TOK, &ciphertext, json!({})).await;

    // 1. No create payload shape accepts a send_key (deny_unknown_fields).
    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            "/api/v1/sends",
            OWNER_TOK,
            &json!({ "send_type": "text", "ciphertext": ciphertext, "send_key": SECRET_SEND_KEY }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

    // 2. The stored row has no send_key and no plaintext.
    let (stored_id, stored_ciphertext): (String, Option<String>) =
        sqlx::query_as("SELECT id, ciphertext FROM sends WHERE id = ?")
            .bind(&id)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    assert_eq!(stored_id, id);
    assert_eq!(stored_ciphertext.as_deref(), Some(ciphertext.as_str()));
    let leak: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sends WHERE ciphertext LIKE ? OR file_name LIKE ?",
    )
    .bind(format!("%{SECRET_PLAINTEXT}%"))
    .bind(format!("%{SECRET_SEND_KEY}%"))
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(leak, 0);
    // The table has no send_key column at all.
    let columns: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pragma_table_info('sends') WHERE name = 'send_key'",
    )
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(columns, 0);

    // 3. Neither the authed nor the anonymous response serializes the key or
    //    the plaintext.
    let (_, authed) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/sends/{id}"),
            OWNER_TOK,
            &json!(null),
        ),
    )
    .await;
    let (_, anonymous) = access(&router, &id, None).await;
    for body in [authed, anonymous] {
        let text = body.to_string();
        assert!(!text.contains(SECRET_SEND_KEY), "send_key leaked: {text}");
        assert!(!text.contains(SECRET_PLAINTEXT), "plaintext leaked: {text}");
    }
}

// ---------- cleanup task ----------

#[tokio::test]
async fn cleanup_removes_due_sends_and_their_files_idempotently() {
    let (router, state, dir) = fixture().await;
    let past = "2000-01-01T00:00:00.000Z";
    let future = "2999-01-01T00:00:00.000Z";

    // A due file Send (deletion_date in the past), with its blob on disk.
    let (status, body) = send(
        router.clone(),
        request(
            "POST",
            "/api/v1/sends/file?file_name=due",
            Some(&format!("Bearer {OWNER_TOK}")),
            Some("application/octet-stream"),
            "due-blob",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let file_id = body["id"].as_str().unwrap().to_owned();
    let (status, body) = send(
        router.clone(),
        req(
            "POST",
            "/api/v1/sends",
            OWNER_TOK,
            &json!({ "send_type": "file", "file_id": file_id, "deletion_date": past }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let due_id = body["id"].as_str().unwrap().to_owned();
    let due_blob = dir.path().join("sends").join(format!("{file_id}.bin"));
    assert!(due_blob.exists());

    // An untouched Send (both dates in the future).
    let keep = create_text_send(
        &router,
        OWNER_TOK,
        &ciphertext_of("keep"),
        json!({ "deletion_date": future, "expires_at": future }),
    )
    .await;
    assert!(send_blob_path(&state, "nope")
        .to_string_lossy()
        .contains("sends"));

    let removed = cleanup_expired_sends(&state).await.unwrap();
    assert!(removed >= 1);
    assert!(!due_blob.exists(), "the due Send's blob must be unlinked");
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sends WHERE id = ?")
        .bind(&due_id)
        .fetch_one(state.db.pool())
        .await
        .unwrap();
    assert_eq!(left, 0);
    let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sends WHERE id = ?")
        .bind(&keep)
        .fetch_one(state.db.pool())
        .await
        .unwrap();
    assert_eq!(kept, 1, "a Send before its deletion_date must be untouched");

    // Idempotent: a second run removes nothing.
    assert_eq!(cleanup_expired_sends(&state).await.unwrap(), 0);
}

#[tokio::test]
async fn cleanup_falls_back_to_expires_at_when_deletion_date_is_absent() {
    let (router, state, _dir) = fixture().await;
    let id = create_text_send(
        &router,
        OWNER_TOK,
        &ciphertext_of("expire"),
        json!({ "expires_at": "2000-01-01T00:00:00.000Z" }),
    )
    .await;
    let removed = cleanup_expired_sends(&state).await.unwrap();
    assert_eq!(removed, 1);
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sends WHERE id = ?")
        .bind(&id)
        .fetch_one(state.db.pool())
        .await
        .unwrap();
    assert_eq!(left, 0);
}

// ---------- input validation ----------

#[tokio::test]
async fn invalid_payloads_are_rejected() {
    let (router, _state, _dir) = fixture().await;
    for body in [
        json!({ "send_type": "nope" }),
        json!({ "send_type": "text" }),
        json!({ "send_type": "file" }),
        json!({ "send_type": "text", "ciphertext": "" }),
    ] {
        let (status, _b) = send(
            router.clone(),
            req("POST", "/api/v1/sends", OWNER_TOK, &body),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    }
    // An unknown field (a stray send_key) is a hard validation error, never a
    // silent upload.
    let (status, _b) = send(
        router.clone(),
        req(
            "POST",
            "/api/v1/sends",
            OWNER_TOK,
            &json!({ "send_type": "text", "ciphertext": "abc", "send_key": "k" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let _ = state_exists().await;
}

/// Keeps the `Request` import honest for the fixture's raw requests.
async fn state_exists() {
    let _ = state::test_state(Some("sends-static")).await;
}
