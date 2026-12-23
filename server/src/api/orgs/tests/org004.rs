//! ORG-004 integration tests: assisted password-reset escrow (DR-6) and
//! org attachments with the recycle bin (DR-11).

use super::*;
use crate::test_support::request;

/// PUT the allow_org_password_reset policy (owner-driven).
async fn enable_reset_policy(router: &axum::Router, org_id: &str) {
    let (status, body) = send(
        router.clone(),
        req(
            "PUT",
            &format!("/api/v1/orgs/{org_id}/policies/allow_org_password_reset"),
            OWNER_TOK,
            &json!({ "value": true }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
}

#[tokio::test]
async fn reset_escrow_flow_is_policy_gated_and_one_shot() {
    let (router, _state) = fixture().await;
    let org_id = create_org(&router).await;
    enroll(&router, &org_id, INVITEE, INVITEE_TOK).await;
    let escrow_uri = format!("/api/v1/orgs/{org_id}/members/reset-password-key");

    // Policy off → escrow refused.
    let (status, body) = send(
        router.clone(),
        req(
            "PUT",
            &escrow_uri,
            INVITEE_TOK,
            &json!({ "reset_password_key": B64.encode(b"recovery-key-sealed") }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

    enable_reset_policy(&router, &org_id).await;
    let (status, body) = send(
        router.clone(),
        req(
            "PUT",
            &escrow_uri,
            INVITEE_TOK,
            &json!({ "reset_password_key": B64.encode(b"recovery-key-sealed") }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    // The owner performs the reset: the escrow is returned once.
    let reset_uri = format!("/api/v1/orgs/{org_id}/members/{INVITEE}/reset-password");
    let (status, body) = send(
        router.clone(),
        req("POST", &reset_uri, OWNER_TOK, &json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["reset_password_key"],
        json!(B64.encode(b"recovery-key-sealed"))
    );
    // Second reset: the escrow was consumed.
    let (status, _b) = send(
        router.clone(),
        req("POST", &reset_uri, OWNER_TOK, &json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // A regular member cannot perform resets.
    let (status, _b) = send(
        router.clone(),
        req("POST", &reset_uri, INVITEE_TOK, &json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The whole flow is audited.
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
    assert_eq!(status, StatusCode::OK);
    let types: Vec<&str> = body["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["event_type"].as_str().unwrap())
        .collect();
    assert!(types.contains(&"reset_password_escrowed"));
    assert!(types.contains(&"password_reset_performed"));
}

#[tokio::test]
async fn withdraw_escrow_clears_the_key() {
    let (router, _state) = fixture().await;
    let org_id = create_org(&router).await;
    enroll(&router, &org_id, INVITEE, INVITEE_TOK).await;
    enable_reset_policy(&router, &org_id).await;
    let escrow_uri = format!("/api/v1/orgs/{org_id}/members/reset-password-key");
    send(
        router.clone(),
        req(
            "PUT",
            &escrow_uri,
            INVITEE_TOK,
            &json!({ "reset_password_key": B64.encode(b"k") }),
        ),
    )
    .await;
    let (status, _b) = send(
        router.clone(),
        request(
            "DELETE",
            &escrow_uri,
            Some(&format!("Bearer {INVITEE_TOK}")),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    // Nothing left to reset with.
    let (status, _b) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/members/{INVITEE}/reset-password"),
            OWNER_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

/// Attachment fixture: the org surface plus a tempdir for file storage.
async fn attachment_fixture() -> (axum::Router, crate::AppState, tempfile::TempDir) {
    let (_router, state) = fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let mut state = state;
    state.backup_dir = dir.path().to_path_buf();
    (crate::build_router(state.clone()), state, dir)
}

async fn upload(
    router: &axum::Router,
    org_id: &str,
    token: &str,
    file_name: &str,
    bytes: &[u8],
) -> (StatusCode, serde_json::Value) {
    send(
        router.clone(),
        request(
            "POST",
            &format!("/api/v1/orgs/{org_id}/attachments?file_name={file_name}"),
            Some(&format!("Bearer {token}")),
            Some("application/octet-stream"),
            std::str::from_utf8(bytes).unwrap(),
        ),
    )
    .await
}

#[tokio::test]
async fn attachments_upload_download_trash_restore_purge() {
    let (router, state, dir) = attachment_fixture().await;
    let org_id = create_org(&router).await;
    enroll(&router, &org_id, INVITEE, INVITEE_TOK).await;

    // Upload (owner) and download (confirmed member) round-trip.
    let (status, body) = upload(
        &router,
        &org_id,
        OWNER_TOK,
        "sealed-name",
        b"ciphertext-bytes",
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let att = body["id"].as_str().unwrap().to_owned();
    assert_eq!(body["size_bytes"], 16);
    assert!(dir
        .path()
        .join("org-attachments")
        .join(&org_id)
        .join(&att)
        .exists());

    let (status, _headers, bytes) = crate::test_support::send_binary(
        router.clone(),
        request(
            "GET",
            &format!("/api/v1/orgs/{org_id}/attachments/{att}/download"),
            Some(&format!("Bearer {INVITEE_TOK}")),
            None,
            "",
        )
        .map(axum::body::Body::from),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, b"ciphertext-bytes");

    // List shows one live attachment; quota accounting includes it.
    let (status, body) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/attachments"),
            INVITEE_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["attachments"].as_array().unwrap().len(), 1);

    // A tight quota refuses the next upload.
    sqlx::query("UPDATE organizations SET storage_quota_bytes = 20 WHERE id = ?")
        .bind(&org_id)
        .execute(state.db.pool())
        .await
        .unwrap();
    let (status, _b) = upload(&router, &org_id, OWNER_TOK, "second", b"more-than-quota").await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Trash: the uploader soft-deletes; the bin lists it (admin), live list
    // is empty, downloads 404 — and the quota still counts it (above).
    let (status, _b) = send(
        router.clone(),
        request(
            "DELETE",
            &format!("/api/v1/orgs/{org_id}/attachments/{att}"),
            Some(&format!("Bearer {OWNER_TOK}")),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_s, body) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/attachments"),
            OWNER_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(body["attachments"].as_array().unwrap().len(), 0);
    let (_s, body) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/attachments?trash=true"),
            OWNER_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(body["attachments"].as_array().unwrap().len(), 1);
    // Trashed files still hold quota: 16 used of 20 leaves 4, so 10 fails.
    let (status, _b) = upload(&router, &org_id, OWNER_TOK, "third", b"0123456789").await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Restore brings it back.
    let (status, _b) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/attachments/{att}/restore"),
            OWNER_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_s, body) = send(
        router.clone(),
        req(
            "GET",
            &format!("/api/v1/orgs/{org_id}/attachments"),
            OWNER_TOK,
            &json!(null),
        ),
    )
    .await;
    assert_eq!(body["attachments"].as_array().unwrap().len(), 1);

    // Purge (owner/admin) frees the quota for good.
    let (status, _b) = send(
        router.clone(),
        request(
            "DELETE",
            &format!("/api/v1/orgs/{org_id}/attachments/{att}/purge"),
            Some(&format!("Bearer {OWNER_TOK}")),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(!dir
        .path()
        .join("org-attachments")
        .join(&org_id)
        .join(&att)
        .exists());
    let (status, body) = upload(&router, &org_id, OWNER_TOK, "after-purge", b"0123456789").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn attachments_require_confirmed_membership_and_moderation_rights() {
    let (router, _state, _dir) = attachment_fixture().await;
    let org_id = create_org(&router).await;
    // Invitee is only invited (not confirmed) at this point.
    assert_eq!(
        invite(&router, &org_id, OWNER_TOK, INVITEE).await,
        StatusCode::CREATED
    );
    let (status, _b) = upload(&router, &org_id, INVITEE_TOK, "x", b"data").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Outsiders get the 404 shape.
    let (status, _b) = upload(&router, &org_id, OUTSIDER_TOK, "x", b"data").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // After accept + confirm the invitee can download; but they cannot purge
    // (owner/admin only) nor trash someone else's file without manage.
    let (status, _b) = send(
        router.clone(),
        req(
            "POST",
            &format!("/api/v1/orgs/{org_id}/members/accept"),
            INVITEE_TOK,
            &json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _b) = send(
        router.clone(),
        req(
            "PUT",
            &format!("/api/v1/orgs/{org_id}/members/{INVITEE}/confirm"),
            OWNER_TOK,
            &json!({ "key_envelope": B64.encode(b"sealed-org-key") }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = upload(&router, &org_id, OWNER_TOK, "owned", b"data").await;
    assert_eq!(status, StatusCode::CREATED);
    let att = body["id"].as_str().unwrap().to_owned();
    let (status, _b) = send(
        router.clone(),
        request(
            "DELETE",
            &format!("/api/v1/orgs/{org_id}/attachments/{att}"),
            Some(&format!("Bearer {INVITEE_TOK}")),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _b) = send(
        router.clone(),
        request(
            "DELETE",
            &format!("/api/v1/orgs/{org_id}/attachments/{att}/purge"),
            Some(&format!("Bearer {INVITEE_TOK}")),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}
