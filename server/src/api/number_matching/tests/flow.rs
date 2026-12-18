use super::*;

/// The full dual-device E2E: desktop shows a number, the phone receives
/// the E2EE push, opens it with the shared group key, types the number
/// back, and the desktop independently verifies the signed decision.
#[tokio::test]
async fn dual_device_e2e_correct_digit_approves() {
    let (router, _state) = setup().await;
    assert_eq!(
        enroll(
            &router,
            "tok-desktop",
            &nm::verify_key_base64(&desktop_key())
        )
        .await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        enroll(&router, "tok-phone", &nm::verify_key_base64(&phone_key())).await,
        StatusCode::NO_CONTENT
    );

    let number = nm::generate_challenge(3).unwrap();
    let ctx = context("export_credentials");
    let (status, created) = create_challenge(
        &router,
        "tok-desktop",
        "tx-e2e",
        "phone",
        Some(&number),
        &ctx,
        3,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["txid"], "tx-e2e");

    // The phone pulls its inbox and opens the sealed push with the
    // shared group key — the number and context arrive intact (E2EE).
    let (status, inbox) = get_json(&router, "tok-phone", "/api/v1/nm/challenges/inbox").await;
    assert_eq!(status, StatusCode::OK);
    let items = inbox["challenges"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["txid"], "tx-e2e");
    let sealed = B64
        .decode(items[0]["sealed_challenge"].as_str().unwrap())
        .unwrap();
    let opened = nm::open_challenge(&GROUP_KEY, &sealed).unwrap();
    assert_eq!(opened.number, number);
    assert_eq!(opened.context, ctx);

    // The user types the shown number; the phone signs and submits.
    let (status, answered) = respond(
        &router,
        "tok-phone",
        "tx-e2e",
        &phone_key(),
        &number,
        nm::NmDecision::Approve,
        false,
        &ctx,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answered}");
    assert_eq!(answered["status"], "approved");

    // The desktop polls the decision and independently verifies the
    // signature with the phone's group-key-derived verify key.
    let (status, status_json) =
        get_json(&router, "tok-desktop", "/api/v1/nm/challenges/tx-e2e").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(status_json["status"], "approved");
    let response = &status_json["response"];
    let envelope = nm::NmResponseEnvelope {
        payload: response["payload"].as_str().unwrap().into(),
        signature: response["signature"].as_str().unwrap().into(),
    };
    let payload = nm::verify_response(&phone_key().verifying_key(), &envelope).unwrap();
    assert_eq!(payload.decision, nm::NmDecision::Approve);
    assert_eq!(payload.number, number);
}

#[tokio::test]
async fn expired_challenge_is_invalidated() {
    let (router, state) = setup().await;
    enroll(
        &router,
        "tok-desktop",
        &nm::verify_key_base64(&desktop_key()),
    )
    .await;
    enroll(&router, "tok-phone", &nm::verify_key_base64(&phone_key())).await;
    let ctx = context("device_pairing");
    let (status, _) = create_challenge(
        &router,
        "tok-desktop",
        "tx-ttl",
        "phone",
        Some("777"),
        &ctx,
        3,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Fast-forward past the TTL (white-box: rewrite the deadline).
    sqlx::query("UPDATE nm_challenges SET expires_at = '2026-01-01T00:00:00+00:00'")
        .execute(state.db.pool())
        .await
        .unwrap();

    // Inbox sweep hides it.
    let (_, inbox) = get_json(&router, "tok-phone", "/api/v1/nm/challenges/inbox").await;
    assert_eq!(inbox["challenges"].as_array().unwrap().len(), 0);
    // A late response cannot flip it.
    let (status, body) = respond(
        &router,
        "tok-phone",
        "tx-ttl",
        &phone_key(),
        "777",
        nm::NmDecision::Approve,
        false,
        &ctx,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("expired"));
}

#[tokio::test]
async fn replayed_response_is_rejected() {
    let (router, _state) = setup().await;
    enroll(
        &router,
        "tok-desktop",
        &nm::verify_key_base64(&desktop_key()),
    )
    .await;
    enroll(&router, "tok-phone", &nm::verify_key_base64(&phone_key())).await;
    let ctx = context("export_credentials");
    create_challenge(
        &router,
        "tok-desktop",
        "tx-replay",
        "phone",
        Some("555"),
        &ctx,
        3,
    )
    .await;
    let (status, _) = respond(
        &router,
        "tok-phone",
        "tx-replay",
        &phone_key(),
        "555",
        nm::NmDecision::Approve,
        false,
        &ctx,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // Byte-identical second submission: one-time use blocks it.
    let (status, body) = respond(
        &router,
        "tok-phone",
        "tx-replay",
        &phone_key(),
        "555",
        nm::NmDecision::Approve,
        false,
        &ctx,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("replay rejected"));
}

#[tokio::test]
async fn same_device_downgrade_skips_the_number() {
    let (router, _state) = setup().await;
    enroll(
        &router,
        "tok-desktop",
        &nm::verify_key_base64(&desktop_key()),
    )
    .await;
    let ctx = context("unlock_vault");

    // Same-device create with a number hash is rejected.
    let (status, _) = create_challenge(
        &router,
        "tok-desktop",
        "tx-same",
        "desktop",
        Some("123"),
        &ctx,
        3,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Plain Approve/Deny (no number) flows through and is approved.
    let (status, body) =
        create_challenge(&router, "tok-desktop", "tx-same", "desktop", None, &ctx, 0).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = respond(
        &router,
        "tok-desktop",
        "tx-same",
        &desktop_key(),
        "",
        nm::NmDecision::Approve,
        true,
        &ctx,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "approved");
}

#[tokio::test]
async fn duplicate_txid_conflicts() {
    let (router, _state) = setup().await;
    enroll(&router, "tok-phone", &nm::verify_key_base64(&phone_key())).await;
    let ctx = context("export_credentials");
    let (status, _) = create_challenge(
        &router,
        "tok-desktop",
        "tx-dup",
        "phone",
        Some("111"),
        &ctx,
        3,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = create_challenge(
        &router,
        "tok-desktop",
        "tx-dup",
        "phone",
        Some("111"),
        &ctx,
        3,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
}
