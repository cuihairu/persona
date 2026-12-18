use super::*;

#[tokio::test]
async fn wrong_digit_is_refused_and_three_strikes_fail() {
    let (router, _state) = setup().await;
    enroll(
        &router,
        "tok-desktop",
        &nm::verify_key_base64(&desktop_key()),
    )
    .await;
    enroll(&router, "tok-phone", &nm::verify_key_base64(&phone_key())).await;
    let ctx = context("export_credentials");

    // First wrong digit: refused, attempts counted, challenge survives.
    let (status, _) = create_challenge(
        &router,
        "tok-desktop",
        "tx-wrong",
        "phone",
        Some("482"),
        &ctx,
        3,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = respond(
        &router,
        "tok-phone",
        "tx-wrong",
        &phone_key(),
        "999",
        nm::NmDecision::Approve,
        false,
        &ctx,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("attempts left"));
    let (_, status_json) = get_json(&router, "tok-desktop", "/api/v1/nm/challenges/tx-wrong").await;
    assert_eq!(status_json["status"], "pending");
    assert_eq!(status_json["attempts_left"], 2);

    // A correct answer still completes it.
    let (status, body) = respond(
        &router,
        "tok-phone",
        "tx-wrong",
        &phone_key(),
        "482",
        nm::NmDecision::Approve,
        false,
        &ctx,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Three strikes on a fresh challenge invalidate it.
    let (status, _) = create_challenge(
        &router,
        "tok-desktop",
        "tx-failed",
        "phone",
        Some("123"),
        &ctx,
        3,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    for i in 0..3 {
        let (status, body) = respond(
            &router,
            "tok-phone",
            "tx-failed",
            &phone_key(),
            "000",
            nm::NmDecision::Approve,
            false,
            &ctx,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "strike {i}: {body}"
        );
    }
    let (_, status_json) =
        get_json(&router, "tok-desktop", "/api/v1/nm/challenges/tx-failed").await;
    assert_eq!(status_json["status"], "failed");
    // And the fourth submission (even correct) is a replay-style conflict.
    let (status, body) = respond(
        &router,
        "tok-phone",
        "tx-failed",
        &phone_key(),
        "123",
        nm::NmDecision::Approve,
        false,
        &ctx,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
}

#[tokio::test]
async fn challenge_rate_limit_is_four_per_minute_cap_three() {
    let (router, _state) = setup().await;
    enroll(&router, "tok-phone", &nm::verify_key_base64(&phone_key())).await;
    let ctx = context("export_credentials");
    for i in 0..3 {
        let (status, body) = create_challenge(
            &router,
            "tok-desktop",
            &format!("tx-rate-{i}"),
            "phone",
            Some("100"),
            &ctx,
            3,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{i}: {body}");
    }
    let (status, body) = create_challenge(
        &router,
        "tok-desktop",
        "tx-rate-3",
        "phone",
        Some("100"),
        &ctx,
        3,
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("per minute"));
}

#[tokio::test]
async fn consecutive_denials_arm_a_silence_period() {
    let (router, _state) = setup().await;
    enroll(&router, "tok-phone", &nm::verify_key_base64(&phone_key())).await;
    let ctx = context("export_credentials");
    for i in 0..3 {
        let (status, _) = create_challenge(
            &router,
            "tok-desktop",
            &format!("tx-deny-{i}"),
            "phone",
            Some("200"),
            &ctx,
            3,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let (status, _) = respond(
            &router,
            "tok-phone",
            &format!("tx-deny-{i}"),
            &phone_key(),
            "200",
            nm::NmDecision::Deny,
            false,
            &ctx,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    // Silence period now blocks new pushes to the phone even though the
    // per-minute cap was also reached (the throttle check runs first).
    let (status, body) = create_challenge(
        &router,
        "tok-desktop",
        "tx-deny-late",
        "phone",
        Some("200"),
        &ctx,
        3,
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("silence period"));
}

#[tokio::test]
async fn approve_resets_the_consecutive_denial_counter() {
    let (router, _state) = setup().await;
    enroll(&router, "tok-phone", &nm::verify_key_base64(&phone_key())).await;
    let ctx = context("export_credentials");
    // deny, approve, deny — the counter must read 1 (approve resets).
    create_challenge(
        &router,
        "tok-desktop",
        "tx-a1",
        "phone",
        Some("300"),
        &ctx,
        3,
    )
    .await;
    respond(
        &router,
        "tok-phone",
        "tx-a1",
        &phone_key(),
        "300",
        nm::NmDecision::Deny,
        false,
        &ctx,
    )
    .await;
    create_challenge(
        &router,
        "tok-desktop",
        "tx-a2",
        "phone",
        Some("301"),
        &ctx,
        3,
    )
    .await;
    respond(
        &router,
        "tok-phone",
        "tx-a2",
        &phone_key(),
        "301",
        nm::NmDecision::Approve,
        false,
        &ctx,
    )
    .await;
    create_challenge(
        &router,
        "tok-desktop",
        "tx-a3",
        "phone",
        Some("302"),
        &ctx,
        3,
    )
    .await;
    respond(
        &router,
        "tok-phone",
        "tx-a3",
        &phone_key(),
        "302",
        nm::NmDecision::Deny,
        false,
        &ctx,
    )
    .await;
    let denials: i64 =
        sqlx::query_scalar("SELECT consecutive_denials FROM nm_throttle WHERE device = 'phone'")
            .fetch_one(_state.db.pool())
            .await
            .unwrap();
    assert_eq!(denials, 1);
}
