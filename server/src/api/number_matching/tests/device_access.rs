use super::*;

#[tokio::test]
async fn panic_rejection_broadcasts_alerts_to_every_other_device() {
    let (router, _state) = setup().await;
    let watcher_key = nm::derive_signing_key(&GROUP_KEY, "watcher");
    enroll(
        &router,
        "tok-desktop",
        &nm::verify_key_base64(&desktop_key()),
    )
    .await;
    enroll(&router, "tok-phone", &nm::verify_key_base64(&phone_key())).await;
    enroll(&router, "tok-watch", &nm::verify_key_base64(&watcher_key)).await;
    let ctx = context("export_credentials");
    create_challenge(
        &router,
        "tok-desktop",
        "tx-panic",
        "phone",
        Some("314"),
        &ctx,
        3,
    )
    .await;
    let (status, body) = respond(
        &router,
        "tok-phone",
        "tx-panic",
        &phone_key(),
        "314",
        nm::NmDecision::Panic,
        false,
        &ctx,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "panicked");

    // Desktop (requester) and watcher both receive the alert; the phone
    // (origin) does not. Fetch consumes: second poll is empty.
    let (status, desktop_alerts) = get_json(&router, "tok-desktop", "/api/v1/nm/alerts").await;
    assert_eq!(status, StatusCode::OK);
    let items = desktop_alerts["alerts"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["txid"], "tx-panic");
    assert_eq!(items[0]["origin_device"], "phone");

    let (_, watcher_alerts) = get_json(&router, "tok-watch", "/api/v1/nm/alerts").await;
    assert_eq!(watcher_alerts["alerts"].as_array().unwrap().len(), 1);

    let (_, phone_alerts) = get_json(&router, "tok-phone", "/api/v1/nm/alerts").await;
    assert_eq!(phone_alerts["alerts"].as_array().unwrap().len(), 0);

    let (_, desktop_again) = get_json(&router, "tok-desktop", "/api/v1/nm/alerts").await;
    assert_eq!(desktop_again["alerts"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn cross_device_answers_and_polls_are_refused() {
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
        "tx-acl",
        "phone",
        Some("444"),
        &ctx,
        3,
    )
    .await;

    // Desktop is not the approver: cannot answer.
    let (status, body) = respond(
        &router,
        "tok-desktop",
        "tx-acl",
        &desktop_key(),
        "444",
        nm::NmDecision::Approve,
        false,
        &ctx,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // The phone is not the requester: cannot poll the decision.
    let (status, body) = get_json(&router, "tok-phone", "/api/v1/nm/challenges/tx-acl").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // Desktop's inbox is empty (the challenge is addressed to the phone).
    let (_, inbox) = get_json(&router, "tok-desktop", "/api/v1/nm/challenges/inbox").await;
    assert_eq!(inbox["challenges"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn forged_signature_and_unenrolled_device_are_refused() {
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
        "tx-forge",
        "phone",
        Some("888"),
        &ctx,
        3,
    )
    .await;

    // Signed by the desktop's key but submitted as the phone: the enrolled
    // verify key is the phone's, so the signature must fail.
    let (status, body) = respond(
        &router,
        "tok-phone",
        "tx-forge",
        &desktop_key(),
        "888",
        nm::NmDecision::Approve,
        false,
        &ctx,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

    // A device that never enrolled cannot answer at all.
    create_challenge(
        &router,
        "tok-desktop",
        "tx-nokey",
        "watcher",
        Some("999"),
        &ctx,
        3,
    )
    .await;
    let (status, body) = respond(
        &router,
        "tok-watch",
        "tx-nokey",
        &watcher_key_helper(),
        "999",
        nm::NmDecision::Approve,
        false,
        &ctx,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("not enrolled"));
}

#[tokio::test]
async fn unauthenticated_requests_are_rejected() {
    let (router, _state) = setup().await;
    // Empty bearer (header present, no token) is refused.
    let (status, _) = get_json(&router, "", "/api/v1/nm/challenges/inbox").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // A well-formed but unknown token is refused.
    let (status, _) = get_json(&router, "nope", "/api/v1/nm/challenges/inbox").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
