use super::*;

/// The service-error arms of the credential/identity commands while locked
/// (this batch of arms emits an ordinary error message and does not map to an
/// error code) + the mapped-error-code arms of the three audit commands.
#[tokio::test]
async fn locked_service_credential_error_surface() {
    let (app, identity_id) = app_with_identity().await;
    let existing = uuid::Uuid::new_v4().to_string();
    lock_service(app.state::<AppState>()).await.unwrap();

    // The get_identity Err arm of update_identity.
    let resp = update_identity(
        UpdateIdentityRequest {
            id: existing.clone(),
            name: "n".to_string(),
            identity_type: "personal".to_string(),
            description: None,
            email: None,
            phone: None,
            tags: None,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(!resp.success);
    assert!(
        resp.error
            .as_deref()
            .unwrap_or_default()
            .contains("Failed to get identity"),
        "got: {:?}",
        resp.error
    );

    // The get_credential Err arm of toggle_credential_favorite.
    let resp = toggle_credential_favorite(existing.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(!resp.success);
    assert!(
        resp.error
            .as_deref()
            .unwrap_or_default()
            .contains("Failed to get credential"),
        "got: {:?}",
        resp.error
    );

    // The delete Err arm of delete_credential.
    let resp = delete_credential(existing.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(!resp.success);
    assert!(
        resp.error
            .as_deref()
            .unwrap_or_default()
            .contains("Failed to delete credential"),
        "got: {:?}",
        resp.error
    );

    // The query/statistics/cleanup Err arms of the three audit commands.
    let resp = audit_query(
        AuditQueryRequest {
            user_id: None,
            identity_id: None,
            action: None,
            failures_only: None,
            security_sensitive_only: None,
            time_range: None,
            limit: None,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert_eq!(resp.error_code.as_deref(), Some("SERVICE_LOCKED"));

    let resp = audit_statistics(app.state::<AppState>()).await.unwrap();
    assert_eq!(resp.error_code.as_deref(), Some("SERVICE_LOCKED"));

    let resp = audit_cleanup(30, app.state::<AppState>()).await.unwrap();
    assert_eq!(resp.error_code.as_deref(), Some("SERVICE_LOCKED"));

    // After unlocking and recovering, statistics return normally (proving the failures above came only from being locked).
    let resp = reauth_verify(
        ReauthRequest {
            action: None,
            master_password: "correct-horse".to_string(),
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let resp = audit_statistics(app.state::<AppState>()).await.unwrap();
    assert!(resp.success, "{:?}", resp.error);
    // The identity_id is still there (all the operations above failed and rolled back).
    let resp = get_identities(app.state::<AppState>()).await.unwrap();
    assert!(resp.data.unwrap().iter().any(|i| i.id == identity_id));
}

#[tokio::test]
async fn credential_commands_surface_db_errors_from_garbage_vault() {
    let app = app_with_garbage_db_service().await;
    let state = app.state::<AppState>();
    let bogus = "00000000-0000-0000-0000-000000000000".to_string();

    let resp = get_credentials_for_identity(bogus.clone(), state.clone())
        .await
        .unwrap();
    assert!(
        resp.error
            .as_deref()
            .unwrap_or_default()
            .starts_with("Failed to get credentials"),
        "got: {:?}",
        resp.error
    );

    let resp = create_credential(password_credential_request(&bogus), state.clone())
        .await
        .unwrap();
    assert!(
        resp.error
            .as_deref()
            .unwrap_or_default()
            .starts_with("Failed to create credential"),
        "got: {:?}",
        resp.error
    );

    let resp = toggle_credential_favorite(bogus.clone(), state.clone())
        .await
        .unwrap();
    assert!(
        resp.error
            .as_deref()
            .unwrap_or_default()
            .starts_with("Failed to get credential"),
        "got: {:?}",
        resp.error
    );

    let resp = delete_credential(bogus.clone(), state.clone())
        .await
        .unwrap();
    assert!(
        resp.error
            .as_deref()
            .unwrap_or_default()
            .starts_with("Failed to delete credential"),
        "got: {:?}",
        resp.error
    );

    let resp = get_credential_data(bogus.clone(), state.clone())
        .await
        .unwrap();
    assert!(
        resp.error
            .as_deref()
            .unwrap_or_default()
            .contains("Failed to get credential data"),
        "got: {:?}",
        resp.error
    );

    // totp follows the same discipline as the other commands: an infrastructure error lands as Ok(ApiResponse::error).
    let resp = get_totp_code(bogus.clone(), state.clone()).await.unwrap();
    assert!(!resp.success);
    assert!(
        resp.error
            .as_deref()
            .is_some_and(|e| e.contains("file is not a database")),
        "expected sqlite error, got: {:?}",
        resp.error
    );

    let resp = reveal_credential_secret(
        RevealSecretRequest {
            credential_id: bogus.clone(),
            field: "password".to_string(),
            item_password: None,
        },
        state.clone(),
    )
    .await
    .unwrap();
    assert!(
        resp.error
            .as_deref()
            .unwrap_or_default()
            .starts_with("Failed to reveal secret"),
        "got: {:?}",
        resp.error
    );

    // The scan relies on the repo pulling every credential, so a bad db must yield an error report (an Ok wrapping an error body).
    let resp = health_scan(None, state).await.unwrap();
    assert!(!resp.success);
    assert!(
        resp.error
            .as_deref()
            .unwrap_or_default()
            .contains("file is not a database"),
        "got: {:?}",
        resp.error
    );
}
