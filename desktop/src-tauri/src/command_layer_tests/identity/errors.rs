use super::*;

#[tokio::test]
async fn identity_commands_surface_db_errors_from_garbage_vault() {
    let app = app_with_garbage_db_service().await;
    let state = app.state::<AppState>();
    let bogus = "00000000-0000-0000-0000-000000000000".to_string();
    let expect_db_err = |msg: &str| {
        assert!(
            msg.contains("file is not a database"),
            "expected sqlite error, got: {msg}"
        );
    };

    // list uses the exact message (the shape verified by the probe); the rest assert the prefix + the underlying error.
    let resp = get_identities(state.clone()).await.unwrap();
    assert_eq!(
        resp.error.as_deref(),
        Some(
            "Failed to get identities: Database operation failed: error returned from database: (code: 26) file is not a database"
        )
    );

    let resp = get_identity(bogus.clone(), state.clone()).await.unwrap();
    expect_db_err(resp.error.as_deref().unwrap_or_default());

    let resp = create_identity(
        CreateIdentityRequest {
            name: "X".to_string(),
            identity_type: "personal".to_string(),
            description: None,
            email: None,
            phone: None,
        },
        state.clone(),
    )
    .await
    .unwrap();
    assert_eq!(
        resp.error.as_deref().map(|m| &m[..17]),
        Some("Failed to create ")
    );
    expect_db_err(resp.error.as_deref().unwrap_or_default());

    let resp = update_identity(
        UpdateIdentityRequest {
            id: bogus.clone(),
            name: "X".to_string(),
            identity_type: "personal".to_string(),
            description: None,
            email: None,
            phone: None,
            tags: None,
        },
        state.clone(),
    )
    .await
    .unwrap();
    assert!(
        resp.error
            .as_deref()
            .unwrap_or_default()
            .starts_with("Failed to get identity"),
        "got: {:?}",
        resp.error
    );

    let resp = delete_identity(bogus.clone(), state.clone()).await.unwrap();
    assert!(
        resp.error
            .as_deref()
            .unwrap_or_default()
            .starts_with("Failed to delete identity"),
        "got: {:?}",
        resp.error
    );

    let resp = export_identity(bogus.clone(), state.clone()).await.unwrap();
    assert!(
        resp.error
            .as_deref()
            .unwrap_or_default()
            .starts_with("Failed to export identity"),
        "got: {:?}",
        resp.error
    );

    let resp = get_statistics(state.clone()).await.unwrap();
    assert!(
        resp.error
            .as_deref()
            .unwrap_or_default()
            .starts_with("Failed to get statistics"),
        "got: {:?}",
        resp.error
    );

    let resp = search_credentials("needle".to_string(), state.clone())
        .await
        .unwrap();
    assert!(
        resp.error
            .as_deref()
            .unwrap_or_default()
            .starts_with("Failed to search credentials"),
        "got: {:?}",
        resp.error
    );

    // touch only touches in-memory timestamps, so a bad db must still succeed.
    let resp = touch_activity(state).await.unwrap();
    assert!(resp.success, "{:?}", resp.error);
    assert_eq!(resp.data, Some(true));
}

#[tokio::test]
async fn missing_and_malformed_ids_take_their_own_error_arms() {
    let app = mock_app();

    // Not initialized: the None-service arm of each command.
    let resp = get_identity(
        "00000000-0000-0000-0000-000000000000".to_string(),
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert_eq!(resp.error.as_deref(), Some("Service not initialized"));

    let resp = create_identity(
        CreateIdentityRequest {
            name: "X".to_string(),
            identity_type: "personal".to_string(),
            description: None,
            email: None,
            phone: None,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert_eq!(resp.error.as_deref(), Some("Service not initialized"));

    let resp = create_credential(
        password_credential_request("00000000-0000-0000-0000-000000000000"),
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert_eq!(resp.error.as_deref(), Some("Service not initialized"));

    let resp = toggle_credential_favorite(
        "00000000-0000-0000-0000-000000000000".to_string(),
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert_eq!(resp.error.as_deref(), Some("Service not initialized"));

    // After initialization: a legal UUID but a nonexistent resource.
    let (app, _identity_id) = app_with_identity().await;
    let bogus = "00000000-0000-0000-0000-000000000000".to_string();

    // get returns Ok(None) for a missing id (success=true, no error).
    let resp = get_identity(bogus.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success);
    assert!(
        matches!(resp.data, Some(None)),
        "missing identity returns Ok(None)"
    );

    // update checks before it changes: a missing id is rejected at the query step.
    let resp = update_identity(
        UpdateIdentityRequest {
            id: bogus.clone(),
            name: "X".to_string(),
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
    assert_eq!(resp.error.as_deref(), Some("Identity not found"));

    let resp = create_credential(
        password_credential_request("not-a-uuid"),
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert_eq!(resp.error.as_deref(), Some("Invalid identity UUID format"));

    let resp = toggle_credential_favorite(bogus.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert_eq!(resp.error.as_deref(), Some("Credential not found"));

    let resp = delete_credential(bogus.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert_eq!(resp.data, Some(false), "delete of missing id is a no-op");

    // An illegal UUID reaches its own error arm before the repo.
    let resp = delete_credential("not-a-uuid".to_string(), app.state::<AppState>())
        .await
        .unwrap();
    assert_eq!(resp.error.as_deref(), Some("Invalid UUID format"));
}
