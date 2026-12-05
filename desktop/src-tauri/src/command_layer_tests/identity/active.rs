use super::*;

#[tokio::test]
async fn active_identity_commands_round_trip() {
    let app = mock_app();
    init_service_ok(&app, "correct-horse").await;

    // Initially nothing is active (fresh workspace row).
    let resp = get_active_identity(app.state::<AppState>()).await.unwrap();
    assert!(resp.success, "{:?}", resp.error);
    assert_eq!(
        resp.data,
        Some(None),
        "fresh workspace has no active identity"
    );

    // Create an identity and activate it.
    let resp = create_identity(
        CreateIdentityRequest {
            name: "Solo".to_string(),
            identity_type: "personal".to_string(),
            description: None,
            email: None,
            phone: None,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    let identity = resp.data.expect("created identity");
    let identity_id = identity.id.clone();

    let resp = set_active_identity(identity_id.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let resp = get_active_identity(app.state::<AppState>()).await.unwrap();
    assert_eq!(resp.data, Some(Some(identity_id.clone())));

    // Clear returns to the empty state.
    let resp = clear_active_identity(app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let resp = get_active_identity(app.state::<AppState>()).await.unwrap();
    assert_eq!(resp.data, Some(None));
}

/// get_active_identity reports loudly when db_path cannot be opened (the
/// from_file/migrate error arms). V1-SESSION-007: set/clear go through the
/// service layer and validate against the service's own vault — they no
/// longer touch db_path, so a broken db_path cannot fail them.
#[tokio::test]
async fn active_identity_commands_report_db_failures() {
    let app = mock_app();
    init_service_ok(&app, "correct-horse").await;
    let state = || app.state::<AppState>();

    // A junk file: connect opens successfully and only migrate reports not a database.
    let dir = tempfile::tempdir().unwrap();
    let junk = dir.path().join("junk.db");
    std::fs::write(&junk, b"still not a database").unwrap();
    std::mem::forget(dir);
    {
        let state = app.state::<AppState>();
        *state.db_path.lock().await = Some(junk.to_string_lossy().to_string());
    }

    // Infrastructure failures are always Ok(ApiResponse::error): success=false + the error in the message.
    let resp = get_active_identity(state()).await.unwrap();
    assert!(!resp.success);
    assert!(
        resp.error
            .as_deref()
            .is_some_and(|e| e.contains("not a database")),
        "got: {:?}",
        resp.error
    );

    // set/clear ignore the broken db_path: the service validates against its
    // vault, so set with an unknown identity is a domain error, clear succeeds.
    let resp = set_active_identity(uuid::Uuid::new_v4().to_string(), state())
        .await
        .unwrap();
    assert!(!resp.success);
    assert!(
        resp.error
            .as_deref()
            .is_some_and(|e| e.contains("Identity not found")),
        "got: {:?}",
        resp.error
    );

    let resp = clear_active_identity(state()).await.unwrap();
    assert!(resp.success, "{:?}", resp.error);

    // A nonexistent directory: from_file's connect fails outright (get only).
    {
        let state = app.state::<AppState>();
        *state.db_path.lock().await = Some("/nonexistent-dir-for-persona-tests/x.db".to_string());
    }
    let resp = get_active_identity(state()).await.unwrap();
    assert!(!resp.success);
    assert!(
        resp.error
            .as_deref()
            .is_some_and(|e| e.starts_with("Database connection failed")),
        "got: {:?}",
        resp.error
    );
}

/// When the currently active identity is deleted, the workspace's active_identity_id pointer is cleared.
#[tokio::test]
async fn delete_active_identity_clears_workspace_pointer() {
    let (app, identity_id) = app_with_identity().await;

    let resp = set_active_identity(identity_id.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let resp = get_active_identity(app.state::<AppState>()).await.unwrap();
    assert_eq!(resp.data, Some(Some(identity_id.clone())));

    let resp = delete_identity(identity_id.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);

    let resp = get_active_identity(app.state::<AppState>()).await.unwrap();
    assert_eq!(
        resp.data,
        Some(None),
        "deleting the active identity must clear the pointer"
    );
}

#[tokio::test]
async fn get_active_identity_without_db_path_degrades_loudly() {
    let app = mock_app();

    let resp = get_active_identity(app.state::<AppState>()).await.unwrap();
    assert!(!resp.success);
    assert_eq!(
        resp.error.as_deref(),
        Some("Database path unavailable. Initialize the service first.")
    );
}

/// The precondition arms of the three active-identity commands: not
/// initialized, locked, an illegal UUID, and the db_path split after
/// V1-SESSION-007 — set/clear ride the service layer and keep working without
/// db_path, while get (still db-backed) reports the missing path.
#[tokio::test]
async fn active_identity_precondition_matrix() {
    // Not initialized: the None-service arm stops set before UUID parsing.
    let app = mock_app();
    let resp = set_active_identity("not-even-a-uuid".to_string(), app.state::<AppState>())
        .await
        .unwrap();
    assert_eq!(resp.error.as_deref(), Some("Service not initialized"));
    let resp = clear_active_identity(app.state::<AppState>())
        .await
        .unwrap();
    assert_eq!(resp.error.as_deref(), Some("Service not initialized"));

    // Locked: the unlock check comes before UUID parsing.
    let (app, identity_id) = app_with_identity().await;
    lock_service(app.state::<AppState>()).await.unwrap();
    let resp = set_active_identity(identity_id, app.state::<AppState>())
        .await
        .unwrap();
    assert_eq!(resp.error.as_deref(), Some("Service is locked"));
    let resp = clear_active_identity(app.state::<AppState>())
        .await
        .unwrap();
    assert_eq!(resp.error.as_deref(), Some("Service is locked"));

    // Unlocked: UUID parsing comes before the service call, and an illegal UUID takes its own error arm.
    let (app, identity_id) = app_with_identity().await;
    let resp = set_active_identity("bad-uuid".to_string(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(!resp.success);
    assert_eq!(resp.error.as_deref(), Some("Invalid identity UUID format"));

    // V1-SESSION-007: a missing db_path no longer blocks set/clear (the
    // service owns the switch), but get still needs it.
    let original_db_path = {
        let state = app.state::<AppState>();
        let path = state.db_path.lock().await.clone();
        *state.db_path.lock().await = None;
        path.expect("init_service_ok set a db path")
    };
    let resp = set_active_identity(identity_id.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let resp = clear_active_identity(app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let resp = get_active_identity(app.state::<AppState>()).await.unwrap();
    assert!(!resp.success);
    assert_eq!(
        resp.error.as_deref(),
        Some("Database path unavailable. Initialize the service first.")
    );

    // Restore db_path: the service's writes are visible to get — set persists
    // the pointer, clear removes it again.
    {
        let state = app.state::<AppState>();
        *state.db_path.lock().await = Some(original_db_path);
    }
    let resp = set_active_identity(identity_id.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let resp = get_active_identity(app.state::<AppState>()).await.unwrap();
    assert_eq!(resp.data, Some(Some(identity_id.clone())));
    let resp = clear_active_identity(app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let resp = get_active_identity(app.state::<AppState>()).await.unwrap();
    assert_eq!(resp.data, Some(None), "clear must remove the pointer");
}
