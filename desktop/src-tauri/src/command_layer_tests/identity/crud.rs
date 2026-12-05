use super::*;

#[tokio::test]
async fn identity_crud_commands_round_trip() {
    let app = mock_app();
    init_service_ok(&app, "correct-horse").await;

    // Create.
    let resp = create_identity(
        CreateIdentityRequest {
            name: "Work".to_string(),
            identity_type: "work".to_string(),
            description: Some("day job".to_string()),
            email: Some("work@example.com".to_string()),
            phone: None,
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let created = resp.data.expect("created identity returned");
    assert_eq!(created.name, "Work");

    // List + get.
    let resp = get_identities(app.state::<AppState>()).await.unwrap();
    assert!(resp.success, "{:?}", resp.error);
    assert!(resp.data.unwrap().iter().any(|i| i.id == created.id));

    let resp = get_identity(created.id.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    assert_eq!(resp.data.unwrap().map(|i| i.name), Some("Work".to_string()));

    // Update (name + tags).
    let resp = update_identity(
        UpdateIdentityRequest {
            id: created.id.clone(),
            name: "Work (renamed)".to_string(),
            identity_type: "work".to_string(),
            description: None,
            email: None,
            phone: None,
            tags: Some(vec!["ops".to_string()]),
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let updated = resp.data.expect("updated identity returned");
    assert_eq!(updated.name, "Work (renamed)");
    assert_eq!(updated.tags, vec!["ops".to_string()]);

    // Delete + confirm gone.
    let resp = delete_identity(created.id.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    assert!(resp.data.unwrap());
    let resp = get_identity(created.id, app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.data.unwrap().is_none(), "deleted identity is gone");
}

#[tokio::test]
async fn identity_commands_reject_bad_uuids_and_missing_service() {
    let app = mock_app();

    // Without a service every identity command fails closed.
    let resp = get_identities(app.state::<AppState>()).await.unwrap();
    assert_eq!(resp.error.as_deref(), Some("Service not initialized"));

    init_service_ok(&app, "correct-horse").await;

    // Malformed ids never reach the repository.
    let resp = get_identity("not-a-uuid".to_string(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(
        resp.error
            .as_deref()
            .map(|e| e.contains("Invalid UUID format"))
            .unwrap_or(false),
        "got: {:?}",
        resp.error
    );

    let resp = delete_identity("not-a-uuid".to_string(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(
        resp.error
            .as_deref()
            .map(|e| e.contains("Invalid UUID format"))
            .unwrap_or(false),
        "got: {:?}",
        resp.error
    );

    // A well-formed id that does not exist is a clean None, not an error.
    let missing = uuid::Uuid::new_v4().to_string();
    let resp = get_identity(missing.clone(), app.state::<AppState>())
        .await
        .unwrap();
    assert!(resp.data.unwrap().is_none());
    let resp = update_identity(
        UpdateIdentityRequest {
            id: missing,
            name: "ghost".to_string(),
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
    assert!(!resp.success, "updating a missing identity must fail");
}

/// Workspace path derivation: the parent of a bare file name is an empty
/// string, not None (Path::parent semantics), and the upper-layer filter falls
/// back to the default name when storing.
#[test]
fn workspace_path_for_db_path_handles_bare_names() {
    assert_eq!(workspace_path_for_db_path("/tmp/x/vault.db"), "/tmp/x");
    // Path::new("bare.db").parent() == Some("") — unwrap_or_else is not triggered.
    assert_eq!(workspace_path_for_db_path("bare.db"), "");
}

/// Every arm of update_identity's identity_type + the "blank means clear" normalization of the optional fields.
#[tokio::test]
async fn identity_update_type_matrix_and_optional_field_normalization() {
    let (app, identity_id) = app_with_identity().await;

    // Drive each mapping arm of identity_type in turn (Personal is already covered by an existing test).
    for (type_str, expected) in [
        ("Work", "Work"),
        ("Social", "Social"),
        ("Financial", "Financial"),
        ("Gaming", "Gaming"),
        ("Team Secret", "Team Secret"),
    ] {
        let resp = update_identity(
            UpdateIdentityRequest {
                id: identity_id.clone(),
                name: "Matrix Identity".to_string(),
                identity_type: type_str.to_string(),
                description: None,
                email: None,
                phone: None,
                tags: None,
            },
            app.state::<AppState>(),
        )
        .await
        .unwrap();
        assert!(resp.success, "{type_str}: {:?}", resp.error);
        let updated = resp.data.expect("identity updated");
        assert_eq!(updated.identity_type, expected, "arm for {type_str}");
    }

    // description/email/phone passed as pure whitespace -> normalized to None (the three and_then arms).
    let resp = update_identity(
        UpdateIdentityRequest {
            id: identity_id.clone(),
            name: "Cleared".to_string(),
            identity_type: "personal".to_string(),
            tags: None,
            description: Some("   ".to_string()),
            email: Some(" \t ".to_string()),
            phone: Some("  ".to_string()),
        },
        app.state::<AppState>(),
    )
    .await
    .unwrap();
    assert!(resp.success, "{:?}", resp.error);
    let updated = resp.data.expect("identity updated");
    assert_eq!(updated.description, None);
    assert_eq!(updated.email, None);
    assert_eq!(updated.phone, None);

    // A nonexistent id -> "Identity not found".
    let resp = update_identity(
        UpdateIdentityRequest {
            id: uuid::Uuid::new_v4().to_string(),
            name: "Ghost".to_string(),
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
}

/// Every uppercase/custom arm of create_identity's identity_type (the match at 354-359).
#[tokio::test]
async fn create_identity_type_match_arms_all_reachable() {
    let app = mock_app();
    init_service_ok(&app, "correct-horse").await;

    // The uppercase forms take the dedicated enum arms; any other string is echoed back verbatim as Custom.
    for label in [
        "Personal",
        "Work",
        "Social",
        "Financial",
        "Gaming",
        "banking-alt",
    ] {
        let resp = create_identity(
            CreateIdentityRequest {
                name: format!("Typed {label}"),
                identity_type: label.to_string(),
                description: None,
                email: None,
                phone: None,
            },
            app.state::<AppState>(),
        )
        .await
        .unwrap();
        assert!(resp.success, "{label}: {:?}", resp.error);
        let identity = resp.data.expect("identity created");
        assert_eq!(identity.name, format!("Typed {label}"));
    }
}

/// The create branch of ensure_workspace_for_path: when workspace_path has no
/// file_name (such as "/") the workspace is named "Persona". It needs an empty
/// db — with a single existing workspace the len==1 migration branch runs
/// first (rewriting path and returning), so the name computation is never
/// reached.
#[tokio::test]
async fn workspace_name_falls_back_to_persona_for_root_paths() {
    assert_eq!(workspace_path_for_db_path("/"), ".");

    let dir = tempfile::tempdir().unwrap();
    let db = persona_core::Database::from_file(dir.path().join("w.db"))
        .await
        .unwrap();
    db.migrate().await.unwrap();

    let ws = ensure_workspace_for_path(&db, "/").await.unwrap();
    assert_eq!(ws.name, "Persona");
    assert_eq!(ws.path.to_string_lossy(), "/");

    // A second call with the same path takes the find branch, and the name is not overwritten by a rebuild.
    let ws = ensure_workspace_for_path(&db, "/").await.unwrap();
    assert_eq!(ws.name, "Persona");
}
