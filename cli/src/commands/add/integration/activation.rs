use super::*;

#[tokio::test]
async fn add_set_active_points_the_workspace_at_the_new_identity() {
    use persona_core::storage::{IdentityRepository, WorkspaceRepository};

    let _guard = lock_process_env();
    std::env::remove_var("PERSONA_MASTER_PASSWORD");

    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);

    std::env::set_var("PERSONA_MASTER_PASSWORD", "active-pin");
    let mut active_args = args(Some("spark"), None, None, None, true);
    active_args.set_active = true;
    execute(active_args, &config)
        .await
        .expect("set-active add creates and activates");

    // The workspace pointer (and the row itself when init never ran)
    // must land on the freshly created identity — not the old no-op.
    let db = Database::from_file(config.get_database_path())
        .await
        .unwrap();
    db.migrate().await.unwrap();
    let spark = IdentityRepository::new(db.clone())
        .find_by_name("spark")
        .await
        .unwrap()
        .expect("identity was created");
    let ws = WorkspaceRepository::new(db)
        .find_by_path(&config.workspace.path.to_string_lossy())
        .await
        .unwrap()
        .expect("workspace row must exist after --set-active");
    assert_eq!(ws.active_identity_id, Some(spark.id));

    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

/// EXT-1P-057 (Windows re-verification, 2026-12-05): a user-exists vault
/// driven non-interactively (no TTY) with the master password supplied
/// through the env channel must really persist the activation — the
/// original Windows report claimed the identity was created but the
/// workspace pointer stayed null. The add path must never fall back to a
/// terminal prompt when the env credential is available.
#[tokio::test]
async fn add_set_active_persists_without_a_tty_when_master_password_env_is_set() {
    use persona_core::storage::{IdentityRepository, WorkspaceRepository};

    let _guard = lock_process_env();
    std::env::remove_var("PERSONA_MASTER_PASSWORD");

    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);

    // A pre-existing user (the ext055 scenario: the vault already holds a
    // master credential) plus one active identity, so the switch in
    // perform_switch has to authenticate through the env password.
    {
        let db = Database::from_file(config.get_database_path())
            .await
            .unwrap();
        db.migrate().await.unwrap();
        let mut service = crate::commands::service::new_service(db).await.unwrap();
        service.initialize_user("active-pin").await.unwrap();
        let first = Identity::new("first".to_string(), IdentityType::Personal);
        let created = service.create_identity_full(first).await.unwrap();
        service.set_active_identity(created.id).await.unwrap();
    }

    std::env::set_var("PERSONA_MASTER_PASSWORD", "active-pin");
    let mut active_args = args(Some("spark"), None, None, None, true);
    active_args.set_active = true;
    // The real `TerminalUi`: any prompt attempt on a non-TTY stdin fails
    // instead of hanging, so this test pins the env-only path.
    execute(active_args, &config).await.expect(
        "set-active add must not require a terminal when the master password comes from the env",
    );

    let db = Database::from_file(config.get_database_path())
        .await
        .unwrap();
    db.migrate().await.unwrap();
    let spark = IdentityRepository::new(db.clone())
        .find_by_name("spark")
        .await
        .unwrap()
        .expect("identity was created");
    let ws = WorkspaceRepository::new(db)
        .find_by_path(&config.workspace.path.to_string_lossy())
        .await
        .unwrap()
        .expect("workspace row must exist after --set-active");
    assert_eq!(
        ws.active_identity_id,
        Some(spark.id),
        "the workspace pointer must move to the freshly created identity"
    );

    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}

/// EXT-1P-057 (Windows re-verification, 2026-12-05): without the env
/// credential a non-interactive `add --set-active` must fail honestly —
/// no identity created, no activation, and the success line must never
/// print (the reported "created successfully" lie on Windows).
#[tokio::test]
async fn add_set_active_without_master_password_env_fails_without_creating_anything() {
    use persona_core::storage::IdentityRepository;

    let _guard = lock_process_env();
    std::env::remove_var("PERSONA_MASTER_PASSWORD");

    let dir = TempDir::new().unwrap();
    let config = config_for(&dir);

    {
        let db = Database::from_file(config.get_database_path())
            .await
            .unwrap();
        db.migrate().await.unwrap();
        let mut service = crate::commands::service::new_service(db).await.unwrap();
        service.initialize_user("active-pin").await.unwrap();
    }

    std::env::remove_var("PERSONA_MASTER_PASSWORD");
    let mut active_args = args(Some("spark"), None, None, None, true);
    active_args.set_active = true;
    let err = execute(active_args, &config)
        .await
        .expect_err("without the master password env, a non-interactive set-active add must fail, not print success");
    assert!(
        err.to_string().to_lowercase().contains("terminal"),
        "the failure must explain the missing TTY, got: {err}"
    );

    // Nothing was written: no identity, no workspace pointer.
    let db = Database::from_file(config.get_database_path())
        .await
        .unwrap();
    db.migrate().await.unwrap();
    assert!(
        IdentityRepository::new(db.clone())
            .find_by_name("spark")
            .await
            .unwrap()
            .is_none(),
        "a failed set-active add must not create the identity"
    );

    std::env::remove_var("PERSONA_MASTER_PASSWORD");
}
