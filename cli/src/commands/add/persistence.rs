use super::*;

pub(super) async fn save_identity(
    identity: &Identity,
    config: &CliConfig,
    ui: &dyn PromptUi,
) -> Result<()> {
    // Open database
    let db_path = config.get_database_path();
    let db = Database::from_file(&db_path)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to connect to database: {}", e))?;
    // Ensure schema
    db.migrate()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to run database migrations: {}", e))?;

    // Create service
    let mut service = crate::commands::service::new_service(db)
        .await
        .map_err(|e| anyhow!("Failed to create PersonaService: {}", e))?;

    // Ensure unlocked: try auth if a user exists; otherwise initialize
    if service
        .has_users()
        .await
        .map_err(|e| anyhow!("Failed to check users: {}", e))?
    {
        let password = crate::commands::service::prompt_master_password(ui)?;
        match service
            .authenticate_user(&password)
            .await
            .map_err(|e| anyhow!("Failed to authenticate user: {}", e))?
        {
            persona_core::auth::authentication::AuthResult::Success => {
                // proceed
            }
            other => anyhow::bail!("Authentication failed: {:?}", other),
        }
    } else {
        let password = crate::commands::service::prompt_new_master_password(ui)?;
        let _ = service
            .initialize_user(&password)
            .await
            .map_err(|e| anyhow!("Failed to initialize user: {}", e))?;
    }

    // Create in DB (preserve all optional fields)
    let _created = service
        .create_identity_full(identity.clone())
        .await
        .map_err(|e| anyhow!("Failed to create identity in database: {}", e))?;

    Ok(())
}

/// `persona add --set-active` — point this workspace at the freshly created
/// identity through the same activation path as `persona switch` (workspace
/// pointer + audit trail). The identity was just created, so the switch
/// flow's existence check is skipped; the workspace row is ensured first
/// with the same naming rule as `persona init` so the flag always takes
/// effect even when `persona init` never ran.
pub(super) async fn set_active_identity(
    name: &str,
    config: &CliConfig,
    ui: &dyn PromptUi,
) -> Result<()> {
    use persona_core::Repository;

    let db_path = config.get_database_path();
    let db = Database::from_file(&db_path)
        .await
        .map_err(|e| anyhow!("Failed to open database: {}", e))?;
    db.migrate()
        .await
        .map_err(|e| anyhow!("Failed to run database migrations: {}", e))?;
    let repo = persona_core::storage::WorkspaceRepository::new(db.clone());
    let path_str = config.workspace.path.to_string_lossy().to_string();
    if repo
        .find_by_path(&path_str)
        .await
        .map_err(|e| anyhow!("Failed to load workspace: {}", e))?
        .is_none()
    {
        let ws_name = config
            .workspace
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("default")
            .to_string();
        repo.create(&persona_core::models::Workspace::new(
            config.workspace.path.clone(),
            ws_name,
        ))
        .await
        .map_err(|e| anyhow!("Failed to create workspace: {}", e))?;
    }
    crate::commands::switch::perform_switch(name, None, config, ui, None).await
}

/// `persona add --from-file` — delegate to the generic importer (CSV /
/// Bitwarden JSON). Replaces the former stub that printed a fake success
/// line without touching the vault.
pub(super) async fn import_from_file(
    file_path: &str,
    config: &CliConfig,
    ui: &dyn PromptUi,
) -> Result<()> {
    crate::commands::import_generic::execute_with(
        crate::commands::import_generic::ImportGenericArgs {
            file: std::path::PathBuf::from(file_path),
            dry_run: false,
            format: None,
        },
        config,
        ui,
    )
    .await
}
