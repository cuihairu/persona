//! Session assembly + unlock (the hosting orchestration of CLI `persona sync`).
//!
//! The assembly order mirrors desktop `open_sync_session` (`desktop/src-tauri/src/commands/
//! sync.rs:705`) plus the CLI unlock convention (`connect.rs::open_unlocked`): config section
//! errors first (cheap errors first, and unlocking is not even needed yet) → keyring identity
//! /token → unlock → travel-gate sampling → `SyncSession::open`. **No capture seam is hung** —
//! the CLI is one process per command, so a seam dying with the process is meaningless (same
//! reason as the bridge/sync.rs comment); writes made outside this command through the CLI are
//! reconciled idempotently by the next round of `backfill_existing`.

use std::path::Path;

use anyhow::{anyhow, Result};
use persona_core::multi_vault::{sync_admin_for_target, sync_remote_for_target, VaultTarget};
use persona_core::storage::Database;
use persona_core::sync::device::DeviceIdentity;
use persona_core::sync::remote::{HttpGroupKeyStore, HttpSyncRemote};
use persona_core::sync::runtime::SyncSession;
use persona_core::PersonaService;

use super::keyring;
use crate::commands::service;
use crate::config::CliConfig;
use crate::utils::prompt::PromptUi;

/// The CLI session (HTTP transport).
pub(crate) type CliSyncSession = SyncSession<HttpSyncRemote>;

/// Keyring-read seam used by tests to simulate stored account tokens.
pub(crate) type AccountTokenRead = Box<dyn Fn(&str) -> Result<Option<String>>>;

/// Assemble the sync session: server_url → token → identity (keyring, no unlock needed)
/// → unlock → travel-gate sampling → `SyncSession::open`. The service is lent out with the
/// return value (master is borrowed from it).
pub(crate) async fn open_sync_session(
    config: &CliConfig,
    ui: &dyn PromptUi,
) -> Result<(CliSyncSession, PersonaService)> {
    let db_path = config.get_database_path();
    let connection = keyring::read_remote_connection(&db_path).await?;

    let service = open_unlocked(config, ui).await?;
    let db = Database::from_file(&db_path)
        .await
        .map_err(|e| anyhow!("sync_session_failed: database connection failed: {e}"))?;
    db.migrate()
        .await
        .map_err(|e| anyhow!("sync_session_failed: database migration failed: {e}"))?;
    // The travel gate is sampled once before assembly (same semantics as the desktop open_sync_session)
    let travel_active = service
        .travel_mode_active()
        .await
        .map_err(|e| anyhow!("sync_session_failed: travel mode check failed: {e}"))?;
    let session = open_session_for_target(
        &db,
        &connection.identity,
        &connection.server_url,
        &connection.token,
        None,
        &db_path,
        Box::new(move || travel_active),
    )
    .await?;
    Ok((session, service))
}

/// Assemble the session for the **active vault target** (MT-CLIENT-002,
/// persisted by `persona org switch`):
/// - `personal` — the legacy path unchanged (`SyncSession::open` with the
///   sync token; the request carries no `X-Persona-Vault` header, exactly as
///   before).
/// - `org:<org_id>` — the org vault surface on the server is account-bound
///   (static sync tokens resolve to the legacy bucket and are refused), so
///   the account token is required here; the remote and the group-key store
///   are both pre-scoped to the org vault via `sync_remote_for_target` /
///   `sync_admin_for_target`. Fail closed: a missing credential is an error,
///   never a silent personal-vault fallback.
///
/// `account_token_seam` overrides the keyring read for tests (production passes
/// `None` and the token is resolved from the keyring only when an org target is
/// active). A reader returning `Ok(None)` models a missing account token without
/// touching the system keyring, which is unavailable on headless Linux runners.
pub(crate) async fn open_session_for_target(
    db: &Database,
    identity: &DeviceIdentity,
    server_url: &str,
    sync_token: &str,
    account_token_seam: Option<AccountTokenRead>,
    db_path: &Path,
    travel_active: Box<dyn Fn() -> bool + Send + Sync>,
) -> Result<CliSyncSession> {
    let workspace_path = db_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_string_lossy()
        .to_string();
    let target = crate::commands::org::target::read_active_target(db, &workspace_path).await?;
    match &target {
        VaultTarget::Personal => {
            SyncSession::open(db, identity, server_url, sync_token, travel_active)
                .await
                .map_err(|e| anyhow!("sync_session_failed: {e}"))
        }
        VaultTarget::Org { .. } => {
            let token = match account_token_seam {
                Some(read) => {
                    crate::commands::org::connect::resolve_token(|service| read(service))?
                }
                None => crate::commands::org::connect::resolve_token(|service| {
                    keyring::read_entry(service, &db_path.to_string_lossy())
                })?,
            };
            let remote = sync_remote_for_target(server_url, &token, &target)
                .map_err(|e| anyhow!("sync_session_failed: {e}"))?;
            let key_store = HttpGroupKeyStore::new(
                sync_admin_for_target(server_url, &token, &target)
                    .map_err(|e| anyhow!("sync_session_failed: {e}"))?,
            );
            SyncSession::open_with(db, identity, remote, key_store, travel_active)
                .await
                .map_err(|e| anyhow!("sync_session_failed: {e}"))
        }
    }
}

/// Open the vault + migrate + build the service and unlock (errors out on auth failure / not initialized).
/// Master password resolution follows the service.rs convention (`PERSONA_MASTER_PASSWORD` env takes priority).
pub(crate) async fn open_unlocked(config: &CliConfig, ui: &dyn PromptUi) -> Result<PersonaService> {
    let db = Database::from_file(config.get_database_path())
        .await
        .map_err(|e| anyhow!("Failed to open database: {e}"))?;
    db.migrate()
        .await
        .map_err(|e| anyhow!("Failed to run database migrations: {e}"))?;
    let mut service = service::new_service(db)
        .await
        .map_err(|e| anyhow!("Failed to create PersonaService: {e}"))?;
    if !service
        .has_users()
        .await
        .map_err(|e| anyhow!("Failed to check users: {e}"))?
    {
        anyhow::bail!("Workspace not initialized. Run `persona init` first");
    }
    let password = service::prompt_master_password(ui)?;
    match service
        .authenticate_user(&password)
        .await
        .map_err(|e| anyhow!("Failed to authenticate user: {e}"))?
    {
        persona_core::auth::authentication::AuthResult::Success => Ok(service),
        other => anyhow::bail!("Authentication failed: {other:?}"),
    }
}
