//! The active vault target (MT-CLIENT-002): persisted in the workspace
//! settings (`settings.active_vault`) — the same table the identity switch
//! state (`workspaces.active_identity_id`) lives in — so a later
//! `persona sync now` acts on the same vault the user last switched to.
//!
//! Reads are **unlock-free** (the settings row carries no secret material —
//! the same read terms as `settings.sync.server_url`) and **fail closed**: a
//! malformed stored selector is an error, never a silent personal fallback.

use anyhow::{anyhow, Result};
use persona_core::multi_vault::VaultTarget;
use persona_core::storage::WorkspaceRepository;
use persona_core::{Database, Repository};

/// Open the vault database and read the workspace row bound to this path.
pub(crate) async fn load_workspace_row(
    db: &Database,
    workspace_path: &str,
) -> Result<Option<persona_core::models::Workspace>> {
    WorkspaceRepository::new(db.clone())
        .find_by_path(workspace_path)
        .await
        .map_err(|e| anyhow!("org_state_failed: failed to load workspace: {e}"))
}

/// Read the active vault target. A missing workspace row or an unset
/// selection means personal; a stored value is validated strictly.
pub(crate) async fn read_active_target(db: &Database, workspace_path: &str) -> Result<VaultTarget> {
    match load_workspace_row(db, workspace_path)
        .await?
        .and_then(|ws| ws.settings.active_vault)
    {
        None => Ok(VaultTarget::Personal),
        Some(raw) => VaultTarget::from_selector_header(&raw).map_err(|e| {
            anyhow!("org_state_corrupted: stored active vault selector is invalid: {e}")
        }),
    }
}

/// Persist the active vault target. Fails closed when there is no workspace
/// row to attach the selection to (an uninitialized vault cannot hold
/// org state).
pub(crate) async fn write_active_target(
    db: &Database,
    workspace_path: &str,
    target: &VaultTarget,
) -> Result<()> {
    let mut ws = load_workspace_row(db, workspace_path)
        .await?
        .ok_or_else(|| anyhow!("org_state_unavailable: no workspace found for this vault"))?;
    ws.settings.active_vault = Some(target.selector_header());
    ws.touch();
    WorkspaceRepository::new(db.clone())
        .update(&ws)
        .await
        .map_err(|e| anyhow!("org_state_failed: failed to persist the active vault: {e}"))?;
    Ok(())
}
