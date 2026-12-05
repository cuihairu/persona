//! Active identity switching of [`super::PersonaService`] (LAY-087;
//! `V1-SESSION-006`): both identity surfaces move in one transaction, with
//! the contracted audit as the state notification.

use super::*;

impl PersonaService {
    /// V1-SESSION-006: set the active persona. Only a persona that exists in
    /// this vault is accepted; on a locked service or a validation failure the
    /// old value survives untouched (nothing has been written by then), and on
    /// success the workspace authority (`workspaces.active_identity_id`) and
    /// the shared-row snapshot (ruling 3, service layer is the only writer)
    /// move together in ONE transaction, followed by the contracted
    /// `identity_switched` audit — principal-tagged (V1-AUDIT-001) — whose
    /// emitter chain doubles as the state notification (the shared row itself
    /// is the cross-process observable).
    pub async fn set_active_identity(&self, identity_id: Uuid) -> Result<()> {
        self.ensure_unlocked_with_auto_lock().await?;
        self.touch_activity();
        self.update_auto_lock_activity().await?;

        if self.identity_repo.find_by_id(&identity_id).await?.is_none() {
            return Err(PersonaError::IdentityNotFound(identity_id.to_string()).into());
        }

        self.write_active_identity(Some(identity_id)).await?;
        self.log_audit_with_principal(
            AuditAction::IdentitySwitched,
            ResourceType::Identity,
            true,
            Some(identity_id),
            None,
            None,
            "local_session",
        )
        .await;
        Ok(())
    }

    /// V1-SESSION-006: clear the active persona — both surfaces in one
    /// transaction, audit + state notification as in
    /// [`Self::set_active_identity`].
    pub async fn clear_active_identity(&self) -> Result<()> {
        self.ensure_unlocked_with_auto_lock().await?;
        self.touch_activity();
        self.update_auto_lock_activity().await?;

        self.write_active_identity(None).await?;
        self.log_audit_with_principal(
            AuditAction::IdentitySwitched,
            ResourceType::Identity,
            true,
            None,
            None,
            None,
            "local_session",
        )
        .await;
        Ok(())
    }

    /// One-transaction write of both identity surfaces: the workspace
    /// authority row (current workspace = first workspace, the same
    /// convention auth/travel use) and the shared-row snapshot. Legacy vaults
    /// without the workspace v2 columns keep working: the workspace write is
    /// skipped and only the shared row moves.
    async fn write_active_identity(&self, identity_id: Option<Uuid>) -> Result<()> {
        let now = chrono::Utc::now().to_rfc3339();
        let workspace_id = Repository::find_all(&self.workspace_repo)
            .await?
            .first()
            .map(|ws| ws.id);
        let has_v2 = self.workspace_repo.has_workspace_v2().await?;

        let mut tx = self
            .db
            .pool()
            .begin()
            .await
            .map_err(|e| PersonaError::Database(e.to_string()))?;
        if has_v2 {
            if let Some(workspace_id) = workspace_id {
                sqlx::query(
                    "UPDATE workspaces SET active_identity_id = ?1, updated_at = ?2 WHERE id = ?3",
                )
                .bind(identity_id.map(|id| id.to_string()))
                .bind(&now)
                .bind(workspace_id.to_string())
                .execute(&mut *tx)
                .await
                .map_err(|e| PersonaError::Database(e.to_string()))?;
            }
        }
        sqlx::query("UPDATE vault_sessions SET identity_id = ?1, updated_at = ?2 WHERE id = 1")
            .bind(identity_id.map(|id| id.to_string()))
            .bind(&now)
            .execute(&mut *tx)
            .await
            .map_err(|e| PersonaError::Database(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| PersonaError::Database(e.to_string()))?;
        Ok(())
    }
}
