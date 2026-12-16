use super::*;

impl PersonaService {
    /// Restore a credential's plaintext metadata to an earlier item-history version.
    ///
    /// Applies the `new_state` snapshot of `target_version` — the state after
    /// that version's change — over the live row's metadata fields (name, type,
    /// security level, username, url, notes, tags, favorite/active flags).
    ///
    /// The secret payload is **not** versioned: history snapshots are
    /// metadata-only by design (`encrypted_data` never enters a snapshot), so
    /// a restore never rolls back passwords or other `CredentialData` secrets —
    /// rotating a secret stays a forward-only action. Records a `Restored`
    /// item-history row (reason names the target version) plus an audit entry.
    /// Deletion rows carry no `new_state` and are not restorable.
    pub async fn restore_credential_version(
        &self,
        credential_id: &Uuid,
        target_version: u32,
    ) -> Result<Credential> {
        self.ensure_unlocked()?;
        self.touch_activity();
        let existing = self
            .credential_repo
            .find_by_id(credential_id)
            .await?
            .ok_or_else(|| {
                PersonaError::InvalidInput(format!("credential {credential_id} not found"))
            })?;
        if existing.deleted_at.is_some() {
            return Err(
                PersonaError::NotFound(format!("credential {credential_id} not found")).into(),
            );
        }
        let row = self
            .change_history_repo
            .get_version(EntityType::Credential, credential_id, target_version)
            .await?
            .ok_or_else(|| {
                PersonaError::InvalidInput(format!(
                    "credential {credential_id} has no history version {target_version}"
                ))
            })?;
        let snapshot = row.new_state.as_ref().ok_or_else(|| {
            PersonaError::InvalidInput(format!(
                "history version {target_version} has no restorable state"
            ))
        })?;

        let mut restored = existing.clone();
        Self::apply_meta_snapshot(&mut restored, snapshot)?;
        restored.touch();
        let updated = self.credential_repo.update(&restored).await?;
        self.record_credential_history(
            ChangeType::Restored,
            Some(&existing),
            Some(&updated),
            Some(format!("restore to version {target_version}")),
        )
        .await;
        self.log_audit(
            AuditAction::CredentialRestored,
            ResourceType::Credential,
            true,
            Some(updated.id),
            Some(updated.identity_id),
            None,
        )
        .await;
        // A metadata rollback also changes the snapshot's semantic fields, so it goes into sync (legacy rows skipped as before).
        if let Some((sealed, item_key)) = self.sync_put_payload_for(&updated).await {
            self.capture_sync(
                updated.id,
                ItemKind::Credential,
                OpType::Put,
                Some(sealed),
                Some(item_key),
            )
            .await;
        }
        Ok(updated)
    }
}
