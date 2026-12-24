use super::*;

impl PersonaService {
    /// Move a credential to the Trash (soft delete, DR-11).
    ///
    /// The encrypted payload and the wrapped item key survive untouched, so a
    /// restore revives the item byte-for-byte; only the local row's
    /// `deleted_at` marker is set, which takes the item out of every normal
    /// read face (list / search / suggestions / fill). The sync capture is a
    /// `put` **with** the retained payload plus `deleted_at`, so other devices
    /// see the same state — and a restore is later expressible as a plain
    /// `put` with a higher lamport, which revives the item even on devices
    /// that never saw the deletion.
    pub async fn trash_credential(&self, id: &Uuid) -> Result<bool> {
        self.trash_credential_as(&AuthzPrincipal::LocalSession, AuthzContext::LOCAL, id)
            .await
    }

    /// Principal-aware soft delete (same shape as
    /// [`Self::delete_credential_as`]): the ruling judges the row's concrete
    /// target before the marker moves, so a refusal leaves the credential
    /// exactly where it was.
    pub async fn trash_credential_as(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        id: &Uuid,
    ) -> Result<bool> {
        // The lock gate stays first: a locked vault refuses outright, even for
        // an id that does not exist (no existence oracle).
        self.ensure_unlocked()?;
        let Some(existing) = self.credential_repo.find_by_id(id).await? else {
            return Ok(false);
        };
        self.ensure_authorized_as(
            principal,
            ctx,
            &AuthzResource::Credential {
                identity_id: existing.identity_id,
                credential_type: existing.credential_type.clone(),
            },
            AuthzAction::Delete,
        )
        .await?;
        self.touch_activity();

        let deleted_at = chrono::Utc::now();
        let ok = self
            .credential_repo
            .mark_deleted(id, &deleted_at.to_rfc3339())
            .await?;
        if ok {
            // History shape matches deletion (old_state only): the trash
            // marker is not part of the metadata diff, so the (prev, cur)
            // shape would diff empty and skip the row entirely.
            let mut trashed = existing.clone();
            trashed.deleted_at = Some(deleted_at);
            self.record_credential_history(
                ChangeType::Deleted,
                Some(&trashed),
                None,
                Some("moved to trash".to_string()),
            )
            .await;
            // A soft delete is a `put`: the payload goes out with the op so
            // every device can restore it later. Legacy rows (no per-item key)
            // cannot seal a snapshot, so they keep the local marker and skip
            // the capture — the same best-effort tolerance as `update`.
            if let Some((sealed, item_key)) = self.sync_put_payload_for(&trashed).await {
                self.capture_sync_with_deleted_at(
                    *id,
                    ItemKind::Credential,
                    OpType::Put,
                    Some(sealed),
                    Some(item_key),
                    Some(deleted_at),
                )
                .await;
            }
        }
        self.log_audit(
            AuditAction::CredentialDeleted,
            ResourceType::Credential,
            ok,
            Some(*id),
            Some(existing.identity_id),
            None,
        )
        .await;
        Ok(ok)
    }

    /// List the Trash (metadata only; the caller never sees secrets from here).
    pub async fn list_trashed_credentials(&self) -> Result<Vec<Credential>> {
        self.ensure_unlocked()?;
        self.touch_activity();
        self.credential_repo.list_deleted().await
    }

    /// Restore a trashed credential out of the Trash (DR-11).
    ///
    /// The marker is cleared and a `put` with a higher lamport and **no**
    /// `deleted_at` is captured, so the item revives on every device — including
    /// ones that never pulled the deletion, because the put alone is complete.
    /// A row that is not in the Trash is `NotFound`: restore is not a
    /// write-to-active action.
    pub async fn restore_trashed_credential(&self, id: &Uuid) -> Result<Credential> {
        self.ensure_unlocked()?;
        let Some(existing) = self.credential_repo.find_by_id(id).await? else {
            return Err(PersonaError::NotFound(format!("credential {id} not found")).into());
        };
        if existing.deleted_at.is_none() {
            return Err(
                PersonaError::NotFound(format!("credential {id} is not in the trash")).into(),
            );
        }
        self.ensure_authorized_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &AuthzResource::Credential {
                identity_id: existing.identity_id,
                credential_type: existing.credential_type.clone(),
            },
            AuthzAction::Update,
        )
        .await?;
        self.touch_activity();

        self.credential_repo.clear_deleted(id).await?;
        // Read the row back: `clear_deleted` only flips the marker, and the
        // returned value must reflect the live state (marker cleared).
        let restored =
            self.credential_repo.find_by_id(id).await?.ok_or_else(|| {
                PersonaError::Database("restored credential disappeared".to_string())
            })?;
        // History shape = new_state only (same reason as the trash row: the
        // marker is not part of the metadata diff, so the (prev, cur) shape
        // would diff empty and skip the row entirely).
        self.record_credential_history(
            ChangeType::Restored,
            None,
            Some(&restored),
            Some("restored from trash".to_string()),
        )
        .await;
        self.log_audit(
            AuditAction::CredentialRestored,
            ResourceType::Credential,
            true,
            Some(restored.id),
            Some(restored.identity_id),
            None,
        )
        .await;
        if let Some((sealed, item_key)) = self.sync_put_payload_for(&restored).await {
            self.capture_sync(
                restored.id,
                ItemKind::Credential,
                OpType::Put,
                Some(sealed),
                Some(item_key),
            )
            .await;
        }
        Ok(restored)
    }

    /// Purge a trashed credential permanently (DR-11 "delete forever").
    ///
    /// Behaves like [`Self::delete_credential_as`] (attachments cascade, the
    /// history row and the audit entry are the delete ones) and additionally
    /// removes the locally retained non-tombstone payload rows of the item, so
    /// the ciphertext this device holds is gone and unrecoverable. The
    /// tombstone (`op = delete`) is captured and kept: it blocks an offline old
    /// version from reviving the item.
    pub async fn purge_trashed_credential(&self, id: &Uuid) -> Result<bool> {
        self.ensure_unlocked()?;
        let Some(existing) = self.credential_repo.find_by_id(id).await? else {
            return Ok(false);
        };
        self.ensure_authorized_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &AuthzResource::Credential {
                identity_id: existing.identity_id,
                credential_type: existing.credential_type.clone(),
            },
            AuthzAction::Delete,
        )
        .await?;
        self.touch_activity();

        let _ = self.audit_repo.clear_credential_reference(id).await?;

        // The attachments are sealed under this credential's item key; orphaned
        // blobs could never be decrypted again (same cascade as delete).
        if let Some(manager) = self.attachment_manager.as_ref() {
            let attachments = manager.list_for_credential(id).await?;
            for attachment in attachments {
                if let Err(e) = manager.delete(&attachment.id).await {
                    tracing::warn!(
                        attachment_id = %attachment.id,
                        error = %e,
                        "failed to delete attachment during credential purge"
                    );
                }
            }
        }

        let ok = self.credential_repo.delete(id).await?;
        if ok {
            self.record_credential_history(
                ChangeType::Deleted,
                Some(&existing),
                None,
                Some("purged from trash".to_string()),
            )
            .await;
            self.capture_sync(*id, ItemKind::Credential, OpType::Delete, None, None)
                .await;
            // The tombstone is what keeps an offline old version from reviving
            // the item, so only the retained payload rows of this item go.
            if let Err(e) = crate::storage::sync_repository::SyncRepository::new(self.db.clone())
                .delete_non_tombstone_ops(*id)
                .await
            {
                // Best effort: the vault row is already gone, which is what
                // makes the item unrecoverable locally; the oplog bytes only
                // ever widen the residue window.
                tracing::warn!(credential_id = %id, error = %e, "purge could not clean retained oplog payloads");
            }
        }
        self.log_audit(
            AuditAction::CredentialDeleted,
            ResourceType::Credential,
            ok,
            Some(*id),
            Some(existing.identity_id),
            None,
        )
        .await;
        Ok(ok)
    }
}
