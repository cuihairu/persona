use super::*;

impl PersonaService {
    /// List deleted credential metadata without exposing sealed or secret fields.
    pub async fn list_deleted_credentials(
        &self,
        identity_id: Option<Uuid>,
    ) -> Result<Vec<crate::models::DeletedCredentialSummary>> {
        self.ensure_unlocked()?;
        self.purge_expired_credential_trash().await?;
        let mut results = Vec::new();
        for credential in self.credential_repo.list_all().await? {
            let Some(deleted_at) = credential.deleted_at else { continue };
            if identity_id.is_some_and(|scope| scope != credential.identity_id) { continue; }
            self.ensure_authorized_as(
                &AuthzPrincipal::LocalSession,
                AuthzContext::LOCAL,
                &AuthzResource::Credential { identity_id: credential.identity_id, credential_type: credential.credential_type.clone() },
                AuthzAction::Read,
            ).await?;
            results.push(crate::models::DeletedCredentialSummary {
                id: credential.id,
                identity_id: credential.identity_id,
                name: credential.name,
                credential_type: credential.credential_type,
                deleted_at,
                expires_at: deleted_at + chrono::Duration::days(crate::models::CREDENTIAL_TRASH_RETENTION_DAYS),
            });
        }
        results.sort_by_key(|row| std::cmp::Reverse(row.deleted_at));
        Ok(results)
    }

    /// Restore a soft-deleted credential. Repeated or expired restores return false.
    pub async fn restore_deleted_credential(&self, id: &Uuid) -> Result<bool> {
        self.ensure_unlocked()?;
        let Some(existing) = self.credential_repo.find_by_id(id).await? else { return Ok(false) };
        let Some(deleted_at) = existing.deleted_at else { return Ok(false) };
        let expires_at = deleted_at + chrono::Duration::days(crate::models::CREDENTIAL_TRASH_RETENTION_DAYS);
        if expires_at <= chrono::Utc::now() {
            self.purge_expired_credential_trash().await?;
            return Ok(false);
        }
        self.ensure_authorized_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &AuthzResource::Credential { identity_id: existing.identity_id, credential_type: existing.credential_type.clone() },
            AuthzAction::Update,
        ).await?;
        self.touch_activity();
        let mut restored = existing.clone();
        restored.deleted_at = None;
        restored.touch();
        let updated = self.credential_repo.update(&restored).await?;
        self.record_credential_history(ChangeType::Restored, Some(&existing), Some(&updated), None).await;
        self.log_audit(AuditAction::CredentialRestored, ResourceType::Credential, true, Some(*id), Some(updated.identity_id), None).await;
        if let Some((ciphertext, item_key)) = self.sync_put_payload_for(&updated).await {
            self.capture_sync(*id, ItemKind::Credential, OpType::Put, Some(ciphertext), Some(item_key)).await;
        }
        Ok(true)
    }

    /// Delete a credential
    pub async fn delete_credential(&self, id: &Uuid) -> Result<bool> {
        self.delete_credential_as(&AuthzPrincipal::LocalSession, AuthzContext::LOCAL, id)
            .await
    }

    /// Permanently remove entries whose 30-day recycle-bin retention elapsed.
    /// Call this before listing the trash or restoring an entry. If attachment
    /// storage is not initialized while a purged entry owns blobs, fail closed
    /// and keep the credential row so the purge can be retried later.
    pub async fn purge_expired_credential_trash(&self) -> Result<usize> {
        self.ensure_unlocked()?;
        self.touch_activity();
        let cutoff = chrono::Utc::now() - chrono::Duration::days(30);
        let expired = self
            .credential_repo
            .list_all()
            .await?
            .into_iter()
            .filter(|credential| {
                credential
                    .deleted_at
                    .is_some_and(|deleted_at| deleted_at <= cutoff)
            })
            .collect::<Vec<_>>();

        let mut purged = 0;
        for credential in expired {
            let attachment_count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM attachments WHERE credential_id = ?")
                    .bind(credential.id.to_string())
                    .fetch_one(self.db.pool())
                    .await
                    .map_err(|e| PersonaError::Database(e.to_string()))?;
            if attachment_count > 0 {
                let manager = self.attachment_manager.as_ref().ok_or_else(|| {
                    PersonaError::Io(format!(
                        "attachment storage must be initialized before purging credential {}",
                        credential.id
                    ))
                })?;
                let attachments = manager.list_all_for_credential(&credential.id).await?;
                if attachments.len() as i64 != attachment_count {
                    return Err(PersonaError::Database(format!(
                        "attachment rows changed while purging credential {}",
                        credential.id
                    ))
                    .into());
                }
                for attachment in attachments {
                    manager.delete(&attachment.id).await?;
                }
            }

            let _ = self
                .audit_repo
                .clear_credential_reference(&credential.id)
                .await?;
            self.change_history_repo
                .delete_entity_history(crate::models::EntityType::Credential, &credential.id)
                .await?;
            if self.credential_repo.delete(&credential.id).await? {
                self.capture_sync(
                    credential.id,
                    ItemKind::Credential,
                    OpType::Delete,
                    None,
                    None,
                )
                .await;
                self.log_audit(
                    AuditAction::CredentialDeleted,
                    ResourceType::Credential,
                    true,
                    Some(credential.id),
                    Some(credential.identity_id),
                    None,
                )
                .await;
                purged += 1;
            }
        }
        Ok(purged)
    }

    /// Principal-aware delete (`V1-AUTHZ-004`): the ruling judges the row's
    /// concrete target before any cascade starts, so a refusal leaves the
    /// credential, its attachments and its audit references untouched.
    pub async fn delete_credential_as(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        id: &Uuid,
    ) -> Result<bool> {
        // The lock gate stays first: a locked vault refuses the operation
        // outright, even for an id that does not exist (no existence oracle).
        self.ensure_unlocked()?;
        // Fetch the credential up-front so we can detach audit logs and keep useful context.
        let existing = self.credential_repo.find_by_id(id).await?;
        let Some(existing) = existing else {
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
        if existing.deleted_at.is_some() {
            return Ok(false);
        }
        self.touch_activity();

        // A normal delete is a reversible lifecycle transition. Keep the
        // ciphertext, wrapped item key, history and attachment bodies intact.
        let mut trashed = existing.clone();
        if trashed.wrapped_item_key.is_none() {
            // Pre-item-key credentials cannot be represented in the sync
            // snapshot envelope yet. Upgrade their existing ciphertext in
            // place (the secret plaintext stays inside Core) so soft deletion
            // still propagates as a reversible Put rather than a hard tombstone.
            let plaintext = self.decrypt_credential(&existing)?.to_bytes()?;
            let master = self.get_master_encryption_service()?;
            let envelope = KeyHierarchy::new(master)
                .encrypt_with_new_item_key_revealed(&plaintext)?
                .0;
            trashed.encrypted_data = envelope.ciphertext;
            trashed.wrapped_item_key = Some(envelope.wrapped_key);
        }
        trashed.deleted_at = Some(chrono::Utc::now());
        trashed.touch();
        self.credential_repo.update(&trashed).await?;
        self.record_credential_history(ChangeType::Deleted, Some(&existing), None, None)
            .await;
        if let Some((ciphertext, item_key)) = self.sync_put_payload_for(&trashed).await {
            self.capture_sync(
                *id,
                ItemKind::Credential,
                OpType::Put,
                Some(ciphertext),
                Some(item_key),
            )
            .await;
        }
        let ok = true;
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
