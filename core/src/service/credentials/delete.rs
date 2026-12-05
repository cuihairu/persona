use super::*;

impl PersonaService {
    /// Delete a credential
    pub async fn delete_credential(&self, id: &Uuid) -> Result<bool> {
        self.delete_credential_as(&AuthzPrincipal::LocalSession, AuthzContext::LOCAL, id)
            .await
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
        self.touch_activity();

        let _ = self.audit_repo.clear_credential_reference(id).await?;

        // Cascade-delete attachments: they are sealed under this credential's
        // item key, so orphaned blobs could never be decrypted again.
        if let Some(manager) = self.attachment_manager.as_ref() {
            let attachments = manager.list_for_credential(id).await?;
            for attachment in attachments {
                if let Err(e) = manager.delete(&attachment.id).await {
                    tracing::warn!(
                        attachment_id = %attachment.id,
                        error = %e,
                        "failed to delete attachment during credential deletion"
                    );
                }
            }
        }

        let ok = self.credential_repo.delete(id).await?;
        if ok {
            self.record_credential_history(ChangeType::Deleted, Some(&existing), None, None)
                .await;
            self.capture_sync(*id, ItemKind::Credential, OpType::Delete, None, None)
                .await;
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
