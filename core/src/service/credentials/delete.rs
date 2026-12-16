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
        if existing.deleted_at.is_some() {
            return Ok(false);
        }
        self.touch_activity();

        // A normal delete is a reversible lifecycle transition. Keep the
        // ciphertext, wrapped item key, history and attachment bodies intact.
        let mut trashed = existing.clone();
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
