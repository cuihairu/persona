use super::*;

impl PersonaService {
    /// Attach a file to a credential
    ///
    /// Encrypted attachments are sealed under the owning credential's
    /// per-item key: the key survives master-password rotation untouched
    /// (rotation only re-wraps it), so the attachment stays decryptable.
    pub async fn attach_file<P: AsRef<Path>>(
        &mut self,
        credential_id: Uuid,
        file_path: P,
        encrypt: bool,
    ) -> Result<Uuid> {
        self.attach_file_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            credential_id,
            file_path,
            encrypt,
        )
        .await
    }

    /// Principal-aware attach (`V1-AUTHZ-005`): the ruling judges the
    /// parent credential before any item-key upgrade or blob write, so a
    /// refusal leaves no state change.
    pub async fn attach_file_as<P: AsRef<Path>>(
        &mut self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        credential_id: Uuid,
        file_path: P,
        encrypt: bool,
    ) -> Result<Uuid> {
        self.ensure_unlocked()?;
        let parent = self
            .credential_repo
            .find_by_id(&credential_id)
            .await?
            .ok_or_else(|| {
                PersonaError::NotFound(format!("credential {credential_id} not found"))
            })?;
        self.ensure_authorized_as(
            principal,
            ctx,
            &AuthzResource::Credential {
                identity_id: parent.identity_id,
                credential_type: parent.credential_type.clone(),
            },
            AuthzAction::Create,
        )
        .await?;

        let manager = self
            .attachment_manager
            .as_ref()
            .ok_or_else(|| PersonaError::Io("Attachment storage not initialized".to_string()))?;

        // Legacy rows (no wrapped key) are upgraded first — see
        // `credential_item_key_for_attachment`. Plaintext attachments skip
        // the key entirely and never trigger the upgrade.
        let mut item_key = if encrypt {
            Some(
                self.credential_item_key_for_attachment(&credential_id)
                    .await?,
            )
        } else {
            None
        };

        let attachment_id = manager
            .store(
                file_path,
                credential_id,
                encrypt,
                item_key.as_ref().map(|k| k.as_slice()),
            )
            .await?;

        if let Some(key) = item_key.as_mut() {
            key.zeroize();
        }

        // Log audit
        self.log_audit(
            AuditAction::CredentialUpdated,
            ResourceType::Credential,
            true,
            Some(credential_id),
            None,
            None,
        )
        .await;

        Ok(attachment_id)
    }

    /// Get all attachments for a credential
    pub async fn get_attachments(&self, credential_id: &Uuid) -> Result<Vec<Attachment>> {
        self.get_attachments_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            credential_id,
        )
        .await
    }

    /// Principal-aware listing (`V1-AUTHZ-005`): judged as a `Read` on the
    /// parent credential. Unknown credentials keep the legacy empty-list
    /// shape (nothing exists to protect).
    pub async fn get_attachments_as(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        credential_id: &Uuid,
    ) -> Result<Vec<Attachment>> {
        self.ensure_unlocked()?;

        let manager = self
            .attachment_manager
            .as_ref()
            .ok_or_else(|| PersonaError::Io("Attachment storage not initialized".to_string()))?;

        if let Some(parent) = self.credential_repo.find_by_id(credential_id).await? {
            if parent.deleted_at.is_some() {
                return Err(PersonaError::NotFound(format!(
                    "credential {credential_id} not found"
                ))
                .into());
            }
            self.ensure_authorized_as(
                principal,
                ctx,
                &AuthzResource::Credential {
                    identity_id: parent.identity_id,
                    credential_type: parent.credential_type.clone(),
                },
                AuthzAction::Read,
            )
            .await?;
        }

        manager.list_for_credential(credential_id).await
    }

    /// Get one attachment's metadata by id (`None` when unknown). The
    /// single-id read accessor the desktop list+find workaround predates —
    /// the bridge gate needs it to resolve the owning credential first.
    pub async fn get_attachment(&self, attachment_id: &Uuid) -> Result<Option<Attachment>> {
        self.get_attachment_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            attachment_id,
        )
        .await
    }

    /// Principal-aware metadata read (`V1-AUTHZ-005`): judged as a `Read`
    /// on the attachment's owning credential. Dangling rows (credential
    /// gone) keep the legacy pass-through.
    pub async fn get_attachment_as(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        attachment_id: &Uuid,
    ) -> Result<Option<Attachment>> {
        self.ensure_unlocked()?;

        let manager = self
            .attachment_manager
            .as_ref()
            .ok_or_else(|| PersonaError::Io("Attachment storage not initialized".to_string()))?;

        let attachment = manager.get(attachment_id).await?;
        if let Some(att) = attachment.as_ref() {
            if let Some(parent) = self.credential_repo.find_by_id(&att.credential_id).await? {
                if parent.deleted_at.is_some() {
                    return Ok(None);
                }
                self.ensure_authorized_as(
                    principal,
                    ctx,
                    &AuthzResource::Credential {
                        identity_id: parent.identity_id,
                        credential_type: parent.credential_type.clone(),
                    },
                    AuthzAction::Read,
                )
                .await?;
            }
        }
        Ok(attachment)
    }

    /// Retrieve attachment content
    ///
    /// Encrypted attachments decrypt with the owning credential's per-item
    /// key — the same key that sealed them at attach time. Attachments
    /// created before this invariant held were sealed with a discarded
    /// random key and are reported as undecryptable.
    pub async fn retrieve_attachment(
        &self,
        attachment_id: &Uuid,
        decrypt: bool,
    ) -> Result<Vec<u8>> {
        self.retrieve_attachment_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            attachment_id,
            decrypt,
        )
        .await
    }

    /// Principal-aware download (`V1-AUTHZ-005`): judged as a `Read` on the
    /// owning credential before any key unwrap or blob read, so a refusal
    /// never touches plaintext.
    pub async fn retrieve_attachment_as(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        attachment_id: &Uuid,
        decrypt: bool,
    ) -> Result<Vec<u8>> {
        self.ensure_unlocked()?;

        let manager = self
            .attachment_manager
            .as_ref()
            .ok_or_else(|| PersonaError::Io("Attachment storage not initialized".to_string()))?;

        // Row-matched gate: resolve the owning credential up-front. Unknown
        // attachments / dangling rows fall through to the legacy error path.
        if let Some(att) = manager.get(attachment_id).await? {
            if let Some(parent) = self.credential_repo.find_by_id(&att.credential_id).await? {
                if parent.deleted_at.is_some() {
                    return Err(PersonaError::NotFound(format!(
                        "attachment {attachment_id} not found"
                    ))
                    .into());
                }
                self.ensure_authorized_as(
                    principal,
                    ctx,
                    &AuthzResource::Credential {
                        identity_id: parent.identity_id,
                        credential_type: parent.credential_type.clone(),
                    },
                    AuthzAction::Read,
                )
                .await?;
            }
        }

        let mut item_key = if decrypt {
            match manager.get(attachment_id).await? {
                Some(attachment) if attachment.is_encrypted => {
                    let credential = self
                        .credential_repo
                        .find_by_id(&attachment.credential_id)
                        .await?
                        .ok_or_else(|| {
                            PersonaError::InvalidInput(format!(
                                "credential {} not found for attachment",
                                attachment.credential_id
                            ))
                        })?;
                    let wrapped = credential.wrapped_item_key.as_ref().ok_or_else(|| {
                        PersonaError::CryptographicError(
                            "attachment predates item-key sealing and cannot be decrypted"
                                .to_string(),
                        )
                    })?;
                    let master_encryption = self.get_master_encryption_service()?;
                    Some(
                        KeyHierarchy::new(master_encryption)
                            .unwrap_item_key(wrapped)
                            .map_err(|e| {
                                PersonaError::CryptographicError(format!(
                                    "Failed to unwrap item key for attachment: {e}"
                                ))
                            })?,
                    )
                }
                // Plaintext attachment (or missing metadata): the blob layer
                // ignores the key when `is_encrypted` is false.
                _ => None,
            }
        } else {
            None
        };

        let content = manager
            .retrieve(
                attachment_id,
                decrypt,
                item_key.as_ref().map(|k| k.as_slice()),
            )
            .await?;

        if let Some(key) = item_key.as_mut() {
            key.zeroize();
        }
        Ok(content)
    }

    /// Save attachment content to a file
    pub async fn save_attachment<P: AsRef<Path>>(
        &self,
        attachment_id: &Uuid,
        output_path: P,
        decrypt: bool,
    ) -> Result<()> {
        self.save_attachment_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            attachment_id,
            output_path,
            decrypt,
        )
        .await
    }

    /// Principal-aware export-to-file (`V1-AUTHZ-005`): the ruling runs in
    /// [`Self::retrieve_attachment_as`] before any byte is written to disk.
    pub async fn save_attachment_as<P: AsRef<Path>>(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        attachment_id: &Uuid,
        output_path: P,
        decrypt: bool,
    ) -> Result<()> {
        let content = self
            .retrieve_attachment_as(principal, ctx, attachment_id, decrypt)
            .await?;

        use crate::storage::FileSystem;
        FileSystem::write(output_path, &content).await?;

        Ok(())
    }

    /// Delete an attachment
    pub async fn delete_attachment(&mut self, attachment_id: &Uuid) -> Result<()> {
        self.delete_attachment_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            attachment_id,
        )
        .await
    }

    /// Principal-aware delete (`V1-AUTHZ-005`): judged as a `Delete` on the
    /// owning credential before the blob is removed.
    pub async fn delete_attachment_as(
        &mut self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        attachment_id: &Uuid,
    ) -> Result<()> {
        self.ensure_unlocked()?;

        let manager = self
            .attachment_manager
            .as_ref()
            .ok_or_else(|| PersonaError::Io("Attachment storage not initialized".to_string()))?;

        if let Some(att) = manager.get(attachment_id).await? {
            if let Some(parent) = self.credential_repo.find_by_id(&att.credential_id).await? {
                if parent.deleted_at.is_some() {
                    return Err(PersonaError::NotFound(format!(
                        "attachment {attachment_id} not found"
                    ))
                    .into());
                }
                self.ensure_authorized_as(
                    principal,
                    ctx,
                    &AuthzResource::Credential {
                        identity_id: parent.identity_id,
                        credential_type: parent.credential_type.clone(),
                    },
                    AuthzAction::Delete,
                )
                .await?;
            }
        }

        manager.delete(attachment_id).await?;

        // Log audit
        self.log_audit(
            AuditAction::CredentialUpdated,
            ResourceType::Credential,
            true,
            None,
            None,
            None,
        )
        .await;

        Ok(())
    }

    /// Credential ids with at least one active attachment (device-local
    /// Documents sidebar bucket — attachment blobs do not sync in v1, so
    /// this intentionally stays a per-device view). When an active identity
    /// is given the list is scoped to that identity's credentials, matching
    /// the wrong_identity gate on the other attachment commands.
    pub async fn list_attachment_item_ids(&self, identity_id: Option<&Uuid>) -> Result<Vec<Uuid>> {
        let manager = self
            .attachment_manager
            .as_ref()
            .ok_or_else(|| PersonaError::Io("Attachment storage not initialized".to_string()))?;

        match identity_id {
            Some(id) => {
                manager
                    .list_credential_ids_with_attachments_for_identity(id)
                    .await
            }
            None => manager.list_credential_ids_with_attachments().await,
        }
    }

    /// Get attachment storage statistics
    pub async fn get_attachment_stats(&self) -> Result<AttachmentStats> {
        let manager = self
            .attachment_manager
            .as_ref()
            .ok_or_else(|| PersonaError::Io("Attachment storage not initialized".to_string()))?;

        manager.get_stats().await
    }
}
