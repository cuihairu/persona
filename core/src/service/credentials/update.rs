use super::*;

impl PersonaService {
    /// Update a credential
    pub async fn update_credential(&self, credential: &Credential) -> Result<Credential> {
        self.update_credential_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            credential,
        )
        .await
    }

    /// Principal-aware metadata edit (`V1-AUTHZ-004`): the ruling judges the
    /// row's concrete target before the write, so a refusal changes nothing
    /// (no row write, no history record, no audit entry).
    pub async fn update_credential_as(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        credential: &Credential,
    ) -> Result<Credential> {
        // The lock gate stays first: a locked vault refuses the operation
        // outright, even for an id that does not exist (no existence oracle).
        self.ensure_unlocked()?;
        let existing_row = self
            .credential_repo
            .find_by_id(&credential.id)
            .await?
            .ok_or_else(|| {
                PersonaError::NotFound(format!("credential {} not found", credential.id))
            })?;
        if existing_row.deleted_at.is_some() {
            return Err(
                PersonaError::NotFound(format!("credential {} not found", credential.id)).into(),
            );
        }
        self.ensure_authorized_as(
            principal,
            ctx,
            &AuthzResource::Credential {
                identity_id: existing_row.identity_id,
                credential_type: existing_row.credential_type.clone(),
            },
            AuthzAction::Update,
        )
        .await?;
        self.touch_activity();
        // Item history needs the pre-change snapshot for the field-level diff
        let existing = self.credential_repo.find_by_id(&credential.id).await?;
        let updated = self.credential_repo.update(credential).await?;
        if let Some(old) = existing.as_ref() {
            self.record_credential_history(ChangeType::Updated, Some(old), Some(&updated), None)
                .await;
        }
        self.log_audit(
            AuditAction::CredentialUpdated,
            ResourceType::Credential,
            true,
            Some(updated.id),
            Some(updated.identity_id),
            None,
        )
        .await;
        // Metadata edits also go into sync (the snapshot covers all metadata fields); legacy rows
        // are detected by the helper and skipped.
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

    /// Replace a credential's encrypted payload (edit secret data).
    ///
    /// Re-seals the new payload under the credential's **existing** item key —
    /// never a fresh one: attachments are sealed with that same key, so a new
    /// key would render them permanently undecryptable. The row's
    /// `wrapped_item_key` bytes are left untouched. Legacy rows (no wrapped
    /// key) are upgraded to a per-item key on edit, mirroring the attachment
    /// path. Gated like [`Self::get_credential_data`] (editing secret data is
    /// at least as sensitive as reading it) and recorded as an item-history
    /// `Updated` row plus an audit entry.
    pub async fn update_credential_data(
        &self,
        credential_id: &Uuid,
        credential_data: &CredentialData,
    ) -> Result<Credential> {
        self.update_credential_data_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            credential_id,
            credential_data,
        )
        .await
    }

    /// Principal-aware secret edit (`V1-AUTHZ-003`): same row-matched
    /// resource-level gate as [`Self::get_credential_data_as`], with the
    /// `Use` action — the gate fires before any write or history record.
    pub async fn update_credential_data_as(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        credential_id: &Uuid,
        credential_data: &CredentialData,
    ) -> Result<Credential> {
        self.update_credential_data_versioned_as(
            principal,
            ctx,
            credential_id,
            credential_data,
            None,
        )
        .await
    }

    /// Replace a credential payload only if it still has the version observed
    /// before a long-running external operation, such as OAuth refresh.
    pub async fn update_credential_data_if_version(
        &self,
        credential_id: &Uuid,
        expected_updated_at: &chrono::DateTime<chrono::Utc>,
        credential_data: &CredentialData,
    ) -> Result<Credential> {
        self.update_credential_data_versioned_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            credential_id,
            credential_data,
            Some(expected_updated_at),
        )
        .await
    }

    async fn update_credential_data_versioned_as(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        credential_id: &Uuid,
        credential_data: &CredentialData,
        expected_updated_at: Option<&chrono::DateTime<chrono::Utc>>,
    ) -> Result<Credential> {
        // The lock gate stays first: a locked vault refuses the operation
        // outright, even for an id that does not exist (no existence oracle).
        if matches!(principal, AuthzPrincipal::LocalSession) {
            self.ensure_unlocked()?;
        }
        let existing_row = self
            .credential_repo
            .find_by_id(credential_id)
            .await?
            .ok_or_else(|| {
                PersonaError::NotFound(format!("credential {credential_id} not found"))
            })?;
        if existing_row.deleted_at.is_some() {
            return Err(
                PersonaError::NotFound(format!("credential {credential_id} not found")).into(),
            );
        }
        self.ensure_authorized_as(
            principal,
            ctx,
            &AuthzResource::Credential {
                identity_id: existing_row.identity_id,
                credential_type: existing_row.credential_type.clone(),
            },
            AuthzAction::Use,
        )
        .await?;
        self.touch_activity();

        let mut credential = self
            .credential_repo
            .find_by_id(credential_id)
            .await?
            .ok_or_else(|| {
                PersonaError::InvalidInput(format!("credential {credential_id} not found"))
            })?;
        let existing = credential.clone();
        if expected_updated_at.is_some_and(|version| version != &existing.updated_at) {
            return Err(PersonaError::ConcurrentConflict(
                "credential changed while an external authorization operation was running".into(),
            )
            .into());
        }

        let plaintext = credential_data.to_bytes().map_err(|e| {
            PersonaError::CryptographicError(format!("Failed to serialize credential data: {}", e))
        })?;
        let master_encryption = self.get_master_encryption_service()?;
        let hierarchy = KeyHierarchy::new(master_encryption);

        let (new_ciphertext, new_wrapped_key, sync_item_key) =
            match credential.wrapped_item_key.as_ref() {
                Some(wrapped) => {
                    // Re-seal with the existing item key; the wrapped key bytes stay put (the attachment invariant).
                    let item_key = hierarchy.unwrap_item_key(wrapped)?;
                    let ciphertext = hierarchy.encrypt_with_item_key(&item_key, &plaintext)?;
                    (ciphertext, None, Zeroizing::new(item_key))
                }
                None => {
                    // Legacy row (payload sealed directly with the master key): upgrade to a
                    // per-item key on edit, the same pattern as the attachment sealing path, so it
                    // no longer depends on legacy decryption after a password rotation.
                    let (envelope, item_key) =
                        hierarchy.encrypt_with_new_item_key_revealed(&plaintext)?;
                    (envelope.ciphertext, Some(envelope.wrapped_key), item_key)
                }
            };
        credential.encrypted_data = new_ciphertext;
        if let Some(wrapped) = new_wrapped_key {
            credential.wrapped_item_key = Some(wrapped);
            tracing::info!(credential_id = %credential.id, "legacy credential upgraded to per-item key on edit");
        }
        credential.touch();

        let updated = if let Some(version) = expected_updated_at {
            if !self
                .credential_repo
                .update_payload_if_version(&credential, version)
                .await?
            {
                return Err(PersonaError::ConcurrentConflict(
                    "credential changed while an external authorization operation was running"
                        .into(),
                )
                .into());
            }
            credential.clone()
        } else {
            self.credential_repo.update(&credential).await?
        };
        self.record_credential_history(ChangeType::Updated, Some(&existing), Some(&updated), None)
            .await;
        // Sync payload = a sealed full item snapshot (same as create; the same item key).
        match SyncItemSnapshot::from_credential(&updated, credential_data).seal(&sync_item_key) {
            Ok(sealed) => {
                self.capture_sync(
                    updated.id,
                    ItemKind::Credential,
                    OpType::Put,
                    Some(sealed),
                    Some(sync_item_key),
                )
                .await;
            }
            Err(e) => tracing::warn!(
                credential_id = %updated.id,
                error = %e,
                "sync snapshot seal failed; capture skipped"
            ),
        }
        self.log_audit(
            AuditAction::CredentialUpdated,
            ResourceType::Credential,
            true,
            Some(updated.id),
            Some(updated.identity_id),
            None,
        )
        .await;
        self.update_sensitive_auto_lock_activity().await?;
        Ok(updated)
    }
}
