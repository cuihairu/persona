use super::*;

/// Optional metadata persisted together with a new credential's encrypted payload.
#[derive(Debug, Default)]
pub struct NewCredentialMetadata {
    pub url: Option<String>,
    pub username: Option<String>,
    pub notes: Option<String>,
    pub tags: Vec<String>,
    pub metadata: HashMap<String, String>,
    pub is_favorite: bool,
}

impl PersonaService {
    /// Create a new credential
    pub async fn create_credential(
        &self,
        identity_id: Uuid,
        name: String,
        credential_type: CredentialType,
        security_level: SecurityLevel,
        credential_data: &CredentialData,
    ) -> Result<Credential> {
        self.create_credential_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            identity_id,
            name,
            credential_type,
            security_level,
            credential_data,
        )
        .await
    }

    /// Principal-aware create (`V1-AUTHZ-004`): the concrete target
    /// (identity + type) is judged by the unified ruling before any key
    /// material is derived or any row is written, so a refusal leaves no
    /// state change.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_credential_as(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        identity_id: Uuid,
        name: String,
        credential_type: CredentialType,
        security_level: SecurityLevel,
        credential_data: &CredentialData,
    ) -> Result<Credential> {
        self.create_credential_with_metadata_as(
            principal,
            ctx,
            identity_id,
            name,
            credential_type,
            security_level,
            credential_data,
            NewCredentialMetadata::default(),
        )
        .await
    }

    /// Create and persist a complete local credential in one write.
    pub async fn create_credential_with_metadata(
        &self,
        identity_id: Uuid,
        name: String,
        credential_type: CredentialType,
        security_level: SecurityLevel,
        credential_data: &CredentialData,
        metadata: NewCredentialMetadata,
    ) -> Result<Credential> {
        self.create_credential_with_metadata_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            identity_id,
            name,
            credential_type,
            security_level,
            credential_data,
            metadata,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_credential_with_metadata_as(
        &self,
        principal: &AuthzPrincipal,
        ctx: AuthzContext,
        identity_id: Uuid,
        name: String,
        credential_type: CredentialType,
        security_level: SecurityLevel,
        credential_data: &CredentialData,
        metadata: NewCredentialMetadata,
    ) -> Result<Credential> {
        self.ensure_authorized_as(
            principal,
            ctx,
            &AuthzResource::Credential {
                identity_id,
                credential_type: credential_type.clone(),
            },
            AuthzAction::Create,
        )
        .await?;
        self.ensure_unlocked()?;
        self.touch_activity();
        let master_encryption = self.get_master_encryption_service()?;
        let hierarchy = KeyHierarchy::new(master_encryption);

        // Serialize and encrypt the credential data
        let plaintext = credential_data.to_bytes().map_err(|e| {
            PersonaError::CryptographicError(format!("Failed to serialize credential data: {}", e))
        })?;

        let (envelope, item_key) = hierarchy.encrypt_with_new_item_key_revealed(&plaintext)?;

        let mut credential = Credential::new(
            identity_id,
            name,
            credential_type,
            security_level,
            envelope.ciphertext,
            Some(envelope.wrapped_key),
        );

        credential.url = metadata.url;
        // Normalize like update does: trim, and an all-whitespace username means
        // "no username" so create and edit-clear land in the same stored state.
        credential.username = metadata
            .username
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty());
        credential.notes = metadata.notes;
        credential.tags = metadata.tags;
        credential.metadata = metadata.metadata;
        credential.is_favorite = metadata.is_favorite;

        let created = self.credential_repo.create(&credential).await?;
        self.log_audit(
            AuditAction::CredentialCreated,
            ResourceType::Credential,
            true,
            Some(created.id),
            Some(identity_id),
            None,
        )
        .await;
        self.record_credential_history(ChangeType::Created, None, Some(&created), None)
            .await;
        // Sync payload = a sealed full item snapshot (metadata + CredentialData) — same item key
        // as the primary's `encrypted_data`, two different ciphertexts (see the `sync::snapshot`
        // module docs). A seal failure only skips the capture and never affects the primary write.
        match SyncItemSnapshot::from_credential(&created, credential_data).seal(&item_key) {
            Ok(sealed) => {
                self.capture_sync(
                    created.id,
                    ItemKind::Credential,
                    OpType::Put,
                    Some(sealed),
                    Some(item_key),
                )
                .await;
            }
            Err(e) => tracing::warn!(
                credential_id = %created.id,
                error = %e,
                "sync snapshot seal failed; capture skipped"
            ),
        }
        Ok(created)
    }
}
