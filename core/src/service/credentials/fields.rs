use super::*;

impl PersonaService {
    /// Structured custom fields of a credential (1Password parity).
    ///
    /// The field list is sealed under the credential's per-item key and
    /// stored as one `metadata` blob, so this needs an unlocked vault.
    /// A credential without the blob has no custom fields.
    pub async fn custom_fields(&self, credential_id: &Uuid) -> Result<Vec<CustomField>> {
        self.ensure_unlocked()?;
        let credential = self
            .credential_repo
            .find_by_id(credential_id)
            .await?
            .ok_or_else(|| {
                PersonaError::InvalidInput(format!("credential {credential_id} not found"))
            })?;
        if credential.deleted_at.is_some() {
            return Err(
                PersonaError::NotFound(format!("credential {credential_id} not found")).into(),
            );
        }
        let Some(blob) = credential.metadata.get(CUSTOM_FIELDS_METADATA_KEY) else {
            return Ok(Vec::new());
        };
        let key = self
            .credential_item_key_for_attachment(credential_id)
            .await?;
        decode_custom_fields(blob, &key)
    }

    /// Replace a credential's structured custom fields (empty list removes
    /// them). Seals under the per-item key into `metadata`, then goes
    /// through the regular update path so item history, audit and sync
    /// capture all see the change.
    pub async fn set_custom_fields(
        &self,
        credential_id: &Uuid,
        fields: Vec<CustomField>,
    ) -> Result<Credential> {
        self.ensure_unlocked()?;
        let mut credential = self
            .credential_repo
            .find_by_id(credential_id)
            .await?
            .ok_or_else(|| {
                PersonaError::InvalidInput(format!("credential {credential_id} not found"))
            })?;
        if credential.deleted_at.is_some() {
            return Err(
                PersonaError::NotFound(format!("credential {credential_id} not found")).into(),
            );
        }

        if fields.is_empty() {
            credential.metadata.remove(CUSTOM_FIELDS_METADATA_KEY);
        } else {
            // Dedup ids so edits stay addressable; labels may repeat.
            let mut seen = std::collections::HashSet::new();
            if !fields.iter().all(|f| seen.insert(f.id.as_str())) {
                return Err(PersonaError::InvalidInput(
                    "custom field ids must be unique".to_string(),
                )
                .into());
            }
            let key = self
                .credential_item_key_for_attachment(credential_id)
                .await?;
            let blob = encode_custom_fields(&fields, &key)?;
            credential
                .metadata
                .insert(CUSTOM_FIELDS_METADATA_KEY.to_string(), blob);
        }

        self.update_credential(&credential).await
    }
}
