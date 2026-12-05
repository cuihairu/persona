use super::*;

impl PersonaService {
    /// Item history (1Password parity): credential change snapshot, containing only plaintext
    /// metadata fields.
    /// `encrypted_data` / `wrapped_item_key` never enter a snapshot.
    pub(crate) fn credential_meta_snapshot(credential: &Credential) -> serde_json::Value {
        serde_json::json!({
            "name": credential.name,
            "credential_type": credential.credential_type.to_string(),
            "security_level": credential.security_level.to_string(),
            "username": credential.username,
            "url": credential.url,
            "notes": credential.notes,
            "tags": credential.tags,
            "is_favorite": credential.is_favorite,
            "is_active": credential.is_active,
        })
    }

    /// Apply a snapshot written by [`Self::credential_meta_snapshot`] back onto the credential's
    /// metadata (for restore-to-version). Fields are set only after the whole snapshot validates,
    /// so a bad snapshot is never half-applied; secret fields (`encrypted_data` /
    /// `wrapped_item_key`) are not in the snapshot and stay as they are.
    pub(crate) fn apply_meta_snapshot(
        credential: &mut Credential,
        snapshot: &serde_json::Value,
    ) -> Result<()> {
        let obj = snapshot.as_object().ok_or_else(|| {
            PersonaError::InvalidInput("history snapshot is not an object".to_string())
        })?;
        let required_str = |key: &str| -> Result<String> {
            obj.get(key)
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .ok_or_else(|| {
                    PersonaError::InvalidInput(format!("history snapshot missing field {key}"))
                        .into()
                })
        };
        let optional_str = |key: &str| -> Option<String> {
            obj.get(key).and_then(|v| v.as_str()).map(str::to_string)
        };

        let name = required_str("name")?;
        let credential_type = required_str("credential_type")?
            .parse::<CredentialType>()
            .map_err(PersonaError::InvalidInput)?;
        let security_level = required_str("security_level")?
            .parse::<SecurityLevel>()
            .map_err(PersonaError::InvalidInput)?;
        let tags = match obj.get("tags") {
            Some(serde_json::Value::Array(items)) => {
                let mut tags = Vec::with_capacity(items.len());
                for item in items {
                    tags.push(item.as_str().map(str::to_string).ok_or_else(|| {
                        PersonaError::InvalidInput(
                            "history snapshot tag is not a string".to_string(),
                        )
                    })?);
                }
                tags
            }
            _ => {
                return Err(PersonaError::InvalidInput(
                    "history snapshot missing field tags".to_string(),
                )
                .into())
            }
        };
        let is_favorite = obj
            .get("is_favorite")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| {
                PersonaError::InvalidInput("history snapshot missing field is_favorite".to_string())
            })?;
        let is_active = obj
            .get("is_active")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| {
                PersonaError::InvalidInput("history snapshot missing field is_active".to_string())
            })?;

        credential.name = name;
        credential.credential_type = credential_type;
        credential.security_level = security_level;
        credential.username = optional_str("username");
        credential.url = optional_str("url");
        credential.notes = optional_str("notes");
        credential.tags = tags;
        credential.is_favorite = is_favorite;
        credential.is_active = is_active;
        Ok(())
    }

    /// Field-level metadata diff; a ciphertext change records only a placeholder marker (history
    /// shows the fact "the password was rotated" but never the content — matching 1Password's
    /// history display).
    pub(crate) fn diff_credential_metadata(
        old: &Credential,
        new: &Credential,
    ) -> Vec<(&'static str, String, String)> {
        let mut changes = Vec::new();
        let mut push = |field: &'static str, o: String, n: String| {
            if o != n {
                changes.push((field, o, n));
            }
        };
        push("name", old.name.clone(), new.name.clone());
        push(
            "credential_type",
            old.credential_type.to_string(),
            new.credential_type.to_string(),
        );
        push(
            "security_level",
            old.security_level.to_string(),
            new.security_level.to_string(),
        );
        push(
            "username",
            old.username.clone().unwrap_or_default(),
            new.username.clone().unwrap_or_default(),
        );
        push(
            "url",
            old.url.clone().unwrap_or_default(),
            new.url.clone().unwrap_or_default(),
        );
        push(
            "notes",
            old.notes.clone().unwrap_or_default(),
            new.notes.clone().unwrap_or_default(),
        );
        push("tags", old.tags.join(","), new.tags.join(","));
        push(
            "is_favorite",
            old.is_favorite.to_string(),
            new.is_favorite.to_string(),
        );
        push(
            "is_active",
            old.is_active.to_string(),
            new.is_active.to_string(),
        );
        if old.encrypted_data != new.encrypted_data {
            changes.push((
                "encrypted_data",
                "<encrypted>".to_string(),
                "<encrypted>".to_string(),
            ));
        }
        changes
    }
}
