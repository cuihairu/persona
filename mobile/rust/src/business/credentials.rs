use super::*;

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct CreateCredentialPayload {
    identity_id: Uuid,
    name: String,
    credential_type: CredentialType,
    security_level: SecurityLevel,
    /// Externally tagged enum: {"Password": {...}} / {"TwoFactor": {...}} / …
    credential_data: CredentialData,
}

/// Creates a credential (the plaintext payload is wrapped in the encryption
/// envelope here; the key never leaves the Rust side).
///
/// # Safety
/// `payload` must be a valid null-terminated UTF-8 JSON string pointer.
#[no_mangle]
pub unsafe extern "C" fn persona_credential_create(payload: *const c_char) -> *mut c_char {
    let parsed = unsafe { parse_payload::<CreateCredentialPayload>(payload) };
    let payload = match parsed {
        Ok(p) => p,
        Err(e) => return err_envelope(&e),
    };
    runtime::block_on(async move {
        let guard = match service_guard().await {
            Ok(g) => g,
            Err(e) => return err_envelope(&e),
        };
        let service = guard.as_ref().expect("service_guard ensures Some");
        match service
            .create_credential(
                payload.identity_id,
                payload.name,
                payload.credential_type,
                payload.security_level,
                &payload.credential_data,
            )
            .await
        {
            Ok(created) => ok_envelope(&created),
            Err(e) => err_envelope(&format!("Failed to create credential: {}", e)),
        }
    })
}

/// Mobile-face variant of [`persona_credential_create`] (`MOBILE-ANDROID-001`):
/// `identity_id` is optional — when absent the first identity is used, and a
/// vault with no identities gets a default "默认分身" (Personal) provisioned
/// first. The phone UI has no identity-management screen, so entry creation
/// must be self-contained; desktop flows keep using the strict variant.
///
/// # Safety
/// `payload` must be a valid null-terminated UTF-8 JSON string pointer.
#[no_mangle]
pub unsafe extern "C" fn persona_credential_create_auto(payload: *const c_char) -> *mut c_char {
    #[derive(serde::Deserialize)]
    struct AutoPayload {
        identity_id: Option<Uuid>,
        name: String,
        credential_type: CredentialType,
        security_level: SecurityLevel,
        /// Externally tagged enum: {"Password": {...}} / {"TwoFactor": {...}} / …
        credential_data: CredentialData,
    }
    let parsed = unsafe { parse_payload::<AutoPayload>(payload) };
    let payload = match parsed {
        Ok(p) => p,
        Err(e) => return err_envelope(&e),
    };
    runtime::block_on(async move {
        let guard = match service_guard().await {
            Ok(g) => g,
            Err(e) => return err_envelope(&e),
        };
        let service = guard.as_ref().expect("service_guard ensures Some");
        let identity_id = match payload.identity_id {
            Some(id) => id,
            None => match service.get_identities().await {
                Ok(list) if !list.is_empty() => list[0].id,
                Ok(_) => match service
                    .create_identity_full(Identity::new(
                        "默认分身".to_owned(),
                        IdentityType::Personal,
                    ))
                    .await
                {
                    Ok(created) => created.id,
                    Err(e) => {
                        return err_envelope(&format!(
                            "Failed to create the default identity: {}",
                            e
                        ))
                    }
                },
                Err(e) => return err_envelope(&format!("Failed to list identities: {}", e)),
            },
        };
        match service
            .create_credential(
                identity_id,
                payload.name,
                payload.credential_type,
                payload.security_level,
                &payload.credential_data,
            )
            .await
        {
            Ok(created) => ok_envelope(&created),
            Err(e) => err_envelope(&format!("Failed to create credential: {}", e)),
        }
    })
}

/// Lists all credentials for an identity (metadata only, no decrypted payload).
///
/// # Safety
/// `identity_id` must be a valid null-terminated UTF-8 UUID string pointer.
#[no_mangle]
pub unsafe extern "C" fn persona_credential_list(identity_id: *const c_char) -> *mut c_char {
    let id = match unsafe { parse_uuid(identity_id) } {
        Ok(v) => v,
        Err(e) => return err_envelope(&e),
    };
    runtime::block_on(async move {
        let guard = match service_guard().await {
            Ok(g) => g,
            Err(e) => return err_envelope(&e),
        };
        match guard
            .as_ref()
            .expect("service_guard ensures Some")
            .get_credentials_for_identity(&id)
            .await
        {
            Ok(list) => ok_envelope(&list),
            Err(e) => err_envelope(&format!("Failed to list credentials: {}", e)),
        }
    })
}

/// Decrypts and returns the credential payload (externally tagged JSON;
/// sensitive operation, gated by REAUTH). On absence, returns the error
/// envelope "Credential not found".
///
/// # Safety
/// `credential_id` must be a valid null-terminated UTF-8 UUID string pointer.
#[no_mangle]
pub unsafe extern "C" fn persona_credential_data(credential_id: *const c_char) -> *mut c_char {
    let id = match unsafe { parse_uuid(credential_id) } {
        Ok(v) => v,
        Err(e) => return err_envelope(&e),
    };
    runtime::block_on(async move {
        let guard = match service_guard().await {
            Ok(g) => g,
            Err(e) => return err_envelope(&e),
        };
        let service = guard.as_ref().expect("service_guard ensures Some");
        let data = match service.get_credential_data(&id).await {
            Ok(d) => d,
            Err(e) => return err_envelope(&format!("Failed to get credential data: {}", e)),
        };
        match data {
            Some(d) => ok_envelope(&d),
            None => err_envelope("Credential not found"),
        }
    })
}

/// Deletes a credential (data is a boolean indicating whether it was deleted).
///
/// # Safety
/// `credential_id` must be a valid null-terminated UTF-8 UUID string pointer.
#[no_mangle]
pub unsafe extern "C" fn persona_credential_delete(credential_id: *const c_char) -> *mut c_char {
    let id = match unsafe { parse_uuid(credential_id) } {
        Ok(v) => v,
        Err(e) => return err_envelope(&e),
    };
    runtime::block_on(async move {
        let guard = match service_guard().await {
            Ok(g) => g,
            Err(e) => return err_envelope(&e),
        };
        match guard
            .as_ref()
            .expect("service_guard ensures Some")
            .delete_credential(&id)
            .await
        {
            Ok(deleted) => ok_envelope(&deleted),
            Err(e) => err_envelope(&format!("Failed to delete credential: {}", e)),
        }
    })
}

#[derive(serde::Deserialize)]
struct UpdateCredentialPayload {
    credential_id: Uuid,
    #[serde(default)]
    name: Option<String>,
    /// Empty string clears the field (null / absent leaves it unchanged) —
    /// the same contract as the desktop `UpdateCredentialRequest`.
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    /// Full replacement list (an empty array clears the tags).
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    is_favorite: Option<bool>,
    /// Preset enum name (Critical/High/Medium/Low); unrecognized names fail
    /// loudly through the JSON deserializer instead of silently keeping the
    /// old level.
    #[serde(default)]
    security_level: Option<SecurityLevel>,
}

/// Updates a credential's metadata (name/URL/username/notes/tags/favorite/
/// security level). Only the provided fields change; the encrypted payload
/// is untouched (secret edits go through `persona_credential_update_data`).
/// The recommended flow is list → patch the wanted fields → send back.
///
/// # Safety
/// `payload` must be a valid null-terminated UTF-8 JSON string pointer.
#[no_mangle]
pub unsafe extern "C" fn persona_credential_update(payload: *const c_char) -> *mut c_char {
    let parsed = unsafe { parse_payload::<UpdateCredentialPayload>(payload) };
    let payload = match parsed {
        Ok(p) => p,
        Err(e) => return err_envelope(&e),
    };
    runtime::block_on(async move {
        let guard = match service_guard().await {
            Ok(g) => g,
            Err(e) => return err_envelope(&e),
        };
        let service = guard.as_ref().expect("service_guard ensures Some");
        let mut credential = match service.get_credential(&payload.credential_id).await {
            Ok(Some(c)) => c,
            Ok(None) => return err_envelope("Credential not found"),
            Err(e) => {
                return err_envelope(&format!("Failed to get credential: {}", e));
            }
        };
        if let Some(name) = payload.name {
            credential.name = name;
        }
        // Trim + empty-clears mirrors the desktop command layer
        if let Some(url) = payload.url {
            let trimmed = url.trim().to_string();
            credential.url = (!trimmed.is_empty()).then_some(trimmed);
        }
        if let Some(username) = payload.username {
            let trimmed = username.trim().to_string();
            credential.username = (!trimmed.is_empty()).then_some(trimmed);
        }
        if let Some(notes) = payload.notes {
            let trimmed = notes.trim().to_string();
            credential.notes = (!trimmed.is_empty()).then_some(trimmed);
        }
        if let Some(tags) = payload.tags {
            credential.tags = tags;
        }
        if let Some(favorite) = payload.is_favorite {
            credential.is_favorite = favorite;
        }
        if let Some(level) = payload.security_level {
            credential.security_level = level;
        }
        credential.touch();
        match service.update_credential(&credential).await {
            Ok(updated) => ok_envelope(&updated),
            Err(e) => err_envelope(&format!("Failed to update credential: {}", e)),
        }
    })
}

#[derive(serde::Deserialize)]
struct UpdateCredentialDataPayload {
    credential_id: Uuid,
    /// Externally tagged enum: {"Password": {...}} / {"TwoFactor": {...}} / …
    /// (same shape as `persona_credential_create`).
    credential_data: CredentialData,
}

/// Replaces a credential's encrypted payload (edit secret data). The new
/// payload is re-sealed under the entry's existing item key; metadata is
/// untouched. Critical-tier rows face the root-secret tier gate
/// (`V1-SEC-005`) — the tier error is surfaced as the error envelope until
/// that layer is lifted on the mobile host.
///
/// # Safety
/// `payload` must be a valid null-terminated UTF-8 JSON string pointer.
#[no_mangle]
pub unsafe extern "C" fn persona_credential_update_data(payload: *const c_char) -> *mut c_char {
    let parsed = unsafe { parse_payload::<UpdateCredentialDataPayload>(payload) };
    let payload = match parsed {
        Ok(p) => p,
        Err(e) => return err_envelope(&e),
    };
    runtime::block_on(async move {
        let guard = match service_guard().await {
            Ok(g) => g,
            Err(e) => return err_envelope(&e),
        };
        match guard
            .as_ref()
            .expect("service_guard ensures Some")
            .update_credential_data(&payload.credential_id, &payload.credential_data)
            .await
        {
            Ok(updated) => ok_envelope(&updated),
            Err(e) => err_envelope(&format!("Failed to update credential data: {}", e)),
        }
    })
}

/// Full-text search over credentials (name/username/URL and similar
/// metadata; does not decrypt payloads).
///
/// # Safety
/// `query` must be a valid null-terminated UTF-8 string pointer.
#[no_mangle]
pub unsafe extern "C" fn persona_credential_search(query: *const c_char) -> *mut c_char {
    // ptr_to_str rejects null/non-UTF-8 (returns Err rather than UB)
    let query = match crate::ptr_to_str(query) {
        Ok(v) => v.to_string(),
        Err(e) => return err_envelope(&e),
    };
    runtime::block_on(async move {
        let guard = match service_guard().await {
            Ok(g) => g,
            Err(e) => return err_envelope(&e),
        };
        match guard
            .as_ref()
            .expect("service_guard ensures Some")
            .search_credentials(&query)
            .await
        {
            Ok(list) => ok_envelope(&list),
            Err(e) => err_envelope(&format!("Failed to search credentials: {}", e)),
        }
    })
}
