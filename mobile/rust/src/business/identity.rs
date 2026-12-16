use super::*;

#[derive(serde::Serialize)]
struct MobileIdentitySummary {
    id: Uuid,
    name: String,
    identity_type: IdentityType,
}

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct CreateIdentityPayload {
    name: String,
    /// A preset enum name (Personal/Work/Social/Financial/Gaming) or any custom name (falls back to Custom)
    identity_type: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    phone: Option<String>,
}

/// Creates an identity. When identity_type does not match a preset enum, it falls back to Custom (consistent with core's FromStr).
///
/// # Safety
/// `payload` must be a valid null-terminated UTF-8 JSON string pointer.
#[no_mangle]
pub unsafe extern "C" fn persona_identity_create(payload: *const c_char) -> *mut c_char {
    let parsed = unsafe { parse_payload::<CreateIdentityPayload>(payload) };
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
        let identity_type = payload
            .identity_type
            .parse::<IdentityType>()
            .unwrap_or_else(|_| IdentityType::Custom(payload.identity_type.clone()));
        let mut identity = Identity::new(payload.name, identity_type);
        identity.description = payload.description;
        identity.email = payload.email;
        identity.phone = payload.phone;
        match service.create_identity_full(identity).await {
            Ok(created) => ok_envelope(&created),
            Err(e) => err_envelope(&format!("Failed to create identity: {}", e)),
        }
    })
}

/// Lists all identities.
#[no_mangle]
pub extern "C" fn persona_identity_list() -> *mut c_char {
    runtime::block_on(async {
        let guard = match service_guard().await {
            Ok(g) => g,
            Err(e) => return err_envelope(&e),
        };
        match guard
            .as_ref()
            .expect("service_guard ensures Some")
            .get_identities()
            .await
        {
            Ok(list) => ok_envelope(&list),
            Err(e) => err_envelope(&format!("Failed to list identities: {}", e)),
        }
    })
}

/// Lists only the identity fields needed by the mobile picker. Contact
/// details, public keys, and custom attributes stay behind the full Core API.
#[no_mangle]
pub extern "C" fn persona_identity_list_summary() -> *mut c_char {
    runtime::block_on(async {
        let guard = match service_guard().await {
            Ok(g) => g,
            Err(e) => return err_envelope(&e),
        };
        match guard
            .as_ref()
            .expect("service_guard ensures Some")
            .get_identities()
            .await
        {
            Ok(list) => {
                let summary: Vec<_> = list
                    .into_iter()
                    .map(|identity| MobileIdentitySummary {
                        id: identity.id,
                        name: identity.name,
                        identity_type: identity.identity_type,
                    })
                    .collect();
                ok_envelope(&summary)
            }
            Err(e) => err_envelope(&format!("Failed to list identities: {}", e)),
        }
    })
}

/// Fetches a single identity by UUID (data is null when absent).
///
/// # Safety
/// `id` must be a valid null-terminated UTF-8 UUID string pointer.
#[no_mangle]
pub unsafe extern "C" fn persona_identity_get(id: *const c_char) -> *mut c_char {
    let id = match unsafe { parse_uuid(id) } {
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
            .get_identity(&id)
            .await
        {
            Ok(found) => ok_envelope(&found),
            Err(e) => err_envelope(&format!("Failed to get identity: {}", e)),
        }
    })
}

/// Updates an identity: the input is a full Identity JSON (including id;
/// the recommended flow is to fetch via persona_identity_get, modify
/// fields, and send it back). updated_at is stamped to the current time by
/// this entry.
///
/// # Safety
/// `payload` must be a valid null-terminated UTF-8 JSON string pointer.
#[no_mangle]
pub unsafe extern "C" fn persona_identity_update(payload: *const c_char) -> *mut c_char {
    let parsed = unsafe { parse_payload::<Identity>(payload) };
    let mut identity = match parsed {
        Ok(v) => v,
        Err(e) => return err_envelope(&e),
    };
    identity.touch();
    runtime::block_on(async move {
        let guard = match service_guard().await {
            Ok(g) => g,
            Err(e) => return err_envelope(&e),
        };
        match guard
            .as_ref()
            .expect("service_guard ensures Some")
            .update_identity(&identity)
            .await
        {
            Ok(updated) => ok_envelope(&updated),
            Err(e) => err_envelope(&format!("Failed to update identity: {}", e)),
        }
    })
}

/// Deletes an identity (data is a boolean indicating whether it was deleted).
///
/// # Safety
/// `id` must be a valid null-terminated UTF-8 UUID string pointer.
#[no_mangle]
pub unsafe extern "C" fn persona_identity_delete(id: *const c_char) -> *mut c_char {
    let id = match unsafe { parse_uuid(id) } {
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
            .delete_identity(&id)
            .await
        {
            Ok(deleted) => ok_envelope(&deleted),
            Err(e) => err_envelope(&format!("Failed to delete identity: {}", e)),
        }
    })
}
