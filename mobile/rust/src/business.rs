//! Business FFI: identity / credential / TOTP CRUD.
//!
//! Complements the lifecycle FFI (lib.rs): data-returning entries uniformly
//! use JSON-in/JSON-out — the input is a UTF-8 JSON string pointer, the
//! output is a single JSON string pointer
//! (`{"ok":true,"data":…}` / `{"ok":false,"error":"…"}`), which the caller
//! frees with `persona_free_string`. The ABI depends only on character
//! pointers, so one `jsonDecode` on the Dart side yields the result, and
//! errors never cross the boundary as exceptions.
//!
//! Lock semantics are inherited from core: all entries go through
//! `ensure_unlocked`; decrypting reads (credential data / TOTP) go through
//! `ensure_sensitive_operation_allowed` (mobile has no factor workflow, so
//! REAUTH semantics are the same as a plain unlock check). Locked /
//! uninitialized states uniformly return the error envelope.

use std::ffi::CString;
use std::os::raw::c_char;

use persona_core::{
    CredentialData, CredentialType, Identity, IdentityType, PersonaService, SecurityLevel,
};
use serde_json::json;
use uuid::Uuid;

use crate::{runtime, state};

// ---------------------------------------------------------------------------
// JSON envelope helpers
// ---------------------------------------------------------------------------

pub(crate) fn to_c_char(value: &serde_json::Value) -> *mut c_char {
    // serde_json serialization never emits a bare NUL (it is escaped as
    // \u0000), so CString::new always succeeds; the null-pointer arm exists
    // only for type completeness
    match CString::new(value.to_string()) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

pub(crate) fn ok_envelope<T: serde::Serialize>(data: &T) -> *mut c_char {
    to_c_char(&json!({ "ok": true, "data": data }))
}

pub(crate) fn err_envelope(message: &str) -> *mut c_char {
    to_c_char(&json!({ "ok": false, "error": message }))
}

/// Borrows and parses the JSON input payload.
///
/// # Safety
/// `payload` must be a valid null-terminated UTF-8 JSON string pointer (or
/// null — returns Err rather than UB).
unsafe fn parse_payload<T: serde::de::DeserializeOwned>(
    payload: *const c_char,
) -> Result<T, String> {
    // ptr_to_str rejects null/non-UTF-8 (returns Err rather than UB)
    let raw = crate::ptr_to_str(payload)?;
    serde_json::from_str(raw).map_err(|e| format!("Invalid JSON payload: {}", e))
}

/// # Safety
/// `ptr` must be a valid null-terminated UTF-8 string pointer (or null).
unsafe fn parse_uuid(ptr: *const c_char) -> Result<Uuid, String> {
    let raw = crate::ptr_to_str(ptr)?;
    Uuid::parse_str(raw).map_err(|_| "Invalid UUID format".to_string())
}

/// Guard over the unlocked service (None = uninitialized). The guard holds
/// the slot lock across awaits, so business calls are naturally serialized
/// (same shape as the desktop AppState).
async fn service_guard() -> Result<tokio::sync::MutexGuard<'static, Option<PersonaService>>, String>
{
    let guard = state::service_slot().lock().await;
    if guard.is_none() {
        return Err("Service not initialized".to_string());
    }
    Ok(guard)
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

// ---------------------------------------------------------------------------
// TOTP
// ---------------------------------------------------------------------------

#[derive(serde::Serialize)]
struct TotpCodeResponse {
    code: String,
    remaining_seconds: u32,
    period: u32,
    digits: u8,
    algorithm: String,
    issuer: String,
    account_name: String,
}

/// Generates the current TOTP code for a TwoFactor credential (protocol
/// logic lives in core; the secret is never returned).
///
/// # Safety
/// `credential_id` must be a valid null-terminated UTF-8 UUID string pointer.
#[no_mangle]
pub unsafe extern "C" fn persona_totp_code(credential_id: *const c_char) -> *mut c_char {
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
            Some(CredentialData::TwoFactor(tf)) => {
                match persona_core::crypto::totp::totp_now(&tf) {
                    Ok(generated) => ok_envelope(&TotpCodeResponse {
                        code: generated.code,
                        remaining_seconds: generated.remaining_seconds,
                        period: tf.period.max(1),
                        digits: tf.digits.clamp(4, 10),
                        algorithm: tf.algorithm,
                        issuer: tf.issuer,
                        account_name: tf.account_name,
                    }),
                    Err(e) => err_envelope(&format!("Failed to generate TOTP code: {}", e)),
                }
            }
            // Game tokens go through the core unified dispatcher (Steam Guard
            // can be computed offline; bound providers error here instead of
            // generating a bogus code)
            Some(CredentialData::GameToken(gt)) => {
                match persona_core::crypto::game_token::generate_game_token_code_now(&gt) {
                    Ok(generated) => ok_envelope(&TotpCodeResponse {
                        code: generated.code,
                        remaining_seconds: generated.remaining_seconds,
                        period: generated.period,
                        digits: persona_core::crypto::STEAM_GUARD_DIGITS as u8,
                        algorithm: gt.provider.to_ascii_uppercase(),
                        issuer: gt.issuer,
                        account_name: gt.account_name,
                    }),
                    Err(e) => err_envelope(&format!("Failed to generate game token code: {}", e)),
                }
            }
            Some(_) => err_envelope("Credential is not a TwoFactor entry"),
            None => err_envelope("Credential not found"),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{cstr, reset_state, temp_db_path, test_lock};
    use std::ffi::CStr;

    /// A ready unlocked service (temporary database + account creation).
    fn init_unlocked(tag: &str) -> String {
        let db_path = temp_db_path(tag);
        let db = cstr(&db_path);
        let pw = cstr("master-pin");
        let result = unsafe { crate::persona_service_init(db.as_ptr(), pw.as_ptr()) };
        assert!(result.success, "init failed for {}", tag);
        unsafe { crate::persona_free_result(result) };
        db_path
    }

    fn take_json(ptr: *mut c_char) -> serde_json::Value {
        assert!(!ptr.is_null(), "envelope pointer must not be null");
        // SAFETY: the pointer comes from this library's into_raw and is freed immediately after reading
        let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        unsafe { crate::persona_free_string(ptr) };
        serde_json::from_str(&text).expect("envelope is valid JSON")
    }

    fn expect_ok(ptr: *mut c_char) -> serde_json::Value {
        let value = take_json(ptr);
        assert_eq!(value["ok"], json!(true), "expected ok envelope: {}", value);
        value
    }

    fn expect_err(ptr: *mut c_char) -> String {
        let value = take_json(ptr);
        assert_eq!(
            value["ok"],
            json!(false),
            "expected error envelope: {}",
            value
        );
        value["error"].as_str().unwrap().to_string()
    }

    fn call_list_identities() -> *mut c_char {
        persona_identity_list()
    }

    #[test]
    fn business_entries_require_initialized_service() {
        let _guard = test_lock();
        reset_state();

        let id = cstr("00000000-0000-0000-0000-000000000001");
        // Valid payload (input parsing passes) → only then is the uninitialized service check reached
        let payload = cstr(r#"{"name":"x","identity_type":"Personal"}"#);
        assert_eq!(
            expect_err(call_list_identities()),
            "Service not initialized"
        );
        assert_eq!(
            expect_err(unsafe { persona_identity_get(id.as_ptr()) }),
            "Service not initialized"
        );
        assert_eq!(
            expect_err(unsafe { persona_identity_create(payload.as_ptr()) }),
            "Service not initialized"
        );
        assert_eq!(
            expect_err(unsafe { persona_credential_search(cstr("x").as_ptr()) }),
            "Service not initialized"
        );
        // auto variant: omitting identity_id parses fine (Option), then the
        // uninitialized check fires the same way
        let auto_payload = cstr(
            r#"{"name":"x","credential_type":"Password","security_level":"High",
                "credential_data":{"Password":{"password":"p","email":null,"security_questions":[]}}}"#,
        );
        assert_eq!(
            expect_err(unsafe { persona_credential_create_auto(auto_payload.as_ptr()) }),
            "Service not initialized"
        );
        assert_eq!(
            expect_err(unsafe { persona_totp_code(id.as_ptr()) }),
            "Service not initialized"
        );

        // Bad UUID / bad JSON are rejected before the uninitialized check (input parsing runs first)
        let bad_uuid = cstr("not-a-uuid");
        assert_eq!(
            expect_err(unsafe { persona_identity_get(bad_uuid.as_ptr()) }),
            "Invalid UUID format"
        );
        let bad_json = cstr("{oops");
        let message = expect_err(unsafe { persona_identity_create(bad_json.as_ptr()) });
        assert!(
            message.starts_with("Invalid JSON payload"),
            "unexpected: {}",
            message
        );
        // Null-pointer defense: ptr_to_str's null branch
        assert_eq!(
            expect_err(unsafe { persona_identity_create(std::ptr::null()) }),
            "null argument"
        );
    }

    #[test]
    fn identity_crud_round_trip() {
        let _guard = test_lock();
        reset_state();
        init_unlocked("biz-identity");

        // create: preset type + optional metadata
        let created = expect_ok(unsafe {
            persona_identity_create(
                cstr(
                    r#"{"name":"Work Phone","identity_type":"Work","description":"day job",
                    "email":"ops@persona.dev","phone":"+8613800000000"}"#,
                )
                .as_ptr(),
            )
        });
        let identity_id = created["data"]["id"].as_str().unwrap().to_string();
        assert_eq!(created["data"]["identity_type"], json!("Work"));
        assert_eq!(created["data"]["email"], json!("ops@persona.dev"));

        // create: unmatched identity_type falls back to Custom
        let custom = expect_ok(unsafe {
            persona_identity_create(cstr(r#"{"name":"Alias","identity_type":"Stage"}"#).as_ptr())
        });
        assert_eq!(custom["data"]["identity_type"], json!({"Custom":"Stage"}));

        // list: the fresh database holds exactly these two
        let list = expect_ok(call_list_identities());
        assert_eq!(list["data"].as_array().unwrap().len(), 2);

        // get: a valid UUID hits; an invalid UUID reports a format error
        let got = expect_ok(unsafe { persona_identity_get(cstr(&identity_id).as_ptr()) });
        assert_eq!(got["data"]["name"], json!("Work Phone"));
        let bad_uuid = cstr("zzz");
        assert_eq!(
            expect_err(unsafe { persona_identity_get(bad_uuid.as_ptr()) }),
            "Invalid UUID format"
        );

        // update: submit the whole object from get with modified fields
        let mut updated = got["data"].clone();
        updated["name"] = json!("Work Phone Renamed");
        let updated_json = cstr(&updated.to_string());
        let update_result = expect_ok(unsafe { persona_identity_update(updated_json.as_ptr()) });
        assert_eq!(update_result["data"]["name"], json!("Work Phone Renamed"));
        let reread = expect_ok(unsafe { persona_identity_get(cstr(&identity_id).as_ptr()) });
        assert_eq!(reread["data"]["name"], json!("Work Phone Renamed"));

        // delete: real delete (true) + repeat delete (false)
        let deleted = expect_ok(unsafe { persona_identity_delete(cstr(&identity_id).as_ptr()) });
        assert_eq!(deleted["data"], json!(true));
        let deleted_again =
            expect_ok(unsafe { persona_identity_delete(cstr(&identity_id).as_ptr()) });
        assert_eq!(deleted_again["data"], json!(false));

        assert_ok_shutdown();
    }

    #[test]
    fn credential_round_trip_with_decryption() {
        let _guard = test_lock();
        reset_state();
        init_unlocked("biz-credential");

        let identity = expect_ok(unsafe {
            persona_identity_create(cstr(r#"{"name":"Dev","identity_type":"Personal"}"#).as_ptr())
        });
        let identity_id = identity["data"]["id"].as_str().unwrap().to_string();

        // create: password credential (plaintext goes into the encrypted envelope, the key never leaves the Rust side)
        let payload = format!(
            r#"{{"identity_id":"{}","name":"GitHub","credential_type":"Password",
                "security_level":"High",
                "credential_data":{{"Password":{{"password":"hunter2",
                "email":"me@persona.dev","security_questions":[]}}}}}}"#,
            identity_id
        );
        let created = expect_ok(unsafe { persona_credential_create(cstr(&payload).as_ptr()) });
        let credential_id = created["data"]["id"].as_str().unwrap().to_string();
        assert_eq!(created["data"]["name"], json!("GitHub"));

        // list: metadata is visible; the ciphertext field is present in the
        // listing (Credential serialization includes encrypted_data), but the
        // plaintext must never leak
        let list = expect_ok(unsafe { persona_credential_list(cstr(&identity_id).as_ptr()) });
        assert_eq!(list["data"].as_array().unwrap().len(), 1);
        let list_text = list.to_string();
        assert!(
            !list_text.contains("hunter2"),
            "ciphertext listing must not leak plaintext: {}",
            list_text
        );

        // data: decrypted read-back matches what was written (proof of the encryption round trip)
        let data = expect_ok(unsafe { persona_credential_data(cstr(&credential_id).as_ptr()) });
        assert_eq!(data["data"]["Password"]["password"], json!("hunter2"));
        assert_eq!(data["data"]["Password"]["email"], json!("me@persona.dev"));

        // search: hits by name metadata
        let hits = expect_ok(unsafe { persona_credential_search(cstr("Git").as_ptr()) });
        assert_eq!(hits["data"].as_array().unwrap().len(), 1);

        // TOTP on a non-TwoFactor credential → type error envelope
        assert_eq!(
            expect_err(unsafe { persona_totp_code(cstr(&credential_id).as_ptr()) }),
            "Credential is not a TwoFactor entry"
        );

        // read after delete → "Credential not found"
        let deleted =
            expect_ok(unsafe { persona_credential_delete(cstr(&credential_id).as_ptr()) });
        assert_eq!(deleted["data"], json!(true));
        assert_eq!(
            expect_err(unsafe { persona_credential_data(cstr(&credential_id).as_ptr()) }),
            "Credential not found"
        );

        assert_ok_shutdown();
    }

    fn create_password_credential(identity_id: &str, name: &str, password: &str) -> String {
        let payload = format!(
            r#"{{"identity_id":"{}","name":"{}","credential_type":"Password",
                "security_level":"High",
                "credential_data":{{"Password":{{"password":"{}",
                "email":"me@persona.dev","security_questions":[]}}}}}}"#,
            identity_id, name, password
        );
        let created = expect_ok(unsafe { persona_credential_create(cstr(&payload).as_ptr()) });
        created["data"]["id"].as_str().unwrap().to_string()
    }

    #[test]
    fn credential_create_auto_provisions_a_default_identity_on_a_fresh_vault() {
        let _guard = test_lock();
        reset_state();
        init_unlocked("biz-credential-auto");

        // no identity_id in the payload, and the fresh vault has no identities:
        // the auto variant provisions the default persona, then creates the entry
        let payload = cstr(
            r#"{"name":"Auto Entry","credential_type":"Password","security_level":"High",
                "credential_data":{"Password":{"password":"hunter2","email":null,"security_questions":[]}}}"#,
        );
        let created = expect_ok(unsafe { persona_credential_create_auto(payload.as_ptr()) });
        assert_eq!(created["data"]["name"], json!("Auto Entry"));

        // exactly one identity now exists, named 默认分身, and it owns the entry
        let identities = expect_ok(persona_identity_list());
        let list = identities["data"].as_array().unwrap();
        assert_eq!(list.len(), 1, "default identity provisioned once");
        assert_eq!(list[0]["name"], json!("默认分身"));
        let identity_id = list[0]["id"].as_str().unwrap().to_string();
        let owned = expect_ok(unsafe { persona_credential_list(cstr(&identity_id).as_ptr()) });
        assert_eq!(owned["data"].as_array().unwrap().len(), 1);

        // a second auto entry reuses the provisioned identity (no duplicate persona)
        let second = cstr(
            r#"{"name":"Auto Entry 2","credential_type":"Password","security_level":"Medium",
                "credential_data":{"Password":{"password":"p2","email":null,"security_questions":[]}}}"#,
        );
        expect_ok(unsafe { persona_credential_create_auto(second.as_ptr()) });
        let identities_again = expect_ok(persona_identity_list());
        assert_eq!(identities_again["data"].as_array().unwrap().len(), 1);

        // both entries are searchable by name metadata
        let hits = expect_ok(unsafe { persona_credential_search(cstr("Auto Entry").as_ptr()) });
        assert_eq!(hits["data"].as_array().unwrap().len(), 2);

        // an explicit identity_id is honored verbatim (strict behavior preserved)
        let other = expect_ok(unsafe {
            persona_identity_create(cstr(r#"{"name":"Work","identity_type":"Work"}"#).as_ptr())
        });
        let other_id = other["data"]["id"].as_str().unwrap().to_string();
        let pinned = format!(
            r#"{{"identity_id":"{}","name":"Pinned","credential_type":"Password",
                "security_level":"Low",
                "credential_data":{{"Password":{{"password":"p3","email":null,"security_questions":[]}}}}}}"#,
            other_id
        );
        let pinned_created =
            expect_ok(unsafe { persona_credential_create_auto(cstr(&pinned).as_ptr()) });
        let owned_list = expect_ok(unsafe { persona_credential_list(cstr(&other_id).as_ptr()) });
        assert_eq!(owned_list["data"].as_array().unwrap().len(), 1);
        assert_eq!(pinned_created["data"]["name"], json!("Pinned"));

        assert_ok_shutdown();
    }

    #[test]
    fn credential_update_round_trip_and_error_envelopes() {
        let _guard = test_lock();
        reset_state();
        init_unlocked("biz-credential-update");

        let identity = expect_ok(unsafe {
            persona_identity_create(cstr(r#"{"name":"Dev","identity_type":"Personal"}"#).as_ptr())
        });
        let identity_id = identity["data"]["id"].as_str().unwrap().to_string();
        let credential_id = create_password_credential(&identity_id, "GitHub", "hunter2");

        // Metadata update: only the provided fields change
        let update = format!(
            r#"{{"credential_id":"{}","name":"GitHub Renamed",
                "url":"  https://github.com  ","username":"octocat",
                "notes":"work account","tags":["dev","work"],"is_favorite":true,
                "security_level":"Medium"}}"#,
            credential_id
        );
        let updated = expect_ok(unsafe { persona_credential_update(cstr(&update).as_ptr()) });
        assert_eq!(updated["data"]["name"], json!("GitHub Renamed"));
        assert_eq!(updated["data"]["url"], json!("https://github.com"));
        assert_eq!(updated["data"]["username"], json!("octocat"));
        assert_eq!(updated["data"]["notes"], json!("work account"));
        assert_eq!(updated["data"]["tags"], json!(["dev", "work"]));
        assert_eq!(updated["data"]["is_favorite"], json!(true));
        assert_eq!(updated["data"]["security_level"], json!("Medium"));

        // Read-back via the list surface (metadata) survives the update
        let list = expect_ok(unsafe { persona_credential_list(cstr(&identity_id).as_ptr()) });
        let row = &list["data"].as_array().unwrap()[0];
        assert_eq!(row["id"], json!(credential_id));
        assert_eq!(row["name"], json!("GitHub Renamed"));
        assert_eq!(row["tags"], json!(["dev", "work"]));
        // The listing never leaks the plaintext payload
        assert!(!list.to_string().contains("hunter2"));

        // Secret update: re-seal the payload, metadata stays as-is
        let secret = format!(
            r#"{{"credential_id":"{}","credential_data":{{"Password":{{"password":"n3w-s3cr3t",
                "email":"me@persona.dev","security_questions":[]}}}}}}"#,
            credential_id
        );
        expect_ok(unsafe { persona_credential_update_data(cstr(&secret).as_ptr()) });
        let data = expect_ok(unsafe { persona_credential_data(cstr(&credential_id).as_ptr()) });
        assert_eq!(data["data"]["Password"]["password"], json!("n3w-s3cr3t"));
        let relisted = expect_ok(unsafe { persona_credential_list(cstr(&identity_id).as_ptr()) });
        assert_eq!(relisted["data"][0]["name"], json!("GitHub Renamed"));
        assert_eq!(relisted["data"][0]["is_favorite"], json!(true));

        // Empty string clears optional metadata (desktop's contract)
        let clear = format!(
            r#"{{"credential_id":"{}","url":"","notes":""}}"#,
            credential_id
        );
        let cleared = expect_ok(unsafe { persona_credential_update(cstr(&clear).as_ptr()) });
        assert_eq!(cleared["data"]["url"], serde_json::Value::Null);
        assert_eq!(cleared["data"]["notes"], serde_json::Value::Null);

        // Input errors return the unified error envelope
        assert!(
            expect_err(unsafe { persona_credential_update(cstr("not-a-uuid").as_ptr()) })
                .starts_with("Invalid JSON payload"),
            "a non-UUID credential_id is a payload error"
        );
        let missing_id = Uuid::new_v4();
        let missing = format!(r#"{{"credential_id":"{}","name":"Ghost"}}"#, missing_id);
        assert_eq!(
            expect_err(unsafe { persona_credential_update(cstr(&missing).as_ptr()) }),
            "Credential not found"
        );
        let missing_secret = format!(
            r#"{{"credential_id":"{}","credential_data":{{"Password":{{"password":"x",
                "email":"e","security_questions":[]}}}}}}"#,
            missing_id
        );
        assert!(
            expect_err(unsafe { persona_credential_update_data(cstr(&missing_secret).as_ptr()) })
                .contains("not found"),
            "missing secret target must report not found"
        );
        assert!(
            expect_err(unsafe { persona_credential_update(cstr("{oops").as_ptr()) })
                .starts_with("Invalid JSON payload")
        );
        assert_eq!(
            expect_err(unsafe { persona_credential_update(std::ptr::null()) }),
            "null argument"
        );

        assert_ok_shutdown();
    }

    #[test]
    fn locked_service_rejects_credential_updates() {
        let _guard = test_lock();
        reset_state();
        init_unlocked("biz-credential-update-locked");

        let identity = expect_ok(unsafe {
            persona_identity_create(cstr(r#"{"name":"Dev","identity_type":"Personal"}"#).as_ptr())
        });
        let identity_id = identity["data"]["id"].as_str().unwrap().to_string();
        let credential_id = create_password_credential(&identity_id, "Locked", "hunter2");

        assert!(crate::persona_service_lock().success);
        let update = format!(r#"{{"credential_id":"{}","name":"Nope"}}"#, credential_id);
        let message = expect_err(unsafe { persona_credential_update(cstr(&update).as_ptr()) });
        assert!(
            message.to_lowercase().contains("lock"),
            "unexpected error: {}",
            message
        );
        let secret = format!(
            r#"{{"credential_id":"{}","credential_data":{{"Password":{{"password":"x",
                "email":"e","security_questions":[]}}}}}}"#,
            credential_id
        );
        let message = expect_err(unsafe { persona_credential_update_data(cstr(&secret).as_ptr()) });
        assert!(
            message.to_lowercase().contains("lock"),
            "unexpected error: {}",
            message
        );

        // No existence oracle: the lock gate fires before the row lookup,
        // so an unknown id is refused exactly like a real one
        let ghost = format!(r#"{{"credential_id":"{}","name":"Ghost"}}"#, Uuid::new_v4());
        let message = expect_err(unsafe { persona_credential_update(cstr(&ghost).as_ptr()) });
        assert!(
            message.to_lowercase().contains("lock"),
            "locked vault must not reveal existence: {}",
            message
        );

        // Works again after unlock is restored
        assert!(unsafe { crate::persona_service_unlock(cstr("master-pin").as_ptr()) }.success);
        expect_ok(unsafe { persona_credential_update(cstr(&update).as_ptr()) });

        assert_ok_shutdown();
    }

    #[test]
    fn totp_code_returns_structured_payload() {
        let _guard = test_lock();
        reset_state();
        init_unlocked("biz-totp");

        let identity = expect_ok(unsafe {
            persona_identity_create(cstr(r#"{"name":"Ops","identity_type":"Work"}"#).as_ptr())
        });
        let identity_id = identity["data"]["id"].as_str().unwrap().to_string();
        // High, not Critical: this FFI fixture has no root-secret unlock
        // edge (`V1-SEC-005`), so Critical would lock the data read below —
        // the structured-payload assertion stays off the root tier (its
        // coverage lives in the core service tests).
        let payload = format!(
            r#"{{"identity_id":"{}","name":"Admin 2FA","credential_type":"TwoFactor",
                "security_level":"High",
                "credential_data":{{"TwoFactor":{{"secret_key":"JBSWY3DPEHPK3PXP",
                "issuer":"Persona","account_name":"ops@persona.dev",
                "algorithm":"SHA1","digits":6,"period":30}}}}}}"#,
            identity_id
        );
        let created = expect_ok(unsafe { persona_credential_create(cstr(&payload).as_ptr()) });
        let credential_id = created["data"]["id"].as_str().unwrap().to_string();

        let code =
            expect_ok(unsafe { persona_totp_code(cstr(&credential_id).as_ptr()) })["data"].clone();
        let digits = code["digits"].as_u64().unwrap() as usize;
        assert_eq!(digits, 6);
        let generated = code["code"].as_str().unwrap();
        assert_eq!(generated.len(), digits);
        assert!(generated.bytes().all(|b| b.is_ascii_digit()));
        let remaining = code["remaining_seconds"].as_u64().unwrap();
        assert!(
            (1..=30).contains(&remaining),
            "remaining out of range: {}",
            remaining
        );
        assert_eq!(code["period"], json!(30));
        assert_eq!(code["issuer"], json!("Persona"));
        assert_eq!(code["account_name"], json!("ops@persona.dev"));

        assert_ok_shutdown();
    }

    #[test]
    fn totp_code_supports_game_token_provider() {
        let _guard = test_lock();
        reset_state();
        init_unlocked("biz-gametoken");

        let identity = expect_ok(unsafe {
            persona_identity_create(
                cstr(r#"{"name":"Player","identity_type":"Personal"}"#).as_ptr(),
            )
        });
        let identity_id = identity["data"]["id"].as_str().unwrap().to_string();

        // Steam Guard token: base64 shared_secret, provider=steam_guard
        let payload = format!(
            r#"{{"identity_id":"{}","name":"Steam Guard","credential_type":"TwoFactor",
                "security_level":"High",
                "credential_data":{{"GameToken":{{"provider":"steam_guard",
                "secret_key":"MDEyMzQ1Njc4OWFiY2RlZmdoaWo=",
                "issuer":"Steam","account_name":"player_one","url":null}}}}}}"#,
            identity_id
        );
        let created = expect_ok(unsafe { persona_credential_create(cstr(&payload).as_ptr()) });
        let credential_id = created["data"]["id"].as_str().unwrap().to_string();

        let code =
            expect_ok(unsafe { persona_totp_code(cstr(&credential_id).as_ptr()) })["data"].clone();
        let generated = code["code"].as_str().unwrap();
        assert_eq!(generated.len(), 5, "steam guard code is five chars");
        assert!(
            generated
                .bytes()
                .all(|b| b"23456789BCDFGHJKMNPQRTVWXY".contains(&b)),
            "code {generated} outside the Steam alphabet"
        );
        let remaining = code["remaining_seconds"].as_u64().unwrap();
        assert!((1..=30).contains(&remaining));
        assert_eq!(code["period"], json!(30));
        assert_eq!(code["digits"], json!(5));
        assert_eq!(code["algorithm"], json!("STEAM_GUARD"));
        assert_eq!(code["issuer"], json!("Steam"));
        assert_eq!(code["account_name"], json!("player_one"));

        // Unknown provider (bound type, e.g. a future Tencent security
        // center) → error rather than a fabricated code
        let bound_payload = format!(
            r#"{{"identity_id":"{}","name":"Bound token","credential_type":"TwoFactor",
                "security_level":"High",
                "credential_data":{{"GameToken":{{"provider":"tencent_security",
                "secret_key":"MDEyMzQ1Njc4OWFiY2RlZmdoaWo=",
                "issuer":"Tencent","account_name":"player_one","url":null}}}}}}"#,
            identity_id
        );
        let bound = expect_ok(unsafe { persona_credential_create(cstr(&bound_payload).as_ptr()) });
        let bound_id = bound["data"]["id"].as_str().unwrap().to_string();
        let err = expect_err(unsafe { persona_totp_code(cstr(&bound_id).as_ptr()) });
        assert!(
            err.contains("Unsupported game token provider"),
            "unexpected error: {}",
            err
        );

        assert_ok_shutdown();
    }

    #[test]
    fn locked_service_rejects_business_calls() {
        let _guard = test_lock();
        reset_state();
        init_unlocked("biz-locked");

        assert!(crate::persona_service_lock().success);
        let message = expect_err(call_list_identities());
        assert!(
            message.to_lowercase().contains("lock"),
            "unexpected error: {}",
            message
        );

        // Works again after unlock is restored
        assert!(unsafe { crate::persona_service_unlock(cstr("master-pin").as_ptr()) }.success);
        expect_ok(call_list_identities());

        assert_ok_shutdown();
    }

    fn assert_ok_shutdown() {
        let result = crate::persona_shutdown();
        assert!(result.success);
        unsafe { crate::persona_free_result(result) };
    }
}
