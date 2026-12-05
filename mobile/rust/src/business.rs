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

mod credentials;
mod identity;
mod otp;

#[cfg(any(test, target_os = "android"))]
pub use credentials::*;
#[cfg(test)]
use {identity::*, otp::*};

#[cfg(test)]
mod tests;
