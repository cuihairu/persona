//! Remote-auth bridge: SRP device login against a persona-server plus the
//! login-awareness device registry reader — the mobile side of the server's
//! PERSONA-DEVALERT-001 surface. The `device_name` passed here is the device
//! fingerprint the server ledger keys on (device + peer IP + time), so the
//! host should default it to something identifiable (e.g. `android-<model>`).
//!
//! Same JSON envelope as the business layer (`{"ok","error"?,"data"?}`), the
//! same `block_on` bridge, and the same memory contract (out strings via
//! `CString::into_raw`; input pointers borrowed for the call). These entry
//! points intentionally do not touch the local vault service — a locked
//! vault can still log in remotely, and a remote login never unlocks
//! anything locally.

use std::ffi::c_char;
use std::future::Future;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use persona_core::auth::nm_http::NmHttpClient;
use persona_core::auth::number_matching::NmResponseEnvelope;
use persona_core::auth::remote_http::HttpRemoteAuthProvider;

use crate::business::{err_envelope, ok_envelope};
use crate::runtime;

/// Builds the provider (fail-closed on a malformed base URL), runs `f` on it
/// and pins the shared error mapping: every failure lands in the
/// `{"ok":false,"error"}` envelope with the step name in the message. The
/// error type matches the core remote-auth client's anyhow-flavored returns;
/// the `?`s inside the closures convert `PersonaError` into it.
async fn with_provider<T, Fut, F>(base_url: &str, step: &str, f: F) -> Result<T, String>
where
    F: FnOnce(HttpRemoteAuthProvider) -> Fut,
    Fut: Future<Output = Result<T, anyhow::Error>>,
{
    let provider = HttpRemoteAuthProvider::new(base_url)
        .map_err(|e| format!("Failed to init remote auth client: {}", e))?;
    f(provider)
        .await
        .map_err(|e| format!("{} failed: {}", step, e))
}

/// Bootstrap registration of this device with the server: generates the SRP
/// salt/verifier locally and posts it under the operator's bootstrap Bearer.
/// The password chosen here is the one future `persona_remote_login` calls
/// verify against.
///
/// # Safety
/// All four pointers must be valid null-terminated UTF-8 string pointers.
#[no_mangle]
pub unsafe extern "C" fn persona_remote_register_device(
    base_url: *const c_char,
    bearer: *const c_char,
    device_name: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    let args = match parse_args4(base_url, bearer, device_name, password) {
        Ok(v) => v,
        Err(e) => return err_envelope(&e),
    };
    let data = runtime::block_on(async {
        with_provider(&args.0, "register", move |provider| async move {
            provider
                .register_device(&args.1, &args.2, &args.3)
                .await
                .map(|_| serde_json::json!({ "device": args.2 }))
        })
        .await
    });
    match data {
        Ok(v) => ok_envelope(&v),
        Err(e) => err_envelope(&e),
    }
}

/// SRP login against the server: `device_name` doubles as the fingerprint the
/// server's login-awareness ledger records (device, peer IP, time, outcome).
/// Returns the short-lived Bearer token (server TTL 15 minutes — the host
/// holds it in memory and re-logs in before expiry) plus the session key
/// fingerprint; the raw session key never crosses the bridge.
///
/// # Safety
/// All three pointers must be valid null-terminated UTF-8 string pointers.
#[no_mangle]
pub unsafe extern "C" fn persona_remote_login(
    base_url: *const c_char,
    device_name: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    let args = match parse_args3(base_url, device_name, password) {
        Ok(v) => v,
        Err(e) => return err_envelope(&e),
    };
    let data = runtime::block_on(async {
        with_provider(&args.0, "login", move |provider| async move {
            let outcome = provider.begin_login(&args.1).await?.finish(&args.2).await?;
            Ok(serde_json::json!({
                "device": args.1,
                "token": outcome.token,
                "expires_in_secs": outcome.expires_in_secs,
                "session_key_fingerprint": outcome.session_key_fingerprint,
            }))
        })
        .await
    });
    match data {
        Ok(v) => ok_envelope(&v),
        Err(e) => err_envelope(&e),
    }
}

/// Reads the server's login-awareness device registry
/// (`GET /api/v1/auth/devices`) with a Bearer from `persona_remote_login`.
/// The server's JSON (`{"devices":[...]}`) is passed through verbatim — the
/// shape is the server's contract.
///
/// # Safety
/// Both pointers must be valid null-terminated UTF-8 string pointers.
#[no_mangle]
pub unsafe extern "C" fn persona_remote_devices(
    base_url: *const c_char,
    token: *const c_char,
) -> *mut c_char {
    let (base, token) = match parse_args2(base_url, token) {
        Ok(v) => v,
        Err(e) => return err_envelope(&e),
    };
    let data = runtime::block_on(async {
        with_provider(&base, "devices", move |provider| async move {
            provider.devices(&token).await
        })
        .await
    });
    match data {
        Ok(v) => ok_envelope(&v),
        Err(e) => err_envelope(&e),
    }
}

// --- number matching bridge (docs/design/number-matching) ---
//
// The approver-device flow: `persona_nm_verify_key` (derive, once) →
// `persona_nm_enroll` → `persona_nm_poll` → `persona_nm_open_challenge`
// (E2EE open; host displays context + FORCED number input) →
// `persona_nm_sign` → `persona_nm_respond`. The group key is borrowed for the
// call only (same memory contract as the master password); the relay token is
// the short-lived one from `persona_remote_login`.

/// Shared runner for the NM HTTP client (mirror of `with_provider`; NM client
/// methods return PersonaError directly, so no anyhow mapping is needed).
async fn with_nm<T, Fut, F>(base_url: &str, step: &str, f: F) -> Result<T, String>
where
    F: FnOnce(NmHttpClient) -> Fut,
    Fut: Future<Output = persona_core::PersonaResult<T>>,
{
    let client = NmHttpClient::new(base_url)
        .map_err(|e| format!("Failed to init number-matching client: {}", e))?;
    f(client)
        .await
        .map_err(|e| format!("{} failed: {}", step, e))
}

/// Derives this device's Ed25519 NM verify key from the sync group key
/// (pure local computation; the key never leaves the device except the public
/// half handed to `persona_nm_enroll`).
///
/// # Safety
/// Both pointers must be valid null-terminated UTF-8 string pointers.
#[no_mangle]
pub unsafe extern "C" fn persona_nm_verify_key(
    group_key_b64: *const c_char,
    device_id: *const c_char,
) -> *mut c_char {
    let (group_key_b64, device_id) = match parse_args2(group_key_b64, device_id) {
        Ok(v) => v,
        Err(e) => return err_envelope(&e),
    };
    let key = match B64.decode(group_key_b64.as_bytes()) {
        Ok(bytes) if bytes.len() == 32 => bytes,
        _ => return err_envelope("group key must be 32 base64 bytes"),
    };
    let signing = persona_core::auth::number_matching::derive_signing_key(&key, &device_id);
    ok_envelope(&serde_json::json!({
        "verify_key": persona_core::auth::number_matching::verify_key_base64(&signing),
    }))
}

/// Enrolls this device's NM verify key with the relay (`PUT /api/v1/nm/pubkey`).
///
/// # Safety
/// All three pointers must be valid null-terminated UTF-8 string pointers.
#[no_mangle]
pub unsafe extern "C" fn persona_nm_enroll(
    base_url: *const c_char,
    token: *const c_char,
    verify_key: *const c_char,
) -> *mut c_char {
    let args = match parse_args3(base_url, token, verify_key) {
        Ok(v) => v,
        Err(e) => return err_envelope(&e),
    };
    let data = runtime::block_on(async {
        with_nm(&args.0, "enroll", move |client| async move {
            client.enroll(&args.1, &args.2).await
        })
        .await
        .map(|_| serde_json::json!({ "enrolled": true }))
    });
    match data {
        Ok(v) => ok_envelope(&v),
        Err(e) => err_envelope(&e),
    }
}

/// Polls the approver inbox (`GET /api/v1/nm/challenges/inbox`); the relay's
/// challenge list is passed through verbatim in `data.challenges`.
///
/// # Safety
/// Both pointers must be valid null-terminated UTF-8 string pointers.
#[no_mangle]
pub unsafe extern "C" fn persona_nm_poll(
    base_url: *const c_char,
    token: *const c_char,
) -> *mut c_char {
    let (base, token) = match parse_args2(base_url, token) {
        Ok(v) => v,
        Err(e) => return err_envelope(&e),
    };
    let data = runtime::block_on(async {
        with_nm(&base, "poll", move |client| async move {
            let items = client.inbox(&token).await?;
            Ok(serde_json::json!({ "challenges": items }))
        })
        .await
    });
    match data {
        Ok(v) => ok_envelope(&v),
        Err(e) => err_envelope(&e),
    }
}

/// Opens a sealed challenge from the inbox (E2EE open with the sync group
/// key). The host MUST display `data.context` and force a typed number input
/// before calling `persona_nm_sign` — tap-only approval is forbidden.
///
/// # Safety
/// All three pointers must be valid null-terminated UTF-8 string pointers.
#[no_mangle]
pub unsafe extern "C" fn persona_nm_open_challenge(
    group_key_b64: *const c_char,
    device_id: *const c_char,
    sealed_b64: *const c_char,
) -> *mut c_char {
    let args = match parse_args3(group_key_b64, device_id, sealed_b64) {
        Ok(v) => v,
        Err(e) => return err_envelope(&e),
    };
    let payload = {
        let key = match B64.decode(args.0.as_bytes()) {
            Ok(bytes) if bytes.len() == 32 => bytes,
            _ => return err_envelope("group key must be 32 base64 bytes"),
        };
        let sealed = match B64.decode(args.2.as_bytes()) {
            Ok(bytes) => bytes,
            Err(_) => return err_envelope("sealed challenge must be base64"),
        };
        match persona_core::auth::number_matching::open_challenge(&key, &sealed) {
            Ok(p) => p,
            Err(e) => return err_envelope(&e.to_string()),
        }
    };
    ok_envelope(&serde_json::json!({
        "txid": payload.txid,
        "digits": payload.digits,
        "expires_at": payload.expires_at,
        "context": payload.context,
    }))
}

/// Signs a decision locally (the typed `number` must match what the host
/// displayed; same-device downgrades pass an empty number with
/// `same_device=true`). Returns the wire envelope for `persona_nm_respond`.
///
/// # Safety
/// All seven pointers must be valid null-terminated UTF-8 string pointers.
#[no_mangle]
pub unsafe extern "C" fn persona_nm_sign(
    group_key_b64: *const c_char,
    device_id: *const c_char,
    txid: *const c_char,
    number: *const c_char,
    context_json: *const c_char,
    decision: *const c_char,
    same_device: *const c_char,
) -> *mut c_char {
    let args = match parse_args4(group_key_b64, device_id, txid, number) {
        Ok(v) => v,
        Err(e) => return err_envelope(&e),
    };
    let context_json = match crate::ptr_to_str(context_json) {
        Ok(v) => v,
        Err(e) => return err_envelope(&e),
    };
    let decision = match crate::ptr_to_str(decision) {
        Ok(v) => v,
        Err(e) => return err_envelope(&e),
    };
    let same_device = match crate::ptr_to_str(same_device) {
        Ok("true") => true,
        Ok("false") => false,
        _ => return err_envelope("same_device must be \"true\" or \"false\""),
    };
    let decision = match decision {
        "approve" => persona_core::auth::number_matching::NmDecision::Approve,
        "deny" => persona_core::auth::number_matching::NmDecision::Deny,
        "panic" => persona_core::auth::number_matching::NmDecision::Panic,
        _ => return err_envelope("decision must be approve|deny|panic"),
    };
    let key = match B64.decode(args.0.as_bytes()) {
        Ok(bytes) if bytes.len() == 32 => bytes,
        _ => return err_envelope("group key must be 32 base64 bytes"),
    };
    let context: persona_core::auth::number_matching::NmContext =
        match serde_json::from_str(context_json) {
            Ok(v) => v,
            Err(e) => return err_envelope(&format!("context_json invalid: {e}")),
        };
    let signing = persona_core::auth::number_matching::derive_signing_key(&key, &args.1);
    let envelope = match persona_core::auth::number_matching::sign_response(
        &signing,
        &args.2,
        &args.3,
        &context,
        decision,
        same_device,
    ) {
        Ok(v) => v,
        Err(e) => return err_envelope(&e.to_string()),
    };
    ok_envelope(&serde_json::json!({
        "payload": envelope.payload,
        "signature": envelope.signature,
    }))
}

/// Submits the signed decision (`POST /api/v1/nm/challenges/{txid}/response`);
/// `data.status` carries the relay-recorded outcome.
///
/// # Safety
/// All five pointers must be valid null-terminated UTF-8 string pointers.
#[no_mangle]
pub unsafe extern "C" fn persona_nm_respond(
    base_url: *const c_char,
    token: *const c_char,
    txid: *const c_char,
    payload: *const c_char,
    signature: *const c_char,
) -> *mut c_char {
    let (base, token) = match parse_args2(base_url, token) {
        Ok(v) => v,
        Err(e) => return err_envelope(&e),
    };
    let txid = match crate::ptr_to_str(txid) {
        Ok(v) => v.to_string(),
        Err(e) => return err_envelope(&e),
    };
    let envelope = match (crate::ptr_to_str(payload), crate::ptr_to_str(signature)) {
        (Ok(p), Ok(s)) => NmResponseEnvelope {
            payload: p.to_string(),
            signature: s.to_string(),
        },
        (Err(e), _) | (_, Err(e)) => return err_envelope(&e),
    };
    let data = runtime::block_on(async {
        with_nm(&base, "respond", move |client| async move {
            let status = client.respond(&token, &txid, &envelope).await?;
            Ok(serde_json::json!({ "status": status }))
        })
        .await
    });
    match data {
        Ok(v) => ok_envelope(&v),
        Err(e) => err_envelope(&e),
    }
}

/// Polls panic alerts (`GET /api/v1/nm/alerts`, fetch consumes); passed
/// through verbatim in `data.alerts`.
///
/// # Safety
/// Both pointers must be valid null-terminated UTF-8 string pointers.
#[no_mangle]
pub unsafe extern "C" fn persona_nm_alerts(
    base_url: *const c_char,
    token: *const c_char,
) -> *mut c_char {
    let (base, token) = match parse_args2(base_url, token) {
        Ok(v) => v,
        Err(e) => return err_envelope(&e),
    };
    let data = runtime::block_on(async {
        with_nm(&base, "alerts", move |client| async move {
            let items = client.alerts(&token).await?;
            Ok(serde_json::json!({ "alerts": items }))
        })
        .await
    });
    match data {
        Ok(v) => ok_envelope(&v),
        Err(e) => err_envelope(&e),
    }
}

// --- borrowed-string parsing (null / non-UTF-8 land in the error envelope) ---

struct Args4(String, String, String, String);
struct Args3(String, String, String);
type Args2 = (String, String);

unsafe fn parse_args4(
    a: *const c_char,
    b: *const c_char,
    c: *const c_char,
    d: *const c_char,
) -> Result<Args4, String> {
    Ok(Args4(
        crate::ptr_to_str(a)?.to_string(),
        crate::ptr_to_str(b)?.to_string(),
        crate::ptr_to_str(c)?.to_string(),
        crate::ptr_to_str(d)?.to_string(),
    ))
}

unsafe fn parse_args3(
    a: *const c_char,
    b: *const c_char,
    c: *const c_char,
) -> Result<Args3, String> {
    Ok(Args3(
        crate::ptr_to_str(a)?.to_string(),
        crate::ptr_to_str(b)?.to_string(),
        crate::ptr_to_str(c)?.to_string(),
    ))
}

unsafe fn parse_args2(a: *const c_char, b: *const c_char) -> Result<Args2, String> {
    Ok((
        crate::ptr_to_str(a)?.to_string(),
        crate::ptr_to_str(b)?.to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    fn take(ptr: *mut c_char) -> serde_json::Value {
        let s = unsafe { CString::from_raw(ptr) }.into_string().unwrap();
        serde_json::from_str(&s).unwrap()
    }

    #[test]
    fn null_argument_lands_in_error_envelope() {
        let out = unsafe {
            persona_remote_login(
                CString::new("http://127.0.0.1:1").unwrap().into_raw(),
                std::ptr::null(),
                CString::new("pw").unwrap().into_raw(),
            )
        };
        let v = take(out);
        assert_eq!(v["ok"], false);
        assert_eq!(v["error"], "null argument", "{v}");
    }

    #[test]
    fn unreachable_server_lands_in_error_envelope() {
        // Port 1 on loopback: nothing listens, the client must fail closed
        // into the envelope instead of panicking across the FFI boundary.
        let out = unsafe {
            persona_remote_login(
                CString::new("http://127.0.0.1:1").unwrap().into_raw(),
                CString::new("phone").unwrap().into_raw(),
                CString::new("pw").unwrap().into_raw(),
            )
        };
        let v = take(out);
        assert_eq!(v["ok"], false);
        assert!(v["error"].as_str().unwrap().contains("login failed"), "{v}");
    }
}
