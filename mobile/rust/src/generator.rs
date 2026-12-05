//! Password generator FFI (`MOBILE-CORE-002`).
//!
//! Pure computation — no vault access and no unlock needed (same posture as
//! the desktop `generate_password_advanced` command, which the mobile
//! entries share with the host's generator screen). Invalid option
//! combinations pass through core's validation errors as the error envelope
//! instead of being silently clamped or adjusted.

use std::os::raw::c_char;

use persona_core::password::{PasswordGenerator, PasswordGeneratorOptions};

use crate::business::{err_envelope, ok_envelope};

#[derive(serde::Deserialize)]
#[serde(default)]
struct GeneratePasswordPayload {
    /// Minimum 4 (core's validation floor).
    length: usize,
    include_lowercase: bool,
    include_uppercase: bool,
    include_numbers: bool,
    include_symbols: bool,
    pronounceable: bool,
    /// Diceware passphrase word count (3..=10); conflicts with
    /// `pronounceable`. Ignored by core when `None`.
    words: Option<usize>,
    /// How many passwords to return in one call (default 1, capped at 10).
    count: Option<usize>,
}

impl Default for GeneratePasswordPayload {
    fn default() -> Self {
        Self {
            length: 16,
            include_lowercase: true,
            include_uppercase: true,
            include_numbers: true,
            include_symbols: true,
            pronounceable: false,
            words: None,
            count: None,
        }
    }
}

/// count defaults to 1 and is capped at 10 (the desktop slider backstop).
fn effective_count(count: Option<usize>) -> usize {
    count.unwrap_or(1).clamp(1, 10)
}

/// Generates password(s) from core options.
///
/// payload JSON: `{"length"?, "include_lowercase"?, "include_uppercase"?,
/// "include_numbers"?, "include_symbols"?, "pronounceable"?, "words"?,
/// "count"?}` — every field defaults (core defaults = 16 chars, all four
/// character sets). Invalid option combinations return the unified error
/// envelope (length below 4, no character set enabled, pronounceable
/// without letters, words out of range, words + pronounceable); the
/// password(s) land in `data.passwords`.
///
/// # Safety
/// `payload` must be a valid null-terminated UTF-8 JSON string pointer.
#[no_mangle]
pub unsafe extern "C" fn persona_generate_password(payload: *const c_char) -> *mut c_char {
    // ptr_to_str rejects null/non-UTF-8 (returns Err rather than UB)
    let raw = match crate::ptr_to_str(payload) {
        Ok(v) => v,
        Err(e) => return err_envelope(&e),
    };
    let parsed: Result<GeneratePasswordPayload, String> = if raw.is_empty() {
        Ok(GeneratePasswordPayload::default())
    } else {
        serde_json::from_str(raw).map_err(|e| format!("Invalid JSON payload: {}", e))
    };
    let payload = match parsed {
        Ok(p) => p,
        Err(e) => return err_envelope(&e),
    };
    let options = PasswordGeneratorOptions {
        // Oversized lengths are capped (desktop parity: 4..=256 lower bound
        // stays core's loud validation error), not silently stretched
        length: payload.length.min(256),
        include_lowercase: payload.include_lowercase,
        include_uppercase: payload.include_uppercase,
        include_numbers: payload.include_numbers,
        include_symbols: payload.include_symbols,
        pronounceable: payload.pronounceable,
        words: payload.words,
    };
    let mut passwords = Vec::with_capacity(effective_count(payload.count));
    for _ in 0..effective_count(payload.count) {
        match PasswordGenerator::generate(&options) {
            Ok(password) => passwords.push(password),
            Err(e) => return err_envelope(&format!("Failed to generate password: {}", e)),
        }
    }
    ok_envelope(&serde_json::json!({ "passwords": passwords }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{cstr, test_lock};
    use std::ffi::CStr;

    fn gen(payload: &str) -> *mut c_char {
        unsafe { persona_generate_password(cstr(payload).as_ptr()) }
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
        assert_eq!(
            value["ok"],
            serde_json::json!(true),
            "expected ok envelope: {}",
            value
        );
        value
    }

    fn expect_err(ptr: *mut c_char) -> String {
        let value = take_json(ptr);
        assert_eq!(
            value["ok"],
            serde_json::json!(false),
            "expected error envelope: {}",
            value
        );
        value["error"].as_str().unwrap().to_string()
    }

    fn first_password(payload: &str) -> String {
        let data = expect_ok(gen(payload))["data"].clone();
        data["passwords"].as_array().unwrap()[0]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[test]
    fn generate_password_matches_core_options() {
        let _guard = test_lock();

        // Pure computation: works with no initialized service at all
        crate::state::reset_state();
        let password = first_password("{}");
        assert_eq!(password.len(), 16);
        assert_eq!(password.len(), 16);
        assert!(password.chars().any(|c| c.is_ascii_lowercase()));
        assert!(password.chars().any(|c| c.is_ascii_uppercase()));
        assert!(password.chars().any(|c| c.is_ascii_digit()));
        assert!(password
            .chars()
            .any(|c| "!@#$%^&*()_+-=[]{}|;:,.<>?".contains(c)));

        // Restricting the sets: only lowercase + numbers may appear
        let password = first_password(
            r#"{"length":32,"include_lowercase":true,"include_uppercase":false,
               "include_numbers":true,"include_symbols":false}"#,
        );
        assert_eq!(password.len(), 32);
        assert!(password
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()));
        assert!(password.bytes().any(|b| b.is_ascii_digit()));

        // Pronounceable mode: letters only when the digit/symbol sets are off
        // (core injects one digit/symbol per enabled set into the letter
        // alternation, so the default sets legitimately break pure-alpha)
        let password = first_password(
            r#"{"length":12,"pronounceable":true,"include_numbers":false,
               "include_symbols":false}"#,
        );
        assert_eq!(password.len(), 12);
        assert!(password.bytes().all(|b| b.is_ascii_alphabetic()));

        // Word passphrase: N dash-joined lowercase words
        let password = first_password(r#"{"words":5}"#);
        let words: Vec<&str> = password.split('-').collect();
        assert_eq!(words.len(), 5);
        assert!(words
            .iter()
            .all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase())));

        // count: multiple passwords in one call, distinct output
        let data = expect_ok(gen(r#"{"count":3}"#))["data"].clone();
        let passwords = data["passwords"].as_array().unwrap();
        assert_eq!(passwords.len(), 3);
        let unique: std::collections::HashSet<&str> =
            passwords.iter().filter_map(|p| p.as_str()).collect();
        assert_eq!(unique.len(), 3, "generated passwords must differ");
    }

    #[test]
    fn generate_password_rejects_invalid_options() {
        let _guard = test_lock();

        // length below core's floor
        let err = expect_err(gen(r#"{"length":2}"#));
        assert!(err.contains("at least 4"), "unexpected error: {}", err);

        // no character set enabled
        let err = expect_err(gen(
            r#"{"include_lowercase":false,"include_uppercase":false,
                   "include_numbers":false,"include_symbols":false}"#,
        ));
        assert!(
            err.contains("At least one character set"),
            "unexpected error: {}",
            err
        );

        // words out of range
        let err = expect_err(gen(r#"{"words":2}"#));
        assert!(
            err.contains("between 3 and 10"),
            "unexpected error: {}",
            err
        );

        // words + pronounceable conflict
        let err = expect_err(gen(r#"{"words":4,"pronounceable":true}"#));
        assert!(
            err.contains("cannot be combined"),
            "unexpected error: {}",
            err
        );

        // pronounceable without letters
        let err = expect_err(gen(r#"{"pronounceable":true,"include_lowercase":false,
                   "include_uppercase":false}"#));
        assert!(
            err.contains("require lowercase and/or uppercase"),
            "unexpected error: {}",
            err
        );

        // bad JSON and the null pointer (ptr_to_str defense)
        assert!(expect_err(gen("{oops")).starts_with("Invalid JSON payload"));
        assert_eq!(
            expect_err(unsafe { persona_generate_password(std::ptr::null()) }),
            "null argument"
        );
    }

    #[test]
    fn generate_password_bounds_length_and_count() {
        let _guard = test_lock();

        // Oversized length is capped (desktop parity), not an error
        let password = first_password(r#"{"length":100000}"#);
        assert_eq!(password.len(), 256);

        // Oversized count is capped at 10
        let data = expect_ok(gen(r#"{"count":99}"#))["data"].clone();
        assert_eq!(data["passwords"].as_array().unwrap().len(), 10);
    }
}
