use super::*;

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
        match data.as_ref() {
            Some(value @ CredentialData::TwoFactor(tf)) => {
                match persona_core::crypto::game_token::generate_code_now(value) {
                    Ok(generated) => ok_envelope(&TotpCodeResponse {
                        code: generated.code,
                        remaining_seconds: generated.remaining_seconds,
                        period: generated.period,
                        digits: tf.digits.clamp(4, 10),
                        algorithm: tf.algorithm.clone(),
                        issuer: tf.issuer.clone(),
                        account_name: tf.account_name.clone(),
                    }),
                    Err(e) => err_envelope(&format!("Failed to generate TOTP code: {}", e)),
                }
            }
            // Game tokens go through the core unified dispatcher (Steam Guard
            // can be computed offline; bound providers error here instead of
            // generating a bogus code)
            Some(value @ CredentialData::GameToken(gt)) => {
                match persona_core::crypto::game_token::generate_code_now(value) {
                    Ok(generated) => ok_envelope(&TotpCodeResponse {
                        code: generated.code,
                        remaining_seconds: generated.remaining_seconds,
                        period: generated.period,
                        digits: persona_core::crypto::STEAM_GUARD_DIGITS as u8,
                        algorithm: gt.provider.to_ascii_uppercase(),
                        issuer: gt.issuer.clone(),
                        account_name: gt.account_name.clone(),
                    }),
                    Err(e) => err_envelope(&format!("Failed to generate game token code: {}", e)),
                }
            }
            Some(_) => err_envelope("Credential is not a TwoFactor entry"),
            None => err_envelope("Credential not found"),
        }
    })
}
