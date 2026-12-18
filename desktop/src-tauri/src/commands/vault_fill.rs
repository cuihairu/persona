//! Only the authorized login fields leave the vault for desktop filling.
use super::*;

pub(super) async fn password<T>(
    state: &AppState,
    uuid: Uuid,
) -> std::result::Result<(String, String), ApiResponse<T>> {
    let service_guard = state.service.lock().await;
    let Some(service) = service_guard.as_ref() else {
        return Err(ApiResponse::error("Service not initialized".to_string()));
    };
    let credential = match service.local_fill_credential(&uuid).await {
        Ok(c) => c,
        Err(e) => {
            let (code, msg) = map_persona_error(&e);
            return Err(ApiResponse::error_maybe_coded(code, msg));
        }
    };
    if !credential.is_active || credential.credential_type != CredentialType::Password {
        return Err(ApiResponse::error(
            "Desktop fill requires an active password credential".to_string(),
        ));
    }
    let data = match service.local_fill_data(&credential).await {
        Ok(d) => d,
        Err(e) => {
            let (code, msg) = map_persona_error(&e);
            return Err(ApiResponse::error_maybe_coded(code, msg));
        }
    };
    let password = match extract_secret_field(&data, "password") {
        Ok(p) => p,
        Err(msg) => {
            return Err(ApiResponse::error(format!(
                "Desktop fill supports password credentials only: {msg}"
            )))
        }
    };
    let username = credential.username.unwrap_or_default();

    Ok((username, password))
}
