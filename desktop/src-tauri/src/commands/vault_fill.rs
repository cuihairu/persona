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
    // Fill is its own ruling (`V1-AUTHZ-007`): the same `Use` gate the bridge
    // `request_fill` command runs, so one resource policy constrains both
    // faces. The caller binds the target before and after this operation.
    if let Err(e) = service
        .ensure_credential_fill_allowed_as(
            &persona_core::authz::AuthzPrincipal::LocalSession,
            persona_core::authz::AuthzContext::LOCAL,
            &uuid,
        )
        .await
    {
        let (code, msg) = map_persona_error(&e);
        return Err(ApiResponse::error_maybe_coded(
            code,
            format!("Fill denied: {msg}"),
        ));
    }
    // Username goes through metadata (low sensitivity), the password through the
    // decryption path (the same audit surface as reveal)
    let credential = match service.get_credential(&uuid).await {
        Ok(Some(c)) => c,
        Ok(None) => return Err(ApiResponse::error("Credential not found".to_string())),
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
    let data = match service.get_credential_data(&uuid).await {
        Ok(Some(d)) => d,
        Ok(None) => return Err(ApiResponse::error("Credential not found".to_string())),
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
