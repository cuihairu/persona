use super::*;
use persona_core::crypto::game_token::{
    generate_code_now, ExplicitOtpCounterRequired, GameTokenCode,
};

pub(super) fn generate_bridge_otp(data: &CredentialData) -> Result<GameTokenCode> {
    if !matches!(
        data,
        CredentialData::TwoFactor(_) | CredentialData::GameToken(_)
    ) {
        return Err(anyhow!("unsupported_credential_type"));
    }
    generate_code_now(data).map_err(|error| {
        if error.is::<ExplicitOtpCounterRequired>() {
            anyhow!("hotp_not_supported: {error}")
        } else {
            error
        }
    })
}

pub(super) async fn handle_get_totp(
    db_path: &Path,
    state_dir: &Path,
    req: BridgeRequest,
) -> Result<BridgeResponse<serde_json::Value>> {
    require_authenticated_session(state_dir, &req)?;
    let parsed: TotpPayload =
        serde_json::from_value(req.payload).context("invalid payload for get_totp")?;
    let host = origin_to_host(&parsed.origin)?;

    let require_gesture = gesture_required();

    if require_gesture && !parsed.user_gesture {
        warn!(
            origin = %parsed.origin,
            item_id = %parsed.item_id,
            "totp request rejected: user_gesture required but not provided"
        );
        return Err(anyhow!(
            "user_gesture_required: totp must be triggered by explicit user action"
        ));
    }

    let (service, active_identity_id) = open_unlocked_service(db_path).await?;

    let item_id =
        uuid::Uuid::parse_str(&parsed.item_id).map_err(|e| anyhow!("invalid item_id uuid: {e}"))?;

    let cred = service
        .get_credential(&item_id)
        .await?
        .ok_or_else(|| anyhow!("not_found"))?;
    if let Some(active) = active_identity_id {
        if cred.identity_id != active {
            return Err(anyhow!(
                "wrong_identity: switch active identity to access this credential"
            ));
        }
    }
    if cred.credential_type != CredentialType::TwoFactor {
        return Err(anyhow!("unsupported_credential_type"));
    }

    if cred.url.is_none() {
        return Err(anyhow!(
            "origin_binding_required: totp entries must have a URL set"
        ));
    }

    if !validate_origin_binding(&host, cred.url.as_deref()) {
        warn!(
            origin = %parsed.origin,
            host = %host,
            cred_url = ?cred.url,
            item_id = %parsed.item_id,
            "totp request rejected: origin mismatch"
        );
        return Err(anyhow!(
            "origin_mismatch: request origin does not match credential URL"
        ));
    }

    let data = service
        .get_credential_data(&item_id)
        .await?
        .ok_or_else(|| anyhow!("not_found"))?;

    let code = generate_bridge_otp(&data)?;

    info!(
        event = "bridge_totp_success",
        origin = %parsed.origin,
        host = %host,
        item_id = %parsed.item_id,
        item_name = %cred.name,
        "totp code generated"
    );

    Ok(ok(
        req.request_id,
        "totp_response",
        serde_json::to_value(TotpResponse {
            code: code.code,
            remaining_seconds: code.remaining_seconds,
            period: code.period,
        })?,
    ))
}
