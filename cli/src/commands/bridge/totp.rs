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

    let code = vault_fill::otp(db_path, &parsed).await?;

    info!(
        event = "bridge_totp_success",
        origin = %parsed.origin,
        host = %host,
        item_id = %parsed.item_id,
        "totp code generated"
    );

    Ok(ok(
        req.request_id,
        "totp_response",
        serde_json::to_value(code)?,
    ))
}
