use super::*;

pub(super) async fn handle_get_suggestions(
    db_path: &Path,
    state_dir: &Path,
    req: BridgeRequest,
) -> Result<BridgeResponse<serde_json::Value>> {
    require_authenticated_session(state_dir, &req)?;
    let parsed: SuggestionsPayload =
        serde_json::from_value(req.payload).context("invalid payload for get_suggestions")?;
    let host = origin_to_host(&parsed.origin)?;
    let form_type = parsed.form_type.as_deref().unwrap_or("login");

    // Stage 4 (context-aware, bridge half): optional host/cwd signals
    // let the bridge rank the context-suggested identity's
    // credentials first and carry an identity-level `context` field.
    // Old extensions send neither and see byte-identical responses.
    // PERSONA_NO_CONTEXT opts the layer out (gate lives in the seam);
    // any load failure degrades to no suggestion (design §10).
    let context = context_suggestion_for_bridge(db_path, &host, &parsed).await;
    let items = get_credential_suggestions(db_path, &host, form_type, context.as_ref()).await?;
    let payload = serde_json::to_value(SuggestionsResponse {
        items,
        suggesting_for: host,
        context,
    })?;
    Ok(ok(req.request_id, "suggestions_response", payload))
}

pub(super) async fn handle_request_fill(
    db_path: &Path,
    state_dir: &Path,
    req: BridgeRequest,
) -> Result<BridgeResponse<serde_json::Value>> {
    require_authenticated_session(state_dir, &req)?;
    let parsed: FillPayload =
        serde_json::from_value(req.payload).context("invalid payload for request_fill")?;
    let host = origin_to_host(&parsed.origin)?;

    // Security: Require user gesture for fill operations.
    // This prevents malicious scripts from silently exfiltrating credentials.
    let require_gesture = gesture_required();

    if require_gesture && !parsed.user_gesture {
        warn!(
            origin = %parsed.origin,
            item_id = %parsed.item_id,
            "fill request rejected: user_gesture required but not provided"
        );
        return Err(anyhow!(
            "user_gesture_required: fill operations must be triggered by explicit user action"
        ));
    }

    let fill = vault_fill::fields(db_path, &parsed).await?;

    // Audit log: successful fill
    info!(
        event = "bridge_fill_success",
        origin = %parsed.origin,
        host = %host,
        item_id = %parsed.item_id,
        user_gesture = parsed.user_gesture,
        "credential fill completed"
    );

    let payload = serde_json::to_value(fill)?;
    Ok(ok(req.request_id, "fill_response", payload))
}
