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

    // For now, require a master password via environment variable for automation.
    // In the 1Password-like model, this step should be delegated to Desktop (UI + biometrics).
    let (service, active_identity_id) = open_unlocked_service(db_path).await?;

    // Fetch decrypted credential data.
    let item_id =
        uuid::Uuid::parse_str(&parsed.item_id).map_err(|e| anyhow!("invalid item_id uuid: {e}"))?;

    // Fill is its own ruling (`V1-AUTHZ-007`): the same `Use` gate the
    // desktop fill command runs, so one resource policy constrains both
    // faces. Origin/target validation stays above and below. A ghost
    // item keeps the wire-facing `not_found` string. The gesture is
    // the user verification for the tier re-auth window
    // (`V1-SEC-003`), recorded ahead of the gate.
    use persona_core::authz::{AuthzContext, AuthzPrincipal};
    service
        .record_operation_verification(persona_core::authz::AuthzAction::Use)
        .await;
    if let Err(e) = service
        .ensure_credential_fill_allowed_as(
            &AuthzPrincipal::LocalSession,
            AuthzContext::LOCAL,
            &item_id,
        )
        .await
    {
        if matches!(
            e.downcast_ref::<PersonaError>(),
            Some(PersonaError::NotFound(_))
        ) {
            return Err(anyhow!("not_found"));
        }
        return Err(e);
    }

    let data = service
        .get_credential_data(&item_id)
        .await?
        .ok_or_else(|| anyhow!("not_found"))?;

    // Only allow filling password credentials.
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
    // Password and BankCard credentials are fillable. Bank cards
    // deliberately skip origin binding below: cred.url is None for
    // cards and validate_origin_binding already allows that.
    if cred.credential_type != CredentialType::Password
        && cred.credential_type != CredentialType::BankCard
    {
        return Err(anyhow!("unsupported_credential_type"));
    }

    // Security: Origin binding - verify the request origin matches the credential's URL.
    let origin_valid = validate_origin_binding(&host, cred.url.as_deref());
    if !origin_valid {
        warn!(
            origin = %parsed.origin,
            host = %host,
            cred_url = ?cred.url,
            item_id = %parsed.item_id,
            "fill request rejected: origin mismatch"
        );
        return Err(anyhow!(
            "origin_mismatch: request origin does not match credential URL"
        ));
    }

    let fill = match data {
        CredentialData::Password(p) => FillResponse {
            username: cred.username.clone().or(p.email.clone()),
            password: Some(p.password),
            card: None,
        },
        // CVV is intentionally absent: fill targets page DOM inputs
        // readable by page scripts; CVV is copy-only (clipboard).
        CredentialData::BankCard(c) => FillResponse {
            username: None,
            password: None,
            card: Some(CardFillData {
                card_number: c.card_number,
                cardholder_name: c.cardholder_name,
                expiry_date: c.expiry_date,
            }),
        },
        CredentialData::Raw(_) => FillResponse {
            username: cred.username.clone(),
            password: None,
            card: None,
        },
        _ => FillResponse {
            username: cred.username.clone(),
            password: None,
            card: None,
        },
    };

    // Audit log: successful fill
    info!(
        event = "bridge_fill_success",
        origin = %parsed.origin,
        host = %host,
        item_id = %parsed.item_id,
        item_name = %cred.name,
        user_gesture = parsed.user_gesture,
        "credential fill completed"
    );

    let payload = serde_json::to_value(fill)?;
    Ok(ok(req.request_id, "fill_response", payload))
}
