//! Vault side of browser filling. No vault handle or unfiltered payload crosses this interface.
use super::*;
use persona_core::models::Credential;
use uuid::Uuid;

async fn authorized(
    db_path: &Path,
    item_id: Uuid,
    gesture: bool,
) -> Result<(PersonaService, Credential)> {
    let (service, active_identity_id) = open_unlocked_service(db_path).await?;
    use persona_core::authz::{AuthzContext, AuthzPrincipal};
    if gesture {
        service
            .record_operation_verification(persona_core::authz::AuthzAction::Use)
            .await;
    }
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

    if !cred.is_active {
        return Err(anyhow!("not_found"));
    }
    Ok((service, cred))
}

pub(super) async fn fields(db_path: &Path, parsed: &FillPayload) -> Result<FillResponse> {
    let origin = &parsed.origin;
    let host = origin_to_host(origin)?;
    let item_id =
        Uuid::parse_str(&parsed.item_id).map_err(|e| anyhow!("invalid item_id uuid: {e}"))?;
    let (service, cred) = authorized(db_path, item_id, parsed.user_gesture).await?;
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
            origin = %origin,
            host = %host,
            cred_url = ?cred.url,
            item_id = %item_id,
            "fill request rejected: origin mismatch"
        );
        return Err(anyhow!(
            "origin_mismatch: request origin does not match credential URL"
        ));
    }

    let data = service
        .get_credential_data(&item_id)
        .await?
        .ok_or_else(|| anyhow!("not_found"))?;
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

    Ok(fill)
}

pub(super) async fn otp(db_path: &Path, parsed: &TotpPayload) -> Result<TotpResponse> {
    let origin = &parsed.origin;
    let host = origin_to_host(origin)?;
    let item_id =
        Uuid::parse_str(&parsed.item_id).map_err(|e| anyhow!("invalid item_id uuid: {e}"))?;
    let (service, cred) = authorized(db_path, item_id, parsed.user_gesture).await?;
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
            origin = %origin,
            host = %host,
            cred_url = ?cred.url,
            item_id = %item_id,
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

    Ok(TotpResponse {
        code: code.code,
        remaining_seconds: code.remaining_seconds,
        period: code.period,
    })
}
