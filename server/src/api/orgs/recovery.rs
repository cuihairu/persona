//! ORG-004 (DR-6): org-assisted password reset — the recovery-key escrow flow.
//!
//! A confirmed member voluntarily escrows their personal recovery key (sealed
//! with the org_key, so the server sees only ciphertext) when the org's
//! `allow_org_password_reset` policy is on. An owner/admin can then perform a
//! reset, which hands the escrow to them (one-shot: it is wiped on handover)
//! to return to the member out-of-band; every escrow and reset is audited.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sqlx::Row;

use super::{decode_envelope, membership_of, record_event, require_org_admin, ApiError, ErrorItem};
use crate::auth::AccountId;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct EscrowRequest {
    /// The member's recovery key sealed with the org_key (base64).
    pub reset_password_key: String,
}

#[derive(Debug, Serialize)]
pub struct ResetResult {
    pub account_id: String,
    /// The escrowed recovery key, handed to the performing admin (base64).
    pub reset_password_key: String,
}

/// Whether the org's allow_org_password_reset policy row is enabled with a
/// truthy value.
async fn reset_policy_enabled(state: &AppState, org_id: &str) -> Result<bool, ApiError> {
    let row = state
        .db
        .query(
            "SELECT policy_value, enabled FROM org_policies \
             WHERE org_id = ? AND policy_key = 'allow_org_password_reset'",
        )
        .bind(org_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let Some(row) = row else { return Ok(false) };
    let enabled: i64 = row.get("enabled");
    if enabled == 0 {
        return Ok(false);
    }
    let value: String = row.get("policy_value");
    Ok(serde_json::from_str::<serde_json::Value>(&value)
        .map(|v| v == serde_json::Value::Bool(true))
        .unwrap_or(false))
}

/// PUT /{org_id}/members/reset-password-key — escrow the caller's recovery
/// key (confirmed members only, policy-gated).
pub async fn escrow_reset_key(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
    Json(req): Json<EscrowRequest>,
) -> Result<StatusCode, ApiError> {
    let Some(membership) = membership_of(&state, &org_id, &account.0).await? else {
        return Err(ApiError::absent("organization not found"));
    };
    if membership.status != "confirmed" {
        return Err(ApiError::forbidden(
            "only confirmed members can escrow a recovery key",
        ));
    }
    if !reset_policy_enabled(&state, &org_id).await? {
        return Err(ApiError::validation(
            "password reset escrow is disabled",
            vec![ErrorItem::batch(
                "allow_org_password_reset",
                "the organization must enable the reset policy first",
            )],
        ));
    }
    let key = decode_envelope("reset_password_key", &req.reset_password_key)?;
    state
        .db
        .query(
            "UPDATE org_members SET reset_password_key = ?, updated_at = ? \
             WHERE org_id = ? AND account_id = ?",
        )
        .bind(key)
        .bind(crate::db::dialect::Dialect::now_rfc3339())
        .bind(&org_id)
        .bind(&account.0)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "reset_password_escrowed",
        Some("member"),
        Some(&account.0),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /{org_id}/members/reset-password-key — withdraw the caller's
/// escrow.
pub async fn withdraw_reset_key(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let Some(membership) = membership_of(&state, &org_id, &account.0).await? else {
        return Err(ApiError::absent("organization not found"));
    };
    if membership.status == "revoked" {
        return Err(ApiError::absent("organization not found"));
    }
    state
        .db
        .query(
            "UPDATE org_members SET reset_password_key = NULL, updated_at = ? \
             WHERE org_id = ? AND account_id = ?",
        )
        .bind(crate::db::dialect::Dialect::now_rfc3339())
        .bind(&org_id)
        .bind(&account.0)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "reset_password_withdrawn",
        Some("member"),
        Some(&account.0),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// POST /{org_id}/members/{account_id}/reset-password — an owner/admin
/// performs the assisted reset: the escrowed key is returned once (and
/// wiped), to be returned to the member out-of-band. Audited, always.
pub async fn perform_password_reset(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, target_id)): Path<(String, String)>,
) -> Result<Json<ResetResult>, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    let Some(target) = membership_of(&state, &org_id, &target_id).await? else {
        return Err(ApiError::absent("member not found"));
    };
    if target.status != "confirmed" {
        return Err(ApiError::conflict("only a confirmed member can be reset"));
    }
    let row = state
        .db
        .query("SELECT reset_password_key FROM org_members WHERE org_id = ? AND account_id = ?")
        .bind(&org_id)
        .bind(&target_id)
        .fetch_one(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let key: Option<Vec<u8>> = row.get("reset_password_key");
    let Some(key) = key else {
        return Err(ApiError::conflict(
            "the member has not escrowed a recovery key",
        ));
    };
    // One-shot handover: the escrow is consumed by the reset.
    state
        .db
        .query(
            "UPDATE org_members SET reset_password_key = NULL, updated_at = ? \
             WHERE org_id = ? AND account_id = ?",
        )
        .bind(crate::db::dialect::Dialect::now_rfc3339())
        .bind(&org_id)
        .bind(&target_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "password_reset_performed",
        Some("member"),
        Some(&target_id),
        None,
    )
    .await?;
    Ok(Json(ResetResult {
        account_id: target_id,
        reset_password_key: B64.encode(key),
    }))
}
