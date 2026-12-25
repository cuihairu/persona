//! MT-IAM-001a: SCIM provisioning token management (`/{org_id}/scim-tokens`)
//! — the human rail behind `require_org_admin`.
//!
//! A SCIM token is an org-scoped bearer credential the enterprise IdP presents
//! on `/scim/v2/*`. The plaintext is a high-entropy random string stored as a
//! base64url SHA-256 digest (`token_hash`) and returned **exactly once** — in
//! the create / rotate response. Every list/rotate/revoke response carries
//! metadata only, so a leaked listing can never reveal a usable credential.
//!
//! A SCIM token grants **only** the SCIM provisioning surface. It never
//! authenticates to the org management API, vault content, envelope routes,
//! or these management endpoints — a SCIM bearer presented there fails the
//! account-bearer identity check like any other wrong credential.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{record_event, require_org_admin, ApiError, ErrorItem};
use crate::auth::AccountId;
use crate::db::dialect::Dialect;
use crate::db::repo::{OrgScimTokenRow, OrgScimTokensRepository};
use crate::state::AppState;

const MAX_TOKEN_NAME_LEN: usize = 100;

/// Generate a SCIM bearer token (random 32 bytes, base64url, `psc_` prefix).
/// Returned to the caller exactly once.
pub(crate) fn generate_scim_token() -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    let raw: [u8; 32] = rand::random();
    format!("psc_{}", URL_SAFE_NO_PAD.encode(raw))
}

/// The base64url SHA-256 digest — the only form that ever touches the database
/// (high-entropy secret, like notification tickets, no slow hash needed).
pub(crate) fn hash_scim_token(token: &str) -> String {
    persona_core::auth::oidc::hash_secret(token)
}

#[derive(Debug, Deserialize)]
pub struct CreateScimTokenRequest {
    pub name: String,
}

/// A token's metadata (never the plaintext, never the digest).
#[derive(Debug, Serialize)]
pub struct ScimTokenMeta {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub created_by: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
}

impl From<&OrgScimTokenRow> for ScimTokenMeta {
    fn from(row: &OrgScimTokenRow) -> Self {
        Self {
            id: row.id.clone(),
            org_id: row.org_id.clone(),
            name: row.name.clone(),
            created_by: row.created_by.clone(),
            created_at: row.created_at.clone(),
            last_used_at: row.last_used_at.clone(),
            revoked_at: row.revoked_at.clone(),
        }
    }
}

/// The one-time plaintext rides with the token metadata on create/rotate.
#[derive(Debug, Serialize)]
pub struct ScimTokenResponse {
    pub token: ScimTokenMeta,
    /// Returned exactly once (create/rotate). Never stored, logged or listed.
    pub bearer: String,
}

fn validate_token_name(name: &str) -> Result<(), ApiError> {
    let name = name.trim();
    if name.is_empty() || name.len() > MAX_TOKEN_NAME_LEN {
        return Err(ApiError::validation(
            "invalid scim token name",
            vec![ErrorItem::batch("name", "1-100 characters required")],
        ));
    }
    Ok(())
}

/// POST /{org_id}/scim-tokens — create a SCIM provisioning token (confirmed
/// owner/admin). Returns the plaintext bearer exactly once.
pub async fn create_scim_token(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
    Json(req): Json<CreateScimTokenRequest>,
) -> Result<(StatusCode, Json<ScimTokenResponse>), ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    validate_token_name(&req.name)?;
    let bearer = generate_scim_token();
    let id = Uuid::new_v4().to_string();
    OrgScimTokensRepository::insert(
        &state.db,
        &id,
        &org_id,
        req.name.trim(),
        &hash_scim_token(&bearer),
        &account.0,
    )
    .await
    .map_err(ApiError::internal)?;
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "scim_token_created",
        Some("scim_token"),
        Some(&id),
        Some(serde_json::json!({ "name": req.name.trim() })),
    )
    .await?;
    let row = OrgScimTokensRepository::fetch_by_id(&state.db, &org_id, &id)
        .await
        .map_err(ApiError::internal)?
        .expect("row was just inserted");
    Ok((
        StatusCode::CREATED,
        Json(ScimTokenResponse {
            token: ScimTokenMeta::from(&row),
            bearer,
        }),
    ))
}

/// GET /{org_id}/scim-tokens — metadata only (never the plaintext or digest).
pub async fn list_scim_tokens(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    let rows = OrgScimTokensRepository::list_for_org(&state.db, &org_id)
        .await
        .map_err(ApiError::internal)?;
    let tokens: Vec<ScimTokenMeta> = rows.iter().map(ScimTokenMeta::from).collect();
    Ok(Json(serde_json::json!({ "tokens": tokens })))
}

/// POST /{org_id}/scim-tokens/{token_id}/rotate — replace the bearer (the old
/// one dies immediately). Returns the new plaintext exactly once. Takes no
/// body: rotation is a credential replacement, not a metadata edit. A revoked
/// token cannot be rotated (create a new token instead).
pub async fn rotate_scim_token(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, token_id)): Path<(String, String)>,
) -> Result<Json<ScimTokenResponse>, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    let Some(existing) = OrgScimTokensRepository::fetch_by_id(&state.db, &org_id, &token_id)
        .await
        .map_err(ApiError::internal)?
    else {
        return Err(ApiError::absent("scim token not found"));
    };
    if existing.revoked_at.is_some() {
        return Err(ApiError::forbidden(
            "a revoked scim token cannot be rotated",
        ));
    }
    let bearer = generate_scim_token();
    let changed = OrgScimTokensRepository::set_token_hash(
        &state.db,
        &org_id,
        &token_id,
        &hash_scim_token(&bearer),
    )
    .await
    .map_err(ApiError::internal)?;
    if changed == 0 {
        return Err(ApiError::absent("scim token not found"));
    }
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "scim_token_rotated",
        Some("scim_token"),
        Some(&token_id),
        Some(serde_json::json!({ "name": existing.name })),
    )
    .await?;
    let row = OrgScimTokensRepository::fetch_by_id(&state.db, &org_id, &token_id)
        .await
        .map_err(ApiError::internal)?
        .expect("row was just updated");
    Ok(Json(ScimTokenResponse {
        token: ScimTokenMeta::from(&row),
        bearer,
    }))
}

/// POST /{org_id}/scim-tokens/{token_id}/revoke — one-way disable (idempotent).
pub async fn revoke_scim_token(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, token_id)): Path<(String, String)>,
) -> Result<Json<ScimTokenMeta>, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    let Some(existing) = OrgScimTokensRepository::fetch_by_id(&state.db, &org_id, &token_id)
        .await
        .map_err(ApiError::internal)?
    else {
        return Err(ApiError::absent("scim token not found"));
    };
    if existing.revoked_at.is_none() {
        let changed = OrgScimTokensRepository::set_revoked(
            &state.db,
            &org_id,
            &token_id,
            &Dialect::now_rfc3339(),
        )
        .await
        .map_err(ApiError::internal)?;
        if changed == 0 {
            return Err(ApiError::absent("scim token not found"));
        }
        record_event(
            &state,
            &org_id,
            Some(&account.0),
            "scim_token_revoked",
            Some("scim_token"),
            Some(&token_id),
            Some(serde_json::json!({ "name": existing.name })),
        )
        .await?;
    }
    let row = OrgScimTokensRepository::fetch_by_id(&state.db, &org_id, &token_id)
        .await
        .map_err(ApiError::internal)?
        .expect("row exists");
    Ok(Json(ScimTokenMeta::from(&row)))
}
