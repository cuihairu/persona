//! MT-IAM-001b: enterprise SSO group-mapping management
//! (`/api/v1/orgs/{org_id}/sso-mappings`) — the owner/admin surface that decides what an IdP
//! `groups` claim does on the next SSO login.
//!
//! Wire shapes (all under the org bearer gate; a non-owner/admin answers
//! exactly like a non-member, never 404-vs-403 oracle):
//!
//! - `GET  /orgs/{org_id}/sso-mappings` → `{"mappings":[{org_id, idp_group, role,
//!   collection_id|null, created_by, created_at, updated_at}]}`. The `collection_id` is
//!   `null` for a role-only mapping.
//! - `POST /orgs/{org_id}/sso-mappings` body `{"idp_group": str, "role": str,
//!   "collection_id": str|null}` → 201 with the mapping. `role` is
//!   `admin`/`manager`/`user` only — SSO never grants `owner`; a mapping naming a
//!   collection of another org is 422.
//! - `PATCH /orgs/{org_id}/sso-mappings?idp_group=..&collection_id=..` body
//!   `{"role"?: str, "collection_id"?: str|null}` (at least one) → 204. The selector
//!   addresses the row (empty/absent = the role-only row); `collection_id` may
//!   be moved or cleared (role-only).
//! - `DELETE /orgs/{org_id}/sso-mappings?idp_group=..&collection_id=..` → 204,
//!   404 when the row does not exist.
//!
//! The mappings are metadata only: `idp_group` is compared verbatim against the
//! claim at login, and nothing here carries a secret. Every change lands in
//! `org_events` (actor = the confirming owner/admin).

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use super::super::orgs::{record_event, require_org_admin};
use super::ApiError;
use crate::api::ErrorItem;
use crate::auth::AccountId;
use crate::db::dialect::Dialect;
use crate::state::AppState;

/// The roles an SSO mapping may grant (never `owner`).
const SSO_ROLES: [&str; 3] = ["admin", "manager", "user"];
/// An IdP group name is compared verbatim against the claim; keep it bounded.
const MAX_IDP_GROUP_LEN: usize = 255;

/// A mapping as stored (`collection_id` is `''` for a role-only mapping).
struct MappingRow {
    org_id: String,
    idp_group: String,
    role: String,
    collection_id: String,
    created_by: String,
    created_at: String,
    updated_at: String,
}

/// `collection_id` on the wire: `null`/empty = the role-only row, anything else
/// is the collection UUID. Returns the stored `''` form.
fn normalize_collection_id(raw: &Option<String>) -> Result<String, ApiError> {
    let Some(raw) = raw.as_deref() else {
        return Ok(String::new());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 128 {
        return Err(ApiError::validation(
            "invalid collection_id",
            vec![ErrorItem::batch(
                "collection_id",
                "must be 1-128 characters (a collection UUID)",
            )],
        ));
    }
    Ok(trimmed.to_string())
}

/// Reads a stored row into the wire shape (the `''` sentinel becomes `null`).
fn mapping_response(row: &MappingRow) -> SsoMappingResponse {
    SsoMappingResponse {
        org_id: row.org_id.clone(),
        idp_group: row.idp_group.clone(),
        role: row.role.clone(),
        collection_id: if row.collection_id.is_empty() {
            None
        } else {
            Some(row.collection_id.clone())
        },
        created_by: row.created_by.clone(),
        created_at: row.created_at.clone(),
        updated_at: row.updated_at.clone(),
    }
}

/// The wire shape of one mapping.
#[derive(Debug, Serialize)]
pub struct SsoMappingResponse {
    pub org_id: String,
    pub idp_group: String,
    pub role: String,
    /// `null` = the mapping grants the org role only (no collection grant).
    pub collection_id: Option<String>,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
}

/// The `?idp_group=..&collection_id=..` selector for PATCH/DELETE.
#[derive(Debug, Deserialize)]
pub struct MappingSelector {
    pub idp_group: Option<String>,
    pub collection_id: Option<String>,
}

/// `POST /orgs/{org_id}/sso-mappings` body.
#[derive(Debug, Deserialize)]
pub struct CreateSsoMappingRequest {
    /// The IdP group name this mapping fires on (matched against the `groups` claim).
    pub idp_group: String,
    /// `admin` | `manager` | `user` — SSO never grants `owner`.
    pub role: String,
    /// A collection of this org to grant alongside the role; `null` = role only.
    #[serde(default)]
    pub collection_id: Option<String>,
}

/// `PATCH /orgs/{org_id}/sso-mappings` body.
#[derive(Debug, Deserialize)]
pub struct UpdateSsoMappingRequest {
    #[serde(default)]
    pub role: Option<String>,
    /// `Some("x")` = grant collection x; `Some("")` / `Some(null)` = drop the
    /// collection (the mapping becomes role-only).
    #[serde(default)]
    pub collection_id: Option<Option<String>>,
}

/// GET /orgs/{org_id}/sso-mappings — every mapping of the org.
pub async fn list_sso_mappings(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    let rows = state
        .db
        .query(
            "SELECT idp_group, role, collection_id, created_by, created_at, updated_at \
             FROM sso_group_mappings WHERE org_id = ? ORDER BY idp_group, collection_id",
        )
        .bind(&org_id)
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let mappings: Vec<SsoMappingResponse> = rows
        .iter()
        .map(|row| {
            mapping_response(&MappingRow {
                org_id: org_id.clone(),
                idp_group: row.get("idp_group"),
                role: row.get("role"),
                collection_id: row.get("collection_id"),
                created_by: row.get("created_by"),
                created_at: row.get("created_at"),
                updated_at: row.get("updated_at"),
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "mappings": mappings })))
}

/// POST /orgs/{org_id}/sso-mappings — create a mapping (confirmed owner/admin).
/// 201 with the mapping; 409 on a duplicate (org, group, collection); 422 on a
/// bad role, an empty/oversized group name, or a collection outside the org.
pub async fn create_sso_mapping(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
    Json(req): Json<CreateSsoMappingRequest>,
) -> Result<(StatusCode, Json<SsoMappingResponse>), ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    let idp_group = req.idp_group.trim();
    if idp_group.is_empty() || idp_group.len() > MAX_IDP_GROUP_LEN {
        return Err(ApiError::validation(
            "invalid idp_group",
            vec![ErrorItem::batch("idp_group", "1-255 characters required")],
        ));
    }
    if !SSO_ROLES.contains(&req.role.as_str()) {
        return Err(ApiError::validation(
            "invalid role",
            vec![ErrorItem::batch(
                "role",
                "must be one of admin/manager/user (SSO never grants owner)",
            )],
        ));
    }
    let collection_id = normalize_collection_id(&req.collection_id)?;
    if !collection_id.is_empty() && !collection_belongs(&state, &org_id, &collection_id).await? {
        return Err(ApiError::validation(
            "invalid collection_id",
            vec![ErrorItem::batch(
                "collection_id",
                "not a collection of this organization",
            )],
        ));
    }

    let now = Dialect::now_rfc3339();
    let inserted = state
        .db
        .query(
            "INSERT INTO sso_group_mappings \
             (org_id, idp_group, role, collection_id, created_by, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&org_id)
        .bind(idp_group)
        .bind(&req.role)
        .bind(&collection_id)
        .bind(&account.0)
        .bind(&now)
        .bind(&now)
        .execute(state.db.pool())
        .await;
    match inserted {
        Ok(_) => {}
        Err(error) if crate::db::Dialect::is_unique_violation(&error) => {
            return Err(ApiError::conflict("this mapping already exists"));
        }
        Err(error) => return Err(ApiError::internal(error)),
    }

    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "sso_mapping_created",
        Some("sso_mapping"),
        Some(&format!("{idp_group}:{collection_id}")),
        Some(serde_json::json!({ "role": req.role })),
    )
    .await?;

    let row = fetch_mapping(&state, &org_id, idp_group, &collection_id)
        .await?
        .expect("row was just inserted");
    Ok((StatusCode::CREATED, Json(mapping_response(&row))))
}

/// PATCH /orgs/{org_id}/sso-mappings — change a mapping's role and/or its
/// collection (the `?idp_group=&collection_id=` selector addresses the row).
/// 204 on success, 404 when it does not exist, 422 for a bad role or a
/// collection outside the org.
pub async fn update_sso_mapping(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
    Query(selector): Query<MappingSelector>,
    Json(req): Json<UpdateSsoMappingRequest>,
) -> Result<StatusCode, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    let idp_group = required_idp_group(selector.idp_group.as_deref())?;
    let selector_collection = normalize_collection_id(&selector.collection_id)?;
    if req.role.is_none() && req.collection_id.is_none() {
        return Err(ApiError::validation(
            "nothing to update",
            vec![ErrorItem::batch(
                "request",
                "role or collection_id required",
            )],
        ));
    }
    let role = match req.role {
        Some(role) => {
            if !SSO_ROLES.contains(&role.as_str()) {
                return Err(ApiError::validation(
                    "invalid role",
                    vec![ErrorItem::batch(
                        "role",
                        "must be one of admin/manager/user (SSO never grants owner)",
                    )],
                ));
            }
            Some(role)
        }
        None => None,
    };
    let collection_id = req
        .collection_id
        .as_ref()
        .map(normalize_collection_id)
        .transpose()?;
    if let Some(target) = collection_id.as_deref().filter(|id| !id.is_empty()) {
        if !collection_belongs(&state, &org_id, target).await? {
            return Err(ApiError::validation(
                "invalid collection_id",
                vec![ErrorItem::batch(
                    "collection_id",
                    "not a collection of this organization",
                )],
            ));
        }
    }

    let row = fetch_mapping(&state, &org_id, &idp_group, &selector_collection)
        .await?
        .ok_or_else(|| ApiError::absent("mapping not found"))?;
    let changed = state
        .db
        .query(
            "UPDATE sso_group_mappings SET role = COALESCE(?, role), \
             collection_id = COALESCE(?, collection_id), updated_at = ? \
             WHERE org_id = ? AND idp_group = ? AND collection_id = ?",
        )
        .bind(role.as_deref())
        .bind(collection_id.as_deref())
        .bind(Dialect::now_rfc3339())
        .bind(&org_id)
        .bind(&idp_group)
        .bind(&selector_collection)
        .execute(state.db.pool())
        .await
        .map_err(|error| {
            // Moving a mapping onto a (group, collection) key that already
            // exists is a conflict, not an internal error.
            if crate::db::Dialect::is_unique_violation(&error) {
                ApiError::conflict("a mapping for this group and collection already exists")
            } else {
                ApiError::internal(error)
            }
        })?
        .rows_affected();
    if changed == 0 {
        return Err(ApiError::absent("mapping not found"));
    }
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "sso_mapping_updated",
        Some("sso_mapping"),
        Some(&format!("{idp_group}:{selector_collection}")),
        Some(serde_json::json!({
            "role": role.clone().unwrap_or_else(|| row.role.clone()),
            "collection_id": collection_id.clone().unwrap_or_else(|| row.collection_id.clone()),
        })),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /orgs/{org_id}/sso-mappings — remove a mapping. 204 on success,
/// 404 when it does not exist.
pub async fn delete_sso_mapping(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
    Query(selector): Query<MappingSelector>,
) -> Result<StatusCode, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    let idp_group = required_idp_group(selector.idp_group.as_deref())?;
    let collection_id = normalize_collection_id(&selector.collection_id)?;
    let deleted = state
        .db
        .query(
            "DELETE FROM sso_group_mappings WHERE org_id = ? AND idp_group = ? AND collection_id = ?",
        )
        .bind(&org_id)
        .bind(&idp_group)
        .bind(&collection_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?
        .rows_affected();
    if deleted == 0 {
        return Err(ApiError::absent("mapping not found"));
    }
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "sso_mapping_deleted",
        Some("sso_mapping"),
        Some(&format!("{idp_group}:{collection_id}")),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The selector's `idp_group` is mandatory (the key needs it), else 422.
fn required_idp_group(raw: Option<&str>) -> Result<String, ApiError> {
    match raw.map(str::trim) {
        Some(group) if !group.is_empty() => Ok(group.to_string()),
        _ => Err(ApiError::validation(
            "missing idp_group",
            vec![ErrorItem::batch("idp_group", "required")],
        )),
    }
}

/// Whether a collection belongs to an org: a mapping for a collection of
/// another org is refused at the surface, so the sync never targets a
/// collection this org's grant could not reach.
async fn collection_belongs(
    state: &AppState,
    org_id: &str,
    collection_id: &str,
) -> Result<bool, ApiError> {
    let found: Option<String> = state
        .db
        .query_scalar("SELECT id FROM collections WHERE id = ? AND org_id = ?")
        .bind(collection_id)
        .bind(org_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    Ok(found.is_some())
}

/// Loads one mapping row by its (org, group, collection) key.
async fn fetch_mapping(
    state: &AppState,
    org_id: &str,
    idp_group: &str,
    collection_id: &str,
) -> Result<Option<MappingRow>, ApiError> {
    let row = state
        .db
        .query(
            "SELECT idp_group, role, collection_id, created_by, created_at, updated_at \
             FROM sso_group_mappings WHERE org_id = ? AND idp_group = ? AND collection_id = ?",
        )
        .bind(org_id)
        .bind(idp_group)
        .bind(collection_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    Ok(row.map(|row| MappingRow {
        org_id: org_id.to_string(),
        idp_group: row.get("idp_group"),
        role: row.get("role"),
        collection_id: row.get("collection_id"),
        created_by: row.get("created_by"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }))
}
