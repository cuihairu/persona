//! ORG-003: collections + collection_access grants (DR-3 RBAC).
//!
//! Collections hold org-shared credentials; their names are org_key-sealed
//! ciphertext (the server stores opaque bytes). Access is granted per member
//! or per group with `read_only` / `hide_passwords` / `manage`; owners and
//! admins implicitly manage every collection.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use super::{
    membership_of, record_event, require_org_admin, require_org_member, ApiError, ErrorItem,
};
use crate::auth::AccountId;
use crate::db::dialect::Dialect;
use crate::state::AppState;

pub(super) const MAX_COLLECTION_NAME_LEN: usize = 4 * 1024; // sealed ciphertext, b64-ish
const MAX_GRANTS_PER_CALL: usize = 200;

pub(super) const PERMISSIONS: [&str; 3] = ["read_only", "hide_passwords", "manage"];

#[derive(Debug, Deserialize)]
pub struct CreateCollectionRequest {
    /// org_key-sealed collection name (opaque to the server).
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateCollectionRequest {
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct SetAccessRequest {
    pub grants: Vec<AccessGrant>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct AccessGrant {
    pub grantee_type: String, // member | group
    pub grantee_id: String,   // account_id | org_groups.id
    pub permission: String,   // read_only | hide_passwords | manage
}

#[derive(Debug, Serialize)]
pub struct CollectionResponse {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub created_at: String,
    /// The caller's effective permission (owners/admins: manage).
    pub my_permission: String,
}

/// The caller's effective permission on a collection: `manage` for confirmed
/// owners/admins, otherwise the strongest grant across direct member grants
/// and the grants of every group the caller belongs to.
pub(super) async fn effective_permission(
    state: &AppState,
    org_id: &str,
    collection_id: &str,
    account_id: &str,
) -> Result<Option<String>, ApiError> {
    let Some(membership) = membership_of(state, org_id, account_id).await? else {
        return Ok(None);
    };
    if membership.status == "revoked" {
        return Ok(None);
    }
    if matches!(membership.role.as_str(), "owner" | "admin") && membership.status == "confirmed" {
        return Ok(Some("manage".to_owned()));
    }
    // Permission strength ladder for max() over grants.
    let rows = state
        .db
        .query(
            "SELECT permission FROM collection_access WHERE collection_id = ? AND (\
                (grantee_type = 'member' AND grantee_id = ?) OR \
                (grantee_type = 'group' AND grantee_id IN \
                    (SELECT group_id FROM org_group_members WHERE account_id = ?))\
             )",
        )
        .bind(collection_id)
        .bind(account_id)
        .bind(account_id)
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let rank = |p: &str| match p {
        "manage" => 3,
        "hide_passwords" => 2,
        "read_only" => 1,
        _ => 0,
    };
    Ok(rows
        .iter()
        .map(|row| row.get::<String, _>("permission"))
        .max_by_key(|p| rank(p)))
}

/// Confirmed owners/admins, or confirmed managers/users holding a `manage`
/// grant on the collection, may rename it.
async fn require_collection_manage(
    state: &AppState,
    org_id: &str,
    collection_id: &str,
    account_id: &str,
) -> Result<(), ApiError> {
    match effective_permission(state, org_id, collection_id, account_id).await? {
        Some(p) if p == "manage" => Ok(()),
        Some(_) => Err(ApiError::forbidden("manage permission required")),
        None => Err(ApiError::absent("collection not found")),
    }
}

/// POST /{org_id}/collections — create a collection (owner/admin).
pub async fn create_collection(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
    Json(req): Json<CreateCollectionRequest>,
) -> Result<(StatusCode, Json<CollectionResponse>), ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    if req.name.is_empty() || req.name.len() > MAX_COLLECTION_NAME_LEN {
        return Err(ApiError::validation(
            "invalid collection name",
            vec![ErrorItem::batch("name", "non-empty sealed name required")],
        ));
    }
    // Collections quota (0 = unlimited).
    let limit: Option<i64> = state
        .db
        .query_scalar("SELECT collections_limit FROM organizations WHERE id = ?")
        .bind(&org_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let Some(limit) = limit else {
        return Err(ApiError::absent("organization not found"));
    };
    if limit > 0 {
        let count: i64 = state
            .db
            .query_scalar("SELECT COUNT(*) FROM collections WHERE org_id = ?")
            .bind(&org_id)
            .fetch_one(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
        if count >= limit {
            return Err(ApiError::conflict("collection limit reached"));
        }
    }

    let id = Uuid::new_v4().to_string();
    state
        .db
        .query("INSERT INTO collections (id, org_id, name) VALUES (?, ?, ?)")
        .bind(&id)
        .bind(&org_id)
        .bind(&req.name)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "collection_created",
        Some("collection"),
        Some(&id),
        None,
    )
    .await?;
    let row = state
        .db
        .query("SELECT * FROM collections WHERE id = ?")
        .bind(&id)
        .fetch_one(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    Ok((
        StatusCode::CREATED,
        Json(collection_response(&row, "manage")),
    ))
}

pub(super) fn collection_response(
    row: &sqlx::any::AnyRow,
    my_permission: &str,
) -> CollectionResponse {
    CollectionResponse {
        id: row.get("id"),
        org_id: row.get("org_id"),
        name: row.get("name"),
        created_at: row.get("created_at"),
        my_permission: my_permission.to_owned(),
    }
}

/// GET /{org_id}/collections — every collection the caller can see, with
/// their effective permission attached.
pub async fn list_collections(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_org_member(&state, &org_id, &account.0).await?;
    let rows = state
        .db
        .query("SELECT * FROM collections WHERE org_id = ? ORDER BY created_at")
        .bind(&org_id)
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let mut collections = Vec::with_capacity(rows.len());
    for row in &rows {
        let id: String = row.get("id");
        let Some(permission) = effective_permission(&state, &org_id, &id, &account.0).await? else {
            continue; // no grant — invisible to this member
        };
        collections.push(collection_response(row, &permission));
    }
    Ok(Json(serde_json::json!({ "collections": collections })))
}

/// PATCH /{org_id}/collections/{collection_id} — rename (manage permission).
pub async fn update_collection(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, collection_id)): Path<(String, String)>,
    Json(req): Json<UpdateCollectionRequest>,
) -> Result<StatusCode, ApiError> {
    require_collection_manage(&state, &org_id, &collection_id, &account.0).await?;
    if req.name.is_empty() || req.name.len() > MAX_COLLECTION_NAME_LEN {
        return Err(ApiError::validation(
            "invalid collection name",
            vec![ErrorItem::batch("name", "non-empty sealed name required")],
        ));
    }
    let changed = state
        .db
        .query("UPDATE collections SET name = ?, updated_at = ? WHERE id = ? AND org_id = ?")
        .bind(&req.name)
        .bind(Dialect::now_rfc3339())
        .bind(&collection_id)
        .bind(&org_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    if changed.rows_affected() == 0 {
        return Err(ApiError::absent("collection not found"));
    }
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "collection_updated",
        Some("collection"),
        Some(&collection_id),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /{org_id}/collections/{collection_id} — remove (owner/admin).
pub async fn delete_collection(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, collection_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    let deleted = state
        .db
        .query("DELETE FROM collections WHERE id = ? AND org_id = ?")
        .bind(&collection_id)
        .bind(&org_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    if deleted.rows_affected() == 0 {
        return Err(ApiError::absent("collection not found"));
    }
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "collection_deleted",
        Some("collection"),
        Some(&collection_id),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// GET /{org_id}/collections/{collection_id}/access — the grant list
/// (owner/admin).
pub async fn list_collection_access(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, collection_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    let exists: Option<String> = state
        .db
        .query_scalar("SELECT id FROM collections WHERE id = ? AND org_id = ?")
        .bind(&collection_id)
        .bind(&org_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    if exists.is_none() {
        return Err(ApiError::absent("collection not found"));
    }
    let rows = state
        .db
        .query(
            "SELECT grantee_type, grantee_id, permission FROM collection_access \
             WHERE collection_id = ? ORDER BY grantee_type, grantee_id",
        )
        .bind(&collection_id)
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let grants: Vec<AccessGrant> = rows
        .iter()
        .map(|row| AccessGrant {
            grantee_type: row.get("grantee_type"),
            grantee_id: row.get("grantee_id"),
            permission: row.get("permission"),
        })
        .collect();
    Ok(Json(serde_json::json!({ "grants": grants })))
}

/// PUT /{org_id}/collections/{collection_id}/access — replace the grant list
/// atomically (owner/admin). Grantees must be live org members / org groups.
pub async fn set_collection_access(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, collection_id)): Path<(String, String)>,
    Json(req): Json<SetAccessRequest>,
) -> Result<StatusCode, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    if req.grants.len() > MAX_GRANTS_PER_CALL {
        return Err(ApiError::validation(
            "too many grants",
            vec![ErrorItem::batch("grants", "at most 200 per call")],
        ));
    }
    let exists: Option<String> = state
        .db
        .query_scalar("SELECT id FROM collections WHERE id = ? AND org_id = ?")
        .bind(&collection_id)
        .bind(&org_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    if exists.is_none() {
        return Err(ApiError::absent("collection not found"));
    }
    // Validate every grantee before touching state.
    let mut items = Vec::new();
    for (index, grant) in req.grants.iter().enumerate() {
        if !PERMISSIONS.contains(&grant.permission.as_str()) {
            items.push(ErrorItem::at(
                index,
                "permission",
                format!("must be one of {}", PERMISSIONS.join("/")),
            ));
            continue;
        }
        let valid = match grant.grantee_type.as_str() {
            "member" => membership_of(&state, &org_id, &grant.grantee_id)
                .await?
                .is_some_and(|m| m.status != "revoked"),
            "group" => state
                .db
                .query_scalar::<Option<String>>(
                    "SELECT id FROM org_groups WHERE id = ? AND org_id = ?",
                )
                .bind(&grant.grantee_id)
                .bind(&org_id)
                .fetch_optional(state.db.pool())
                .await
                .map_err(ApiError::internal)?
                .flatten()
                .is_some(),
            _ => false,
        };
        if !valid {
            items.push(ErrorItem::at(
                index,
                "grantee_id",
                "not a live org member or org group",
            ));
        }
    }
    if !items.is_empty() {
        return Err(ApiError::validation("invalid grants", items));
    }

    state
        .db
        .query("DELETE FROM collection_access WHERE collection_id = ?")
        .bind(&collection_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let now = Dialect::now_rfc3339();
    for grant in &req.grants {
        state
            .db
            .query(
                "INSERT INTO collection_access (collection_id, grantee_type, grantee_id, permission, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(&collection_id)
            .bind(&grant.grantee_type)
            .bind(&grant.grantee_id)
            .bind(&grant.permission)
            .bind(&now)
            .bind(&now)
            .execute(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
    }
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "collection_access_changed",
        Some("collection"),
        Some(&collection_id),
        Some(serde_json::json!({ "grants": req.grants.len() })),
    )
    .await?;
    // DR-9: a grant rewrite changes who can read which collection, so every
    // confirmed member re-resolves their effective permissions. Grants to a
    // group have no single account to route to, hence the org channel only.
    state.hub.publish_org_member_changed(
        &org_id,
        None,
        "collection_access_changed",
        None,
        "confirmed",
        None,
    );
    Ok(StatusCode::NO_CONTENT)
}
