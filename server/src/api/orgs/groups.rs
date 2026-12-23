//! ORG-003: org groups (department-level batch authorization units, DR-3).
//!
//! Groups name a set of org members; `collection_access` grants of type
//! `group` then authorize the whole set at once. Group membership references
//! accounts (only live org members may be assigned).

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

const MAX_GROUP_NAME_LEN: usize = 100;
const MAX_GROUP_MEMBERS_PER_CALL: usize = 500;

#[derive(Debug, Deserialize)]
pub struct CreateGroupRequest {
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateGroupRequest {
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct SetGroupMembersRequest {
    pub account_ids: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct GroupResponse {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub member_count: i64,
    pub created_at: String,
}

fn validate_group_name(name: &str) -> Result<(), ApiError> {
    let name = name.trim();
    if name.is_empty() || name.len() > MAX_GROUP_NAME_LEN {
        return Err(ApiError::validation(
            "invalid group name",
            vec![ErrorItem::batch("name", "1-100 characters required")],
        ));
    }
    Ok(())
}

async fn group_row(
    state: &AppState,
    org_id: &str,
    group_id: &str,
) -> Result<Option<sqlx::any::AnyRow>, ApiError> {
    state
        .db
        .query("SELECT * FROM org_groups WHERE id = ? AND org_id = ?")
        .bind(group_id)
        .bind(org_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)
}

async fn group_response(
    state: &AppState,
    row: &sqlx::any::AnyRow,
) -> Result<GroupResponse, ApiError> {
    let id: String = row.get("id");
    let member_count: i64 = state
        .db
        .query_scalar("SELECT COUNT(*) FROM org_group_members WHERE group_id = ?")
        .bind(&id)
        .fetch_one(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    Ok(GroupResponse {
        id,
        org_id: row.get("org_id"),
        name: row.get("name"),
        member_count,
        created_at: row.get("created_at"),
    })
}

/// POST /{org_id}/groups — create a group (owner/admin).
pub async fn create_group(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
    Json(req): Json<CreateGroupRequest>,
) -> Result<(StatusCode, Json<GroupResponse>), ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    validate_group_name(&req.name)?;
    let id = Uuid::new_v4().to_string();
    let result = state
        .db
        .query("INSERT INTO org_groups (id, org_id, name) VALUES (?, ?, ?)")
        .bind(&id)
        .bind(&org_id)
        .bind(req.name.trim())
        .execute(state.db.pool())
        .await;
    match result {
        Ok(_) => {}
        Err(e) if crate::db::Dialect::is_unique_violation(&e) => {
            return Err(ApiError::conflict("a group with this name already exists"));
        }
        Err(e) => return Err(ApiError::internal(e)),
    }
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "group_created",
        Some("group"),
        Some(&id),
        None,
    )
    .await?;
    let row = group_row(&state, &org_id, &id).await?.unwrap();
    Ok((
        StatusCode::CREATED,
        Json(group_response(&state, &row).await?),
    ))
}

/// GET /{org_id}/groups — list groups (any live member).
pub async fn list_groups(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_org_member(&state, &org_id, &account.0).await?;
    let rows = state
        .db
        .query("SELECT * FROM org_groups WHERE org_id = ? ORDER BY created_at")
        .bind(&org_id)
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let mut groups = Vec::with_capacity(rows.len());
    for row in &rows {
        groups.push(group_response(&state, row).await?);
    }
    Ok(Json(serde_json::json!({ "groups": groups })))
}

/// PATCH /{org_id}/groups/{group_id} — rename (owner/admin).
pub async fn update_group(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, group_id)): Path<(String, String)>,
    Json(req): Json<UpdateGroupRequest>,
) -> Result<StatusCode, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    validate_group_name(&req.name)?;
    if group_row(&state, &org_id, &group_id).await?.is_none() {
        return Err(ApiError::absent("group not found"));
    }
    let result = state
        .db
        .query("UPDATE org_groups SET name = ?, updated_at = ? WHERE id = ?")
        .bind(req.name.trim())
        .bind(Dialect::now_rfc3339())
        .bind(&group_id)
        .execute(state.db.pool())
        .await;
    match result {
        Ok(_) => {}
        Err(e) if crate::db::Dialect::is_unique_violation(&e) => {
            return Err(ApiError::conflict("a group with this name already exists"));
        }
        Err(e) => return Err(ApiError::internal(e)),
    }
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "group_updated",
        Some("group"),
        Some(&group_id),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /{org_id}/groups/{group_id} — remove (owner/admin). Grants of type
/// `group` pointing at it are cleaned up with it.
pub async fn delete_group(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, group_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    if group_row(&state, &org_id, &group_id).await?.is_none() {
        return Err(ApiError::absent("group not found"));
    }
    state
        .db
        .query("DELETE FROM collection_access WHERE grantee_type = 'group' AND grantee_id = ?")
        .bind(&group_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    state
        .db
        .query("DELETE FROM org_group_members WHERE group_id = ?")
        .bind(&group_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    state
        .db
        .query("DELETE FROM org_groups WHERE id = ?")
        .bind(&group_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "group_deleted",
        Some("group"),
        Some(&group_id),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// GET /{org_id}/groups/{group_id}/members — the group's account ids
/// (any live member).
pub async fn list_group_members(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, group_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_org_member(&state, &org_id, &account.0).await?;
    if group_row(&state, &org_id, &group_id).await?.is_none() {
        return Err(ApiError::absent("group not found"));
    }
    let ids: Vec<String> = state
        .db
        .query_scalar(
            "SELECT account_id FROM org_group_members WHERE group_id = ? ORDER BY account_id",
        )
        .bind(&group_id)
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(serde_json::json!({ "account_ids": ids })))
}

/// PUT /{org_id}/groups/{group_id}/members — replace the group's membership
/// (owner/admin). Every account must be a live org member.
pub async fn set_group_members(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, group_id)): Path<(String, String)>,
    Json(req): Json<SetGroupMembersRequest>,
) -> Result<StatusCode, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    if group_row(&state, &org_id, &group_id).await?.is_none() {
        return Err(ApiError::absent("group not found"));
    }
    if req.account_ids.len() > MAX_GROUP_MEMBERS_PER_CALL {
        return Err(ApiError::validation(
            "too many members",
            vec![ErrorItem::batch("account_ids", "at most 500 per call")],
        ));
    }
    let mut items = Vec::new();
    for (index, id) in req.account_ids.iter().enumerate() {
        let live = membership_of(&state, &org_id, id)
            .await?
            .is_some_and(|m| m.status != "revoked");
        if !live {
            items.push(ErrorItem::at(index, "account_ids", "not a live org member"));
        }
    }
    if !items.is_empty() {
        return Err(ApiError::validation("invalid group members", items));
    }

    state
        .db
        .query("DELETE FROM org_group_members WHERE group_id = ?")
        .bind(&group_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    for id in &req.account_ids {
        state
            .db
            .query("INSERT INTO org_group_members (group_id, account_id) VALUES (?, ?)")
            .bind(&group_id)
            .bind(id)
            .execute(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
    }
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "group_members_changed",
        Some("group"),
        Some(&group_id),
        Some(serde_json::json!({ "members": req.account_ids.len() })),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
