//! MT-RT-001f (DR-11): the **machine rail** — the scoped subset of the org
//! management surface reachable with an `X-Org-Api-Key` instead of a human
//! account Bearer.
//!
//! Scope is the whole point: a machine key manages members, groups and
//! collections (metadata). It can never read vault content, envelopes or the
//! org key — those endpoints are not on this nest at all, so there is no
//! route to reach them and no scope to grant them. A missing scope is a 403;
//! an identity failure (unknown key, wrong secret, revoked, expired, wrong
//! org) is the identical 401 — the response never says which of the five it
//! was, so a key cannot be probed for which state it is in.
//!
//! Every successful machine call is attributable: it stamps `last_used_at`
//! and writes an `org_events` row under the machine principal
//! (`machine_api_key:<client_id>`), distinct from any human account actor.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use sqlx::Row;

use super::collections::{collection_response, CollectionResponse};
use super::groups::GroupResponse;
use super::{org_members_list, ApiError};
use crate::auth::MachineAuth;
use crate::db::dialect::Dialect;
use crate::db::repo::OrgApiKeysRepository;
use crate::state::AppState;

/// The scope a list endpoint needs.
const SCOPE_MEMBERS_READ: &str = "members.read";
const SCOPE_MEMBERS_WRITE: &str = "members.write";
const SCOPE_COLLECTIONS_READ: &str = "collections.read";
const SCOPE_COLLECTIONS_WRITE: &str = "collections.write";
const SCOPE_GROUPS_READ: &str = "groups.read";
const SCOPE_GROUPS_WRITE: &str = "groups.write";

/// The DR-11 audit actor for a machine call — identifiable in `org_events` and
/// distinct from a human account (whose actor is a bare account id).
pub(super) fn machine_actor(client_id: &str) -> String {
    format!("machine_api_key:{client_id}")
}

/// Machine-call audit + `last_used_at` stamp. Runs after a scope check passed
/// and a mutation/lookup succeeded, so the audit trail shows only calls that
/// actually had effect. Failures here do not roll back the call (audit is
/// best-effort, like `record_event` elsewhere in the surface).
pub(super) async fn record_machine_call(
    state: &AppState,
    machine: &MachineAuth,
    org_id: &str,
    event_type: &str,
    target_type: &str,
    target_id: Option<&str>,
) -> Result<(), ApiError> {
    let now = Dialect::now_rfc3339();
    let _ = OrgApiKeysRepository::touch_last_used(&state.db, &machine.key_id, &now)
        .await
        .map_err(ApiError::internal);
    state
        .db
        .query(
            "INSERT INTO org_events (id, org_id, actor_account_id, event_type, target_type, target_id, payload) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(org_id)
        .bind(machine_actor(&machine.client_id))
        .bind(event_type)
        .bind(target_type)
        .bind(target_id)
        .bind(Some(serde_json::json!({ "client_id": machine.client_id }).to_string()))
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    Ok(())
}

/// Scope gate: a missing scope is 403 (authenticated as a machine, just not
/// allowed) — unlike the identity failures, which are 401 in the middleware.
fn require_scope(machine: &MachineAuth, scope: &str) -> Result<(), ApiError> {
    if machine.has_scope(scope) {
        Ok(())
    } else {
        Err(ApiError::forbidden(format!(
            "this api key lacks the {scope} scope"
        )))
    }
}

/// GET /{org_id}/members — member roster (machine rail, `members.read`).
pub async fn list_members(
    State(state): State<AppState>,
    Extension(machine): Extension<MachineAuth>,
    Path(org_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_scope(&machine, SCOPE_MEMBERS_READ)?;
    let members = org_members_list(&state, &org_id).await?;
    record_machine_call(
        &state,
        &machine,
        &org_id,
        "machine_members_list",
        "organization",
        Some(&org_id),
    )
    .await?;
    Ok(Json(serde_json::json!({ "members": members })))
}

/// POST /{org_id}/members — invite an account (machine rail, `members.write`).
pub async fn invite_member(
    State(state): State<AppState>,
    Extension(machine): Extension<MachineAuth>,
    Path(org_id): Path<String>,
    Json(req): Json<super::InviteMemberRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_scope(&machine, SCOPE_MEMBERS_WRITE)?;
    if !super::ASSIGNABLE_ROLES.contains(&req.role.as_str()) {
        return Err(ApiError::validation(
            "invalid role",
            vec![super::ErrorItem::batch(
                "role",
                format!("must be one of {}", super::ASSIGNABLE_ROLES.join("/")),
            )],
        ));
    }
    let target_id = match (&req.account_id, &req.username) {
        (Some(id), None) => {
            let exists: Option<String> = state
                .db
                .query_scalar("SELECT id FROM accounts WHERE id = ?")
                .bind(id)
                .fetch_optional(state.db.pool())
                .await
                .map_err(ApiError::internal)?;
            exists.map(|_| id.clone())
        }
        (None, Some(username)) => state
            .db
            .query_scalar("SELECT id FROM accounts WHERE username = ?")
            .bind(username)
            .fetch_optional(state.db.pool())
            .await
            .map_err(ApiError::internal)?,
        _ => {
            return Err(ApiError::validation(
                "invalid invitee",
                vec![super::ErrorItem::batch(
                    "account_id",
                    "exactly one of account_id / username required",
                )],
            ))
        }
    };
    let Some(target_id) = target_id else {
        return Err(ApiError::absent("account not found"));
    };
    let now = Dialect::now_rfc3339();
    let existing = super::membership_of(&state, &org_id, &target_id).await?;
    match existing {
        None => {
            state
                .db
                .query(
                    "INSERT INTO org_members (org_id, account_id, role, status, invited_at, updated_at) \
                     VALUES (?, ?, ?, 'invited', ?, ?)",
                )
                .bind(&org_id)
                .bind(&target_id)
                .bind(&req.role)
                .bind(&now)
                .bind(&now)
                .execute(state.db.pool())
                .await
                .map_err(ApiError::internal)?;
        }
        Some(_) => return Err(ApiError::conflict("account is already a member")),
    }
    record_machine_call(
        &state,
        &machine,
        &org_id,
        "machine_member_invited",
        "member",
        Some(&target_id),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "account_id": target_id, "status": "invited" })),
    ))
}

/// GET /{org_id}/collections — every collection in the org (machine rail).
/// The machine rail has no per-member grant resolution, so it lists all of
/// them (the key's org-level scope already implies full management).
pub async fn list_collections(
    State(state): State<AppState>,
    Extension(machine): Extension<MachineAuth>,
    Path(org_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_scope(&machine, SCOPE_COLLECTIONS_READ)?;
    let rows = state
        .db
        .query("SELECT * FROM collections WHERE org_id = ? ORDER BY created_at")
        .bind(&org_id)
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let collections: Vec<CollectionResponse> = rows
        .iter()
        .map(|row| collection_response(row, "manage"))
        .collect();
    record_machine_call(
        &state,
        &machine,
        &org_id,
        "machine_collections_list",
        "organization",
        Some(&org_id),
    )
    .await?;
    Ok(Json(serde_json::json!({ "collections": collections })))
}

/// POST /{org_id}/collections — create a collection (machine rail,
/// `collections.write`). The name is org_key-sealed ciphertext, opaque here.
pub async fn create_collection(
    State(state): State<AppState>,
    Extension(machine): Extension<MachineAuth>,
    Path(org_id): Path<String>,
    Json(req): Json<super::collections::CreateCollectionRequest>,
) -> Result<(StatusCode, Json<CollectionResponse>), ApiError> {
    require_scope(&machine, SCOPE_COLLECTIONS_WRITE)?;
    if req.name.is_empty() || req.name.len() > super::collections::MAX_COLLECTION_NAME_LEN {
        return Err(ApiError::validation(
            "invalid collection name",
            vec![super::ErrorItem::batch(
                "name",
                "non-empty sealed name required",
            )],
        ));
    }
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
    let id = uuid::Uuid::new_v4().to_string();
    state
        .db
        .query("INSERT INTO collections (id, org_id, name) VALUES (?, ?, ?)")
        .bind(&id)
        .bind(&org_id)
        .bind(&req.name)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    record_machine_call(
        &state,
        &machine,
        &org_id,
        "machine_collection_created",
        "collection",
        Some(&id),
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

/// GET /{org_id}/groups — the org's groups (machine rail, `groups.read`).
pub async fn list_groups(
    State(state): State<AppState>,
    Extension(machine): Extension<MachineAuth>,
    Path(org_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_scope(&machine, SCOPE_GROUPS_READ)?;
    let rows = state
        .db
        .query("SELECT * FROM org_groups WHERE org_id = ? ORDER BY created_at")
        .bind(&org_id)
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let mut groups = Vec::with_capacity(rows.len());
    for row in &rows {
        let id: String = row.get("id");
        let member_count: i64 = state
            .db
            .query_scalar("SELECT COUNT(*) FROM org_group_members WHERE group_id = ?")
            .bind(&id)
            .fetch_one(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
        groups.push(GroupResponse {
            id,
            org_id: row.get("org_id"),
            name: row.get("name"),
            member_count,
            created_at: row.get("created_at"),
        });
    }
    record_machine_call(
        &state,
        &machine,
        &org_id,
        "machine_groups_list",
        "organization",
        Some(&org_id),
    )
    .await?;
    Ok(Json(serde_json::json!({ "groups": groups })))
}

/// POST /{org_id}/groups — create a group (machine rail, `groups.write`).
pub async fn create_group(
    State(state): State<AppState>,
    Extension(machine): Extension<MachineAuth>,
    Path(org_id): Path<String>,
    Json(req): Json<super::groups::CreateGroupRequest>,
) -> Result<(StatusCode, Json<GroupResponse>), ApiError> {
    require_scope(&machine, SCOPE_GROUPS_WRITE)?;
    let name = req.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(ApiError::validation(
            "invalid group name",
            vec![super::ErrorItem::batch("name", "1-100 characters required")],
        ));
    }
    let id = uuid::Uuid::new_v4().to_string();
    let result = state
        .db
        .query("INSERT INTO org_groups (id, org_id, name) VALUES (?, ?, ?)")
        .bind(&id)
        .bind(&org_id)
        .bind(name)
        .execute(state.db.pool())
        .await;
    match result {
        Ok(_) => {}
        Err(e) if crate::db::Dialect::is_unique_violation(&e) => {
            return Err(ApiError::conflict("a group with this name already exists"));
        }
        Err(e) => return Err(ApiError::internal(e)),
    }
    record_machine_call(
        &state,
        &machine,
        &org_id,
        "machine_group_created",
        "group",
        Some(&id),
    )
    .await?;
    let row = state
        .db
        .query("SELECT * FROM org_groups WHERE id = ? AND org_id = ?")
        .bind(&id)
        .bind(&org_id)
        .fetch_one(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let member_count: i64 = 0;
    Ok((
        StatusCode::CREATED,
        Json(GroupResponse {
            id,
            org_id,
            name: row.get("name"),
            member_count,
            created_at: row.get("created_at"),
        }),
    ))
}

/// PATCH /{org_id}/machine/collections/{collection_id} — rename (machine rail,
/// `collections.write`).
pub async fn update_collection(
    State(state): State<AppState>,
    Extension(machine): Extension<MachineAuth>,
    Path((org_id, collection_id)): Path<(String, String)>,
    Json(req): Json<super::collections::UpdateCollectionRequest>,
) -> Result<StatusCode, ApiError> {
    require_scope(&machine, SCOPE_COLLECTIONS_WRITE)?;
    if req.name.is_empty() || req.name.len() > super::collections::MAX_COLLECTION_NAME_LEN {
        return Err(ApiError::validation(
            "invalid collection name",
            vec![super::ErrorItem::batch(
                "name",
                "non-empty sealed name required",
            )],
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
    record_machine_call(
        &state,
        &machine,
        &org_id,
        "machine_collection_updated",
        "collection",
        Some(&collection_id),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /{org_id}/machine/collections/{collection_id} — remove (machine rail,
/// `collections.write`). Grants cascade with the row.
pub async fn delete_collection(
    State(state): State<AppState>,
    Extension(machine): Extension<MachineAuth>,
    Path((org_id, collection_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    require_scope(&machine, SCOPE_COLLECTIONS_WRITE)?;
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
    record_machine_call(
        &state,
        &machine,
        &org_id,
        "machine_collection_deleted",
        "collection",
        Some(&collection_id),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn machine_group_row(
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

/// PATCH /{org_id}/machine/groups/{group_id} — rename (machine rail,
/// `groups.write`).
pub async fn update_group(
    State(state): State<AppState>,
    Extension(machine): Extension<MachineAuth>,
    Path((org_id, group_id)): Path<(String, String)>,
    Json(req): Json<super::groups::UpdateGroupRequest>,
) -> Result<StatusCode, ApiError> {
    require_scope(&machine, SCOPE_GROUPS_WRITE)?;
    let name = req.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(ApiError::validation(
            "invalid group name",
            vec![super::ErrorItem::batch("name", "1-100 characters required")],
        ));
    }
    if machine_group_row(&state, &org_id, &group_id)
        .await?
        .is_none()
    {
        return Err(ApiError::absent("group not found"));
    }
    let result = state
        .db
        .query("UPDATE org_groups SET name = ?, updated_at = ? WHERE id = ? AND org_id = ?")
        .bind(name)
        .bind(Dialect::now_rfc3339())
        .bind(&group_id)
        .bind(&org_id)
        .execute(state.db.pool())
        .await;
    match result {
        Ok(_) => {}
        Err(e) if crate::db::Dialect::is_unique_violation(&e) => {
            return Err(ApiError::conflict("a group with this name already exists"));
        }
        Err(e) => return Err(ApiError::internal(e)),
    }
    record_machine_call(
        &state,
        &machine,
        &org_id,
        "machine_group_updated",
        "group",
        Some(&group_id),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /{org_id}/machine/groups/{group_id} — remove (machine rail,
/// `groups.write`). Group grants and memberships cascade with the row.
pub async fn delete_group(
    State(state): State<AppState>,
    Extension(machine): Extension<MachineAuth>,
    Path((org_id, group_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    require_scope(&machine, SCOPE_GROUPS_WRITE)?;
    if machine_group_row(&state, &org_id, &group_id)
        .await?
        .is_none()
    {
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
        .query("DELETE FROM org_groups WHERE id = ? AND org_id = ?")
        .bind(&group_id)
        .bind(&org_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    record_machine_call(
        &state,
        &machine,
        &org_id,
        "machine_group_deleted",
        "group",
        Some(&group_id),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// GET /{org_id}/machine/groups/{group_id}/members — the group's account ids
/// (machine rail, `groups.read`).
pub async fn list_group_members(
    State(state): State<AppState>,
    Extension(machine): Extension<MachineAuth>,
    Path((org_id, group_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_scope(&machine, SCOPE_GROUPS_READ)?;
    if machine_group_row(&state, &org_id, &group_id)
        .await?
        .is_none()
    {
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
    record_machine_call(
        &state,
        &machine,
        &org_id,
        "machine_group_members_list",
        "group",
        Some(&group_id),
    )
    .await?;
    Ok(Json(serde_json::json!({ "account_ids": ids })))
}

/// PUT /{org_id}/machine/groups/{group_id}/members — replace the membership
/// (machine rail, `groups.write`). Every account must be a live org member.
pub async fn set_group_members(
    State(state): State<AppState>,
    Extension(machine): Extension<MachineAuth>,
    Path((org_id, group_id)): Path<(String, String)>,
    Json(req): Json<super::groups::SetGroupMembersRequest>,
) -> Result<StatusCode, ApiError> {
    require_scope(&machine, SCOPE_GROUPS_WRITE)?;
    if machine_group_row(&state, &org_id, &group_id)
        .await?
        .is_none()
    {
        return Err(ApiError::absent("group not found"));
    }
    if req.account_ids.len() > 500 {
        return Err(ApiError::validation(
            "too many members",
            vec![super::ErrorItem::batch(
                "account_ids",
                "at most 500 per call",
            )],
        ));
    }
    let mut items = Vec::new();
    for (index, id) in req.account_ids.iter().enumerate() {
        let live = super::membership_of(&state, &org_id, id)
            .await?
            .is_some_and(|m| m.status != "revoked");
        if !live {
            items.push(super::ErrorItem::at(
                index,
                "account_ids",
                "not a live org member",
            ));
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
    record_machine_call(
        &state,
        &machine,
        &org_id,
        "machine_group_members_changed",
        "group",
        Some(&group_id),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
