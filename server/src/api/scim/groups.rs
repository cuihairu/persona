//! MT-IAM-001a SCIM Groups (`/scim/v2/Groups`): the IdP-driven provisioning
//! of organization groups (`org_groups` ↔ SCIM Group, `org_group_members` ↔
//! SCIM members). SCIM `id` = the `org_groups` id (stable and addressable);
//! `displayName` ↔ `org_groups.name`.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use super::{
    ensure_org_active, now, parse_filter, parse_page, record_scim_event, scim_json, FilterValue,
    ListParams, ScimError, SqlCondition,
};
use crate::auth::ScimAuth;
use crate::db::Dialect;
use crate::state::AppState;

const GROUP_COLUMNS: &str = "id, org_id, name, created_at, updated_at";

/// Translates a parsed filter clause for Groups into SQL. `externalId` is
/// accepted on writes but not persisted for Groups (recorded boundary), so a
/// filter on it is unsupported.
fn group_condition(attr: &str, value: &FilterValue) -> Result<SqlCondition, ScimError> {
    match (attr, value) {
        ("displayname", FilterValue::Str(v)) => Ok(SqlCondition {
            fragment: "LOWER(g.name) = LOWER(?)".to_owned(),
            bind: Some(v.clone()),
        }),
        ("id", FilterValue::Str(v)) => Ok(SqlCondition {
            fragment: "g.id = ?".to_owned(),
            bind: Some(v.clone()),
        }),
        _ => Err(ScimError::bad_request(
            "invalidFilter",
            format!("unsupported or invalid filter on {attr:?} for Group"),
        )),
    }
}

/// The members of one group (account ids joined to usernames), ordered for a
/// stable representation.
async fn group_member_rows(
    state: &AppState,
    group_id: &str,
) -> Result<Vec<(String, String)>, ScimError> {
    let rows = state
        .db
        .query(
            "SELECT gm.account_id, a.username FROM org_group_members gm \
             JOIN accounts a ON a.id = gm.account_id WHERE gm.group_id = ? \
             ORDER BY gm.account_id",
        )
        .bind(group_id)
        .fetch_all(state.db.pool())
        .await
        .map_err(ScimError::internal)?;
    Ok(rows
        .iter()
        .map(|row| (row.get("account_id"), row.get("username")))
        .collect())
}

/// The SCIM Group resource for one row (members always rendered, empty
/// array when the group has none).
async fn group_resource(
    state: &AppState,
    row: &sqlx::any::AnyRow,
) -> Result<serde_json::Value, ScimError> {
    let group_id: String = row.get("id");
    let name: String = row.get("name");
    let created_at: String = row.get("created_at");
    let updated_at: String = row.get("updated_at");
    let members: Vec<serde_json::Value> = group_member_rows(state, &group_id)
        .await?
        .into_iter()
        .map(|(account_id, username)| {
            json!({
                "value": account_id,
                "$ref": format!("/scim/v2/Users/{account_id}"),
                "display": username,
            })
        })
        .collect();
    Ok(json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
        "id": group_id,
        "displayName": name,
        "members": members,
        "meta": {
            "resourceType": "Group",
            "location": format!("/scim/v2/Groups/{group_id}"),
            "created": created_at,
            "lastModified": updated_at,
        }
    }))
}

/// Fetches one group row for the token's org.
async fn fetch_group_row(
    state: &AppState,
    org_id: &str,
    group_id: &str,
) -> Result<Option<sqlx::any::AnyRow>, ScimError> {
    state
        .db
        .query(&format!(
            "SELECT {GROUP_COLUMNS} FROM org_groups g WHERE g.id = ? AND g.org_id = ?"
        ))
        .bind(group_id)
        .bind(org_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ScimError::internal)
}

/// A validated group name (1..=100 characters, trimmed).
fn clean_display_name(raw: &str) -> Result<String, ScimError> {
    let name = raw.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(ScimError::bad_request(
            "invalidValue",
            "displayName must be 1..=100 characters",
        ));
    }
    Ok(name.to_owned())
}

/// Member values must be live (non-revoked) members of the token's org —
/// anything else is a 400 invalidValue (never silently skipped).
async fn validate_member_ids(
    state: &AppState,
    org_id: &str,
    account_ids: &[String],
) -> Result<(), ScimError> {
    for account_id in account_ids {
        let live: Option<String> = state
            .db
            .query_scalar("SELECT status FROM org_members WHERE org_id = ? AND account_id = ?")
            .bind(org_id)
            .bind(account_id)
            .fetch_optional(state.db.pool())
            .await
            .map_err(ScimError::internal)?;
        if live.as_deref().is_none_or(|status| status == "revoked") {
            return Err(ScimError::bad_request(
                "invalidValue",
                format!("member {account_id:?} is not a live member of the organization"),
            ));
        }
    }
    Ok(())
}

/// Adds one member (no-op when already present).
async fn add_group_member(
    state: &AppState,
    group_id: &str,
    account_id: &str,
) -> Result<(), ScimError> {
    let sql =
        state
            .db
            .dialect()
            .insert_ignore_stmt("org_group_members", "group_id, account_id", "?, ?");
    state
        .db
        .query(&sql)
        .bind(group_id)
        .bind(account_id)
        .execute(state.db.pool())
        .await
        .map_err(ScimError::internal)?;
    Ok(())
}

/// Removes one member (no-op when absent).
async fn remove_group_member(
    state: &AppState,
    group_id: &str,
    account_id: &str,
) -> Result<(), ScimError> {
    state
        .db
        .query("DELETE FROM org_group_members WHERE group_id = ? AND account_id = ?")
        .bind(group_id)
        .bind(account_id)
        .execute(state.db.pool())
        .await
        .map_err(ScimError::internal)?;
    Ok(())
}

/// Replaces the whole membership of one group.
async fn replace_group_members(
    state: &AppState,
    org_id: &str,
    group_id: &str,
    account_ids: &[String],
) -> Result<(), ScimError> {
    validate_member_ids(state, org_id, account_ids).await?;
    state
        .db
        .query("DELETE FROM org_group_members WHERE group_id = ?")
        .bind(group_id)
        .execute(state.db.pool())
        .await
        .map_err(ScimError::internal)?;
    for account_id in account_ids {
        add_group_member(state, group_id, account_id).await?;
    }
    Ok(())
}

/// Renames a group; a name collision is a 409 uniqueness conflict.
async fn rename_group(
    state: &AppState,
    org_id: &str,
    group_id: &str,
    name: &str,
) -> Result<(), ScimError> {
    let result = state
        .db
        .query("UPDATE org_groups SET name = ?, updated_at = ? WHERE id = ? AND org_id = ?")
        .bind(name)
        .bind(now())
        .bind(group_id)
        .bind(org_id)
        .execute(state.db.pool())
        .await;
    match result {
        Ok(_) => Ok(()),
        Err(e) if Dialect::is_unique_violation(&e) => Err(ScimError::conflict(
            "a group with this displayName already exists",
        )),
        Err(e) => Err(ScimError::internal(e)),
    }
}

/// GET /scim/v2/Groups — list the org's groups with the supported filter
/// subset and `startIndex`/`count` pagination.
pub async fn list_groups(
    State(state): State<AppState>,
    Extension(scim): Extension<ScimAuth>,
    Query(params): Query<ListParams>,
) -> Result<Response, ScimError> {
    let page = parse_page(&params)?;
    let filters = parse_filter(params.filter.as_deref().unwrap_or(""))?;
    let mut conditions = String::from("g.org_id = ?");
    let mut binds: Vec<String> = Vec::new();
    for (attr, value) in &filters {
        let condition = group_condition(attr, value)?;
        conditions.push_str(" AND ");
        conditions.push_str(&condition.fragment);
        if let Some(bind) = condition.bind {
            binds.push(bind);
        }
    }
    let total: i64 = {
        let sql = format!("SELECT COUNT(*) FROM org_groups g WHERE {conditions}");
        let mut query = state.db.query_scalar::<i64>(&sql).bind(&scim.org_id);
        for bind in &binds {
            query = query.bind(bind);
        }
        query
            .fetch_one(state.db.pool())
            .await
            .map_err(ScimError::internal)?
    };
    let rows = {
        let sql = format!(
            "SELECT {GROUP_COLUMNS} FROM org_groups g WHERE {conditions} \
             ORDER BY g.id LIMIT ? OFFSET ?"
        );
        let mut query = state.db.query(&sql).bind(&scim.org_id);
        for bind in &binds {
            query = query.bind(bind);
        }
        query
            .bind(page.count)
            .bind(page.start_index - 1)
            .fetch_all(state.db.pool())
            .await
            .map_err(ScimError::internal)?
    };
    let mut resources = Vec::with_capacity(rows.len());
    for row in &rows {
        resources.push(group_resource(&state, row).await?);
    }
    Ok(scim_json(
        StatusCode::OK,
        json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
            "totalResults": total,
            "startIndex": page.start_index,
            "itemsPerPage": resources.len(),
            "Resources": resources,
        }),
    ))
}

/// GET /scim/v2/Groups/{id} — one group by id (org-scoped).
pub async fn get_group(
    State(state): State<AppState>,
    Extension(scim): Extension<ScimAuth>,
    Path(id): Path<String>,
) -> Result<Response, ScimError> {
    let row = fetch_group_row(&state, &scim.org_id, &id)
        .await?
        .ok_or_else(|| ScimError::absent("group not found"))?;
    Ok(scim_json(
        StatusCode::OK,
        group_resource(&state, &row).await?,
    ))
}

/// One SCIM member value (the account id, optionally with a display hint the
/// server ignores).
#[derive(Debug, Deserialize)]
pub struct GroupMemberValue {
    value: String,
}

fn member_ids(members: &[GroupMemberValue]) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for member in members {
        let id = member.value.trim().to_owned();
        if !id.is_empty() && !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

#[derive(Debug, Deserialize)]
pub struct CreateGroupRequest {
    #[serde(rename = "displayName")]
    display_name: String,
    /// Accepted and echoed by convention, but not persisted for Groups
    /// (recorded boundary).
    #[serde(rename = "externalId", default)]
    #[allow(dead_code)]
    external_id: Option<String>,
    #[serde(default)]
    members: Vec<GroupMemberValue>,
}

/// POST /scim/v2/Groups — create a group. A `displayName` collision in the
/// org is a 409 uniqueness conflict; unknown or revoked member values are a
/// 400 invalidValue.
pub async fn create_group(
    State(state): State<AppState>,
    Extension(scim): Extension<ScimAuth>,
    Json(req): Json<CreateGroupRequest>,
) -> Result<Response, ScimError> {
    ensure_org_active(&state, &scim.org_id).await?;
    let name = clean_display_name(&req.display_name)?;
    let account_ids = member_ids(&req.members);
    validate_member_ids(&state, &scim.org_id, &account_ids).await?;
    let id = Uuid::new_v4().to_string();
    let result = state
        .db
        .query("INSERT INTO org_groups (id, org_id, name) VALUES (?, ?, ?)")
        .bind(&id)
        .bind(&scim.org_id)
        .bind(&name)
        .execute(state.db.pool())
        .await;
    match result {
        Ok(_) => {}
        Err(e) if Dialect::is_unique_violation(&e) => {
            return Err(ScimError::conflict(
                "a group with this displayName already exists",
            ));
        }
        Err(e) => return Err(ScimError::internal(e)),
    }
    for account_id in &account_ids {
        add_group_member(&state, &id, account_id).await?;
    }
    record_scim_event(
        &state,
        &scim.org_id,
        &scim.actor(),
        "scim_group_created",
        "group",
        &id,
        Some(json!({ "display_name": &name, "members": account_ids.len() })),
    )
    .await?;
    let row = fetch_group_row(&state, &scim.org_id, &id)
        .await?
        .expect("row was just created");
    let mut response = scim_json(StatusCode::CREATED, group_resource(&state, &row).await?);
    if let Ok(location) = format!("/scim/v2/Groups/{id}").parse() {
        response
            .headers_mut()
            .insert(axum::http::header::LOCATION, location);
    }
    Ok(response)
}

#[derive(Debug, Deserialize)]
pub struct ReplaceGroupRequest {
    #[serde(rename = "displayName")]
    display_name: String,
    /// Strict replace: absent `members` clears the membership (RFC 7644
    /// §4.3.2), it does not leave it untouched.
    #[serde(default)]
    members: Vec<GroupMemberValue>,
}

/// PUT /scim/v2/Groups/{id} — strict replace of `displayName` and `members`.
pub async fn replace_group(
    State(state): State<AppState>,
    Extension(scim): Extension<ScimAuth>,
    Path(id): Path<String>,
    Json(req): Json<ReplaceGroupRequest>,
) -> Result<Response, ScimError> {
    ensure_org_active(&state, &scim.org_id).await?;
    fetch_group_row(&state, &scim.org_id, &id)
        .await?
        .ok_or_else(|| ScimError::absent("group not found"))?;
    let name = clean_display_name(&req.display_name)?;
    rename_group(&state, &scim.org_id, &id, &name).await?;
    replace_group_members(&state, &scim.org_id, &id, &member_ids(&req.members)).await?;
    record_scim_event(
        &state,
        &scim.org_id,
        &scim.actor(),
        "scim_group_updated",
        "group",
        &id,
        Some(json!({ "display_name": &name })),
    )
    .await?;
    let row = fetch_group_row(&state, &scim.org_id, &id)
        .await?
        .expect("row exists");
    Ok(scim_json(
        StatusCode::OK,
        group_resource(&state, &row).await?,
    ))
}

#[derive(Debug, Deserialize)]
pub struct PatchGroupRequest {
    #[serde(rename = "Operations", default)]
    operations: Vec<PatchGroupOperation>,
}

#[derive(Debug, Deserialize)]
struct PatchGroupOperation {
    #[serde(default)]
    op: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    value: Option<serde_json::Value>,
}

/// Extracts the member values from a PATCH operation value: an array of
/// `{value}` objects, or a single `{value}` object.
fn operation_member_ids(value: Option<&serde_json::Value>) -> Result<Vec<String>, ScimError> {
    let invalid = || {
        ScimError::bad_request(
            "invalidValue",
            "members must be an array of {value} objects",
        )
    };
    let value = value.ok_or_else(invalid)?;
    let items: Vec<serde_json::Value> = match value {
        serde_json::Value::Array(items) => items.clone(),
        serde_json::Value::Object(_) => vec![value.clone()],
        _ => return Err(invalid()),
    };
    let mut ids = Vec::new();
    for item in &items {
        let id = item
            .get("value")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(invalid)?
            .trim()
            .to_owned();
        if id.is_empty() {
            return Err(invalid());
        }
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    Ok(ids)
}

/// PATCH /scim/v2/Groups/{id} — `replace displayName`, `add/remove members`
/// (value arrays of `{value}`, or `remove` without a value to clear all),
/// and `replace members` for a full swap. Unknown paths are a 400 invalidPath.
pub async fn patch_group(
    State(state): State<AppState>,
    Extension(scim): Extension<ScimAuth>,
    Path(id): Path<String>,
    Json(req): Json<PatchGroupRequest>,
) -> Result<Response, ScimError> {
    ensure_org_active(&state, &scim.org_id).await?;
    fetch_group_row(&state, &scim.org_id, &id)
        .await?
        .ok_or_else(|| ScimError::absent("group not found"))?;
    for operation in &req.operations {
        let op = operation
            .op
            .as_deref()
            .unwrap_or("replace")
            .to_ascii_lowercase();
        let path = operation
            .path
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase);
        match (op.as_str(), path.as_deref()) {
            ("replace", Some("displayname")) => {
                let name = clean_display_name(
                    operation
                        .value
                        .as_ref()
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| {
                            ScimError::bad_request("invalidValue", "displayName must be a string")
                        })?,
                )?;
                rename_group(&state, &scim.org_id, &id, &name).await?;
            }
            ("add", Some("members")) => {
                let ids = operation_member_ids(operation.value.as_ref())?;
                validate_member_ids(&state, &scim.org_id, &ids).await?;
                for account_id in &ids {
                    add_group_member(&state, &id, account_id).await?;
                }
            }
            ("remove", Some("members")) => {
                match operation.value.as_ref() {
                    None | Some(serde_json::Value::Null) => {
                        // remove all members.
                        state
                            .db
                            .query("DELETE FROM org_group_members WHERE group_id = ?")
                            .bind(&id)
                            .execute(state.db.pool())
                            .await
                            .map_err(ScimError::internal)?;
                    }
                    value => {
                        for account_id in operation_member_ids(value)? {
                            remove_group_member(&state, &id, &account_id).await?;
                        }
                    }
                }
            }
            ("replace", Some("members")) => {
                let ids = operation_member_ids(operation.value.as_ref())?;
                replace_group_members(&state, &scim.org_id, &id, &ids).await?;
            }
            _ => {
                return Err(ScimError::bad_request(
                    "invalidPath",
                    format!(
                        "unsupported PATCH operation {op:?} on Group path {:?}",
                        path.unwrap_or_default()
                    ),
                ))
            }
        }
    }
    record_scim_event(
        &state,
        &scim.org_id,
        &scim.actor(),
        "scim_group_updated",
        "group",
        &id,
        None,
    )
    .await?;
    let row = fetch_group_row(&state, &scim.org_id, &id)
        .await?
        .expect("row exists");
    Ok(scim_json(
        StatusCode::OK,
        group_resource(&state, &row).await?,
    ))
}

/// DELETE /scim/v2/Groups/{id} — remove the group. The grants and memberships
/// go with the row (explicit deletes, like the org/machine removal paths),
/// and the audit event names the group.
pub async fn delete_group(
    State(state): State<AppState>,
    Extension(scim): Extension<ScimAuth>,
    Path(id): Path<String>,
) -> Result<StatusCode, ScimError> {
    ensure_org_active(&state, &scim.org_id).await?;
    fetch_group_row(&state, &scim.org_id, &id)
        .await?
        .ok_or_else(|| ScimError::absent("group not found"))?;
    state
        .db
        .query("DELETE FROM collection_access WHERE grantee_type = 'group' AND grantee_id = ?")
        .bind(&id)
        .execute(state.db.pool())
        .await
        .map_err(ScimError::internal)?;
    state
        .db
        .query("DELETE FROM org_group_members WHERE group_id = ?")
        .bind(&id)
        .execute(state.db.pool())
        .await
        .map_err(ScimError::internal)?;
    state
        .db
        .query("DELETE FROM org_groups WHERE id = ? AND org_id = ?")
        .bind(&id)
        .bind(&scim.org_id)
        .execute(state.db.pool())
        .await
        .map_err(ScimError::internal)?;
    record_scim_event(
        &state,
        &scim.org_id,
        &scim.actor(),
        "scim_group_deleted",
        "group",
        &id,
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
