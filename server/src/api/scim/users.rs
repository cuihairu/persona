//! MT-IAM-001a SCIM Users (`/scim/v2/Users`): the IdP-driven provisioning of
//! organization members. SCIM `id` = account id; `active` is derived from the
//! org membership (a revoked member renders `active:false`).

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use super::{
    ensure_org_active, membership_of, now, parse_filter, parse_page, record_scim_event,
    reinvite_membership, revoke_membership, scim_json, FilterValue, ListParams, ScimError,
    SqlCondition,
};
use crate::auth::ScimAuth;
use crate::state::AppState;

const USER_COLUMNS: &str = "a.id, a.username, a.display_name, a.status AS account_status, \
     m.status AS member_status, m.external_id, m.invited_at, m.updated_at";

const USER_FROM: &str = "FROM org_members m JOIN accounts a ON a.id = m.account_id";

/// Translates a parsed filter clause for Users into SQL (unsupported
/// attributes are a 400, never silently ignored).
fn user_condition(attr: &str, value: &FilterValue) -> Result<SqlCondition, ScimError> {
    match (attr, value) {
        ("username", FilterValue::Str(v)) => Ok(SqlCondition {
            fragment: "LOWER(a.username) = LOWER(?)".to_owned(),
            bind: Some(v.clone()),
        }),
        ("displayname", FilterValue::Str(v)) => Ok(SqlCondition {
            fragment: "LOWER(COALESCE(a.display_name, '')) = LOWER(?)".to_owned(),
            bind: Some(v.clone()),
        }),
        ("externalid", FilterValue::Str(v)) => Ok(SqlCondition {
            fragment: "m.external_id = ?".to_owned(),
            bind: Some(v.clone()),
        }),
        ("id", FilterValue::Str(v)) => Ok(SqlCondition {
            fragment: "a.id = ?".to_owned(),
            bind: Some(v.clone()),
        }),
        ("active", FilterValue::Bool(true)) => Ok(SqlCondition {
            fragment: "a.status = 'active' AND m.status <> 'revoked'".to_owned(),
            bind: None,
        }),
        ("active", FilterValue::Bool(false)) => Ok(SqlCondition {
            fragment: "(a.status <> 'active' OR m.status = 'revoked')".to_owned(),
            bind: None,
        }),
        _ => Err(ScimError::bad_request(
            "invalidFilter",
            format!("unsupported or invalid filter on {attr:?} for User"),
        )),
    }
}

/// The SCIM User resource for a membership row (revoked members render
/// `active:false`; `displayName`/`externalId` are omitted when unset).
fn user_resource(row: &sqlx::any::AnyRow) -> serde_json::Value {
    let account_id: String = row.get("id");
    let username: String = row.get("username");
    let display_name: Option<String> = row.get("display_name");
    let account_status: String = row.get("account_status");
    let member_status: String = row.get("member_status");
    let external_id: Option<String> = row.get("external_id");
    let invited_at: String = row.get("invited_at");
    let updated_at: String = row.get("updated_at");
    let active = account_status == "active" && member_status != "revoked";
    let mut resource = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "id": account_id,
        "userName": username,
        "active": active,
        "meta": {
            "resourceType": "User",
            "location": format!("/scim/v2/Users/{account_id}"),
            "created": invited_at,
            "lastModified": updated_at,
        }
    });
    let object = resource
        .as_object_mut()
        .expect("user resource is an object");
    if let Some(display_name) = display_name {
        object.insert("displayName".to_owned(), json!(display_name));
    }
    if let Some(external_id) = external_id {
        object.insert("externalId".to_owned(), json!(external_id));
    }
    resource
}

/// Fetches one membership row for the token's org (revoked included).
async fn fetch_user_row(
    state: &AppState,
    org_id: &str,
    account_id: &str,
) -> Result<Option<sqlx::any::AnyRow>, ScimError> {
    state
        .db
        .query(&format!(
            "SELECT {USER_COLUMNS} {USER_FROM} WHERE m.org_id = ? AND m.account_id = ?"
        ))
        .bind(org_id)
        .bind(account_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ScimError::internal)
}

/// GET /scim/v2/Users — list the org's members with the supported filter
/// subset and `startIndex`/`count` pagination.
pub async fn list_users(
    State(state): State<AppState>,
    Extension(scim): Extension<ScimAuth>,
    Query(params): Query<ListParams>,
) -> Result<Response, ScimError> {
    let page = parse_page(&params)?;
    let filters = parse_filter(params.filter.as_deref().unwrap_or(""))?;
    let mut conditions = String::from("m.org_id = ?");
    let mut binds: Vec<String> = Vec::new();
    for (attr, value) in &filters {
        let condition = user_condition(attr, value)?;
        conditions.push_str(" AND ");
        conditions.push_str(&condition.fragment);
        if let Some(bind) = condition.bind {
            binds.push(bind);
        }
    }
    let total: i64 = {
        let sql = format!("SELECT COUNT(*) {USER_FROM} WHERE {conditions}");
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
            "SELECT {USER_COLUMNS} {USER_FROM} WHERE {conditions} \
             ORDER BY a.id LIMIT ? OFFSET ?"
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
    let resources: Vec<serde_json::Value> = rows.iter().map(user_resource).collect();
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

/// GET /scim/v2/Users/{id} — one user by account id (org-scoped).
pub async fn get_user(
    State(state): State<AppState>,
    Extension(scim): Extension<ScimAuth>,
    Path(id): Path<String>,
) -> Result<Response, ScimError> {
    let row = fetch_user_row(&state, &scim.org_id, &id)
        .await?
        .ok_or_else(|| ScimError::absent("user not found"))?;
    Ok(scim_json(StatusCode::OK, user_resource(&row)))
}

#[derive(Debug, Deserialize)]
pub struct CreateUserRequest {
    #[serde(rename = "userName")]
    user_name: String,
    #[serde(rename = "displayName", default)]
    display_name: Option<String>,
    #[serde(rename = "externalId", default)]
    external_id: Option<String>,
    #[serde(default)]
    active: Option<bool>,
}

fn clean_display_name(raw: Option<&str>) -> Result<Option<String>, ScimError> {
    let display_name = raw.map(str::trim).filter(|s| !s.is_empty());
    if display_name.is_some_and(|name| name.len() > 256) {
        return Err(ScimError::bad_request(
            "invalidValue",
            "displayName must be at most 256 characters",
        ));
    }
    Ok(display_name.map(str::to_owned))
}

fn clean_external_id(raw: Option<&str>) -> Result<Option<String>, ScimError> {
    let external_id = raw.map(str::trim).filter(|s| !s.is_empty());
    if external_id.is_some_and(|id| id.len() > 255) {
        return Err(ScimError::bad_request(
            "invalidValue",
            "externalId must be at most 255 characters",
        ));
    }
    Ok(external_id.map(str::to_owned))
}

/// POST /scim/v2/Users — provision a member. An existing account is invited
/// to the org; an unknown `userName` creates a shadow account (no credential
/// rows — it can never log in until a registration claims it) and invites it.
/// A live membership for the same username is a 409 uniqueness conflict.
pub async fn create_user(
    State(state): State<AppState>,
    Extension(scim): Extension<ScimAuth>,
    Json(req): Json<CreateUserRequest>,
) -> Result<Response, ScimError> {
    ensure_org_active(&state, &scim.org_id).await?;
    let actor = scim.actor();
    let user_name = req.user_name.trim().to_ascii_lowercase();
    if user_name.is_empty() || user_name.len() > 256 {
        return Err(ScimError::bad_request(
            "invalidValue",
            "userName must be 1..=256 characters",
        ));
    }
    let display_name = clean_display_name(req.display_name.as_deref())?;
    let external_id = clean_external_id(req.external_id.as_deref())?;
    let now = now();

    // Resolve the account by username (usernames are lowercase-normalized).
    let account: Option<String> = state
        .db
        .query_scalar("SELECT id FROM accounts WHERE username = ?")
        .bind(&user_name)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ScimError::internal)?;
    let existing = match &account {
        Some(id) => membership_of(&state, &scim.org_id, id).await?,
        None => None,
    };

    // The seat quota applies only to a new membership (mirrors the org
    // invite), and it is checked before any row is created.
    let creates_membership = existing.is_none();
    if creates_membership {
        let seats: Option<i64> = state
            .db
            .query_scalar("SELECT seats_limit FROM organizations WHERE id = ?")
            .bind(&scim.org_id)
            .fetch_optional(state.db.pool())
            .await
            .map_err(ScimError::internal)?;
        let live: i64 = state
            .db
            .query_scalar(
                "SELECT COUNT(*) FROM org_members WHERE org_id = ? AND status != 'revoked'",
            )
            .bind(&scim.org_id)
            .fetch_one(state.db.pool())
            .await
            .map_err(ScimError::internal)?;
        if seats.is_some_and(|limit| limit > 0 && live >= limit) {
            return Err(ScimError::conflict("seat limit reached"));
        }
    }
    let account_id = match account {
        Some(id) => id,
        None => {
            // Shadow account: active, but with no credential rows it cannot
            // log in until exactly one registration claims it.
            let id = Uuid::new_v4().to_string();
            state
                .db
                .query("INSERT INTO accounts (id, username, display_name, status) VALUES (?, ?, ?, 'active')")
                .bind(&id)
                .bind(&user_name)
                .bind(&display_name)
                .execute(state.db.pool())
                .await
                .map_err(ScimError::internal)?;
            id
        }
    };

    match existing {
        None => {
            state
                .db
                .query(
                    "INSERT INTO org_members (org_id, account_id, role, status, external_id, invited_at, updated_at) \
                     VALUES (?, ?, 'user', 'invited', ?, ?, ?)",
                )
                .bind(&scim.org_id)
                .bind(&account_id)
                .bind(&external_id)
                .bind(&now)
                .bind(&now)
                .execute(state.db.pool())
                .await
                .map_err(ScimError::internal)?;
            record_scim_event(
                &state,
                &scim.org_id,
                &actor,
                "member_invited",
                "member",
                &account_id,
                Some(json!({ "via": "scim" })),
            )
            .await?;
            state.hub.publish_org_member_changed(
                &scim.org_id,
                Some(&account_id),
                "member_invited",
                Some("user"),
                "invited",
                None,
            );
        }
        Some(m) if m.status == "revoked" => {
            // Re-provisioning: the row returns to `invited` (fresh
            // enrollment); reinvite_membership writes its own event.
            reinvite_membership(&state, &scim.org_id, &account_id, &actor).await?;
            if external_id.is_some() {
                state
                    .db
                    .query("UPDATE org_members SET external_id = ? WHERE org_id = ? AND account_id = ?")
                    .bind(&external_id)
                    .bind(&scim.org_id)
                    .bind(&account_id)
                    .execute(state.db.pool())
                    .await
                    .map_err(ScimError::internal)?;
            }
        }
        Some(_) => {
            return Err(ScimError::conflict(
                "a live user with this userName already exists in the organization",
            ));
        }
    }
    // The IdP owns the directory profile: a supplied displayName wins, but it
    // never wipes one it did not supply.
    if display_name.is_some() {
        state
            .db
            .query("UPDATE accounts SET display_name = ?, updated_at = ? WHERE id = ?")
            .bind(&display_name)
            .bind(&now)
            .bind(&account_id)
            .execute(state.db.pool())
            .await
            .map_err(ScimError::internal)?;
    }
    // A create with active:false provisions and immediately revokes (the
    // IdP's "provision as deactivated" case).
    if req.active == Some(false) {
        revoke_membership(&state, &scim.org_id, &account_id, &actor).await?;
    }
    let row = fetch_user_row(&state, &scim.org_id, &account_id)
        .await?
        .expect("row was just provisioned");
    let mut response = scim_json(StatusCode::CREATED, user_resource(&row));
    if let Ok(location) = format!("/scim/v2/Users/{account_id}").parse() {
        response
            .headers_mut()
            .insert(axum::http::header::LOCATION, location);
    }
    Ok(response)
}

#[derive(Debug, Deserialize)]
pub struct ReplaceUserRequest {
    #[serde(rename = "userName", default)]
    user_name: Option<String>,
    #[serde(rename = "displayName", default)]
    display_name: Option<String>,
    #[serde(rename = "externalId", default)]
    external_id: Option<String>,
    #[serde(default)]
    active: Option<bool>,
}

/// Applies the directory profile fields (PUT replace / PATCH replace
/// semantics): displayName and externalId are set to what the body says —
/// absent means cleared.
async fn set_user_profile(
    state: &AppState,
    org_id: &str,
    account_id: &str,
    display_name: Option<&str>,
    external_id: Option<&str>,
) -> Result<(), ScimError> {
    let now = now();
    state
        .db
        .query("UPDATE accounts SET display_name = ?, updated_at = ? WHERE id = ?")
        .bind(display_name)
        .bind(&now)
        .bind(account_id)
        .execute(state.db.pool())
        .await
        .map_err(ScimError::internal)?;
    state
        .db
        .query("UPDATE org_members SET external_id = ?, updated_at = ? WHERE org_id = ? AND account_id = ?")
        .bind(external_id)
        .bind(&now)
        .bind(org_id)
        .bind(account_id)
        .execute(state.db.pool())
        .await
        .map_err(ScimError::internal)?;
    Ok(())
}

/// Applies the `active` attribute: `false` revokes the membership (epoch
/// rotates), `true` re-invites a revoked membership. Idempotent on the target
/// state: applying `active:false` to an already-revoked member (or `true` to
/// a live one) is a no-op, never an error — PUT/PATCH describe a desired end
/// state, unlike DELETE.
async fn apply_active(
    state: &AppState,
    scim: &ScimAuth,
    account_id: &str,
    active: bool,
) -> Result<(), ScimError> {
    let target = membership_of(state, &scim.org_id, account_id)
        .await?
        .ok_or_else(|| ScimError::absent("user not found"))?;
    let revoked = target.status == "revoked";
    if active == !revoked {
        return Ok(());
    }
    if active {
        reinvite_membership(state, &scim.org_id, account_id, &scim.actor()).await
    } else {
        revoke_membership(state, &scim.org_id, account_id, &scim.actor()).await
    }
}

/// PUT /scim/v2/Users/{id} — strict replace: `displayName`/`externalId`
/// absent from the body are cleared, `active` is applied, and `userName` is
/// immutable (it is the account identity — a change is a 400).
pub async fn replace_user(
    State(state): State<AppState>,
    Extension(scim): Extension<ScimAuth>,
    Path(id): Path<String>,
    Json(req): Json<ReplaceUserRequest>,
) -> Result<Response, ScimError> {
    ensure_org_active(&state, &scim.org_id).await?;
    let row = fetch_user_row(&state, &scim.org_id, &id)
        .await?
        .ok_or_else(|| ScimError::absent("user not found"))?;
    let username: String = row.get("username");
    if let Some(user_name) = req
        .user_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !user_name.eq_ignore_ascii_case(&username) {
            return Err(ScimError::bad_request(
                "invalidValue",
                "userName is immutable (it is the account identity)",
            ));
        }
    }
    let display_name = clean_display_name(req.display_name.as_deref())?;
    let external_id = clean_external_id(req.external_id.as_deref())?;
    if let Some(active) = req.active {
        apply_active(&state, &scim, &id, active).await?;
    }
    set_user_profile(
        &state,
        &scim.org_id,
        &id,
        display_name.as_deref(),
        external_id.as_deref(),
    )
    .await?;
    let row = fetch_user_row(&state, &scim.org_id, &id)
        .await?
        .expect("row exists");
    Ok(scim_json(StatusCode::OK, user_resource(&row)))
}

#[derive(Debug, Deserialize)]
pub struct PatchUserRequest {
    #[serde(rename = "Operations", default)]
    operations: Vec<PatchOperation>,
}

#[derive(Debug, Deserialize)]
struct PatchOperation {
    #[serde(default)]
    op: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    value: Option<serde_json::Value>,
}

/// PATCH /scim/v2/Users/{id} — the Okta/Entra Operations shape:
/// `replace displayName`, `replace active`, `replace/remove externalId`,
/// plus the no-path object form (`{"op":"replace","value":{"active":false}}`).
/// Anything else is a 400 invalidPath.
pub async fn patch_user(
    State(state): State<AppState>,
    Extension(scim): Extension<ScimAuth>,
    Path(id): Path<String>,
    Json(req): Json<PatchUserRequest>,
) -> Result<Response, ScimError> {
    ensure_org_active(&state, &scim.org_id).await?;
    fetch_user_row(&state, &scim.org_id, &id)
        .await?
        .ok_or_else(|| ScimError::absent("user not found"))?;
    for operation in &req.operations {
        let op = operation
            .op
            .as_deref()
            .unwrap_or("replace")
            .to_ascii_lowercase();
        // Normalize into (attribute, value) pairs: `path` addresses one
        // attribute, a missing path takes the whole object value.
        let pairs: Vec<(String, serde_json::Value)> = match (&operation.path, &operation.value) {
            (Some(path), value) => vec![(
                path.trim().to_ascii_lowercase(),
                value.clone().unwrap_or(serde_json::Value::Null),
            )],
            (None, Some(serde_json::Value::Object(map))) => map
                .iter()
                .map(|(key, value)| (key.to_ascii_lowercase(), value.clone()))
                .collect(),
            _ => {
                return Err(ScimError::bad_request(
                    "invalidPath",
                    "an operation needs a path or an object value",
                ))
            }
        };
        for (attr, value) in pairs {
            match (op.as_str(), attr.as_str()) {
                ("replace", "displayname") | ("remove", "displayname") => {
                    let display_name = clean_display_name(value.as_str())?;
                    state
                        .db
                        .query("UPDATE accounts SET display_name = ?, updated_at = ? WHERE id = ?")
                        .bind(&display_name)
                        .bind(now())
                        .bind(&id)
                        .execute(state.db.pool())
                        .await
                        .map_err(ScimError::internal)?;
                }
                ("replace", "active") => {
                    let active = value.as_bool().ok_or_else(|| {
                        ScimError::bad_request("invalidValue", "active must be a boolean")
                    })?;
                    apply_active(&state, &scim, &id, active).await?;
                }
                ("replace", "externalid") | ("remove", "externalid") => {
                    let external_id = clean_external_id(value.as_str())?;
                    state
                        .db
                        .query("UPDATE org_members SET external_id = ?, updated_at = ? WHERE org_id = ? AND account_id = ?")
                        .bind(&external_id)
                        .bind(now())
                        .bind(&scim.org_id)
                        .bind(&id)
                        .execute(state.db.pool())
                        .await
                        .map_err(ScimError::internal)?;
                }
                _ => {
                    return Err(ScimError::bad_request(
                        "invalidPath",
                        format!("unsupported PATCH operation {op:?} on User attribute {attr:?}"),
                    ))
                }
            }
        }
    }
    let row = fetch_user_row(&state, &scim.org_id, &id)
        .await?
        .expect("row exists");
    Ok(scim_json(StatusCode::OK, user_resource(&row)))
}

/// DELETE /scim/v2/Users/{id} — revoke the membership (the same effects as
/// the org removal path: the envelope is destroyed and the key epoch
/// rotates). The account row always survives. Deleting an already-revoked
/// member is a 404.
pub async fn delete_user(
    State(state): State<AppState>,
    Extension(scim): Extension<ScimAuth>,
    Path(id): Path<String>,
) -> Result<StatusCode, ScimError> {
    ensure_org_active(&state, &scim.org_id).await?;
    revoke_membership(&state, &scim.org_id, &id, &scim.actor()).await?;
    Ok(StatusCode::NO_CONTENT)
}
