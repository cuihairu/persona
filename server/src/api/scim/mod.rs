//! MT-IAM-001a — SCIM 2.0 directory sync (`/scim/v2`, RFC 7643/7644): the
//! provisioning surface an enterprise IdP (Entra/Okta) drives to map SCIM
//! Users onto organization members and SCIM Groups onto `org_groups`.
//!
//! # Authentication
//!
//! The whole surface authenticates `Authorization: Bearer <token>` where the
//! token is an org-scoped provisioning credential managed at
//! `/api/v1/orgs/{org_id}/scim-tokens` (owner/admin only, hashed at rest,
//! returned exactly once). A token resolves to exactly one org; it grants
//! **only** this SCIM surface — never the org management API, vault content,
//! envelope routes, or the org key (those live on other nests behind other
//! gates, and a SCIM bearer presented there fails their identity checks like
//! any other wrong credential). Unknown and revoked tokens answer the
//! identical 401 SCIM error, and every authenticated call stamps
//! `last_used_at` plus an `org_events` row under `scim:<token_id>`
//! ([`crate::auth::require_scim_bearer`]).
//!
//! # Mapping
//!
//! - SCIM `id` = the account id for Users, the `org_groups` id for Groups
//!   (stable and addressable). `externalId` carries the IdP's object id when
//!   supplied; it is persisted for Users (`org_members.external_id`), echoed
//!   for Groups but **not** persisted there (see boundaries below).
//! - `POST /Users` with `userName` (an email): if an account with that
//!   username exists it is invited to the org (`org_members.status =
//!   'invited'`); otherwise a shadow `accounts` row is created (no credential
//!   rows, `status='active'`) and invited. A shadow account can then be
//!   claimed by exactly one registration (`POST /api/v1/accounts/register`),
//!   which binds its first credentials; an account that already has any
//!   credentials can never be claimed (that would be takeover).
//! - A revoked member renders `active:false`; `DELETE /Users/{id}` (or
//!   `active:false` via PUT/PATCH) revokes the membership through the same
//!   effects as the org removal path — the envelope is destroyed and
//!   `organizations.key_epoch` rotates (DR-2 forward secrecy). The account row
//!   (and the user's personal vault) always survives.
//! - Groups: `displayName` ↔ `org_groups.name`, SCIM members ↔
//!   `org_group_members` (each value must be a live member of the token's org).
//!
//! # Honest boundaries (recorded, not hidden)
//!
//! - No SCIM bulk endpoint, no `/Me`, no ETag/If-Match preconditions.
//! - `ServiceProviderConfig` / `ResourceTypes` / `Schemas` are minimal but
//!   valid documents (patch supported, filter supported, bulk false, etag
//!   false, sort false).
//! - Filtering supports `attr eq "value"` (and `active eq true|false`),
//!   conjunctive `and` only, for `userName`/`displayName`/`externalId`/`id` on
//!   Users and `displayName`/`id` on Groups. Anything else is a 400 SCIM
//!   error. Quoted values must not contain ` and `.
//! - Pagination is `startIndex` (1-based) + `count` (0..=200) with
//!   `totalResults`/`itemsPerPage`.
//! - `userName` is immutable after provisioning (the account identity);
//!   changing it is a 400. `externalId` for Groups is accepted and echoed but
//!   not persisted, so `filter=externalId eq` on Groups is unsupported (400).
//! - PUT is a strict replace: attributes absent from the body are cleared
//!   (e.g. a Group PUT without `members` clears the membership).

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use sqlx::Row;

use crate::db::dialect::Dialect;
use crate::state::AppState;

mod groups;
mod users;

#[cfg(test)]
mod tests;

pub use groups::{create_group, delete_group, get_group, list_groups, patch_group, replace_group};
pub use users::{create_user, delete_user, get_user, list_users, patch_user, replace_user};

/// The `/scim` router (mounted at the server root; see `build_router`). Every
/// route sits behind [`crate::auth::require_scim_bearer`] — there is no
/// unauthenticated SCIM endpoint, and a 64 KiB body limit comfortably covers
/// any provisioning payload.
pub fn routes(state: &AppState) -> Router<AppState> {
    use axum::routing::get;
    use axum::{middleware, Router};
    Router::new()
        .route("/v2/ServiceProviderConfig", get(service_provider_config))
        .route("/v2/ResourceTypes", get(resource_types))
        .route("/v2/Schemas", get(schemas))
        .route("/v2/Users", get(list_users).post(create_user))
        .route(
            "/v2/Users/{id}",
            get(get_user)
                .put(replace_user)
                .patch(patch_user)
                .delete(delete_user),
        )
        .route("/v2/Groups", get(list_groups).post(create_group))
        .route(
            "/v2/Groups/{id}",
            get(get_group)
                .put(replace_group)
                .patch(patch_group)
                .delete(delete_group),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            crate::auth::require_scim_bearer,
        ))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
}

// ---------- SCIM error shape ----------

/// A SCIM error body (`urn:ietf:params:scim:api:messages:2.0:Error`). The
/// status travels as a string per RFC 7644 §3.12; the content type is
/// `application/scim+json`.
pub struct ScimError {
    status: StatusCode,
    scim_type: Option<&'static str>,
    detail: String,
}

#[derive(serde::Serialize)]
struct ScimErrorBody<'a> {
    schemas: [&'static str; 1],
    detail: &'a str,
    status: String,
    #[serde(rename = "scimType", skip_serializing_if = "Option::is_none")]
    scim_type: Option<&'static str>,
}

impl ScimError {
    fn new(status: StatusCode, scim_type: Option<&'static str>, detail: impl Into<String>) -> Self {
        Self {
            status,
            scim_type,
            detail: detail.into(),
        }
    }

    /// 400 invalidFilter / invalidValue / invalidPath — the caller distinguishes
    /// them by the SCIM type only; the HTTP shape is identical.
    pub fn bad_request(scim_type: &'static str, detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, Some(scim_type), detail)
    }

    /// 401: missing, unknown or revoked SCIM bearer token (identical shape for
    /// all three — no differential information about the credential).
    pub fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            None,
            "missing, unknown or revoked SCIM bearer token",
        )
    }

    /// 403: authenticated but not permitted (e.g. the org is suspended).
    pub fn forbidden(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, None, detail)
    }

    /// 404: the addressed resource does not exist in this org.
    pub fn absent(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, None, detail)
    }

    /// 409: uniqueness conflict or the operation would break an invariant.
    pub fn conflict(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, Some("uniqueness"), detail)
    }

    /// 500: the detail is never the SQL error — the IdP is an external actor.
    pub fn internal(error: impl std::fmt::Display) -> Self {
        tracing::error!(error = %error, "SCIM internal error");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, None, "internal error")
    }
}

impl IntoResponse for ScimError {
    fn into_response(self) -> Response {
        let status = self.status;
        let body = ScimErrorBody {
            schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"],
            detail: &self.detail,
            status: status.as_u16().to_string(),
            scim_type: self.scim_type,
        };
        let mut response = (status, Json(body)).into_response();
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, scim_content_type());
        if status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}

/// The 401 the auth middleware emits for an unauthenticated SCIM call.
pub fn scim_unauthorized() -> ScimError {
    ScimError::unauthorized()
}

fn scim_content_type() -> HeaderValue {
    HeaderValue::from_static("application/scim+json")
}

/// A JSON response with the SCIM content type.
fn scim_json(status: StatusCode, value: serde_json::Value) -> Response {
    let mut response = (status, Json(value)).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, scim_content_type());
    response
}

// ---------- discovery documents ----------

/// GET /ServiceProviderConfig — the capability advertisement. Patch and
/// filter are supported; bulk, sort, etag and password change are not.
async fn service_provider_config() -> Response {
    scim_json(
        StatusCode::OK,
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "documentationUri": "https://datatracker.ietf.org/doc/html/rfc7644",
            "patch": { "supported": true },
            "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
            "filter": { "supported": true, "maxResults": MAX_COUNT },
            "changePassword": { "supported": false },
            "sort": { "supported": false },
            "etag": { "supported": false },
            "authenticationSchemes": [{
                "type": "oauthbearertoken",
                "name": "OAuth Bearer Token",
                "description": "Organization-scoped SCIM provisioning token (POST /api/v1/orgs/{org_id}/scim-tokens)",
                "specUri": "https://datatracker.ietf.org/doc/html/rfc6750",
                "primary": true
            }]
        }),
    )
}

/// GET /ResourceTypes — User and Group only.
async fn resource_types() -> Response {
    scim_json(
        StatusCode::OK,
        json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
            "totalResults": 2,
            "startIndex": 1,
            "itemsPerPage": 2,
            "Resources": [
                {
                    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                    "id": "User",
                    "name": "User",
                    "endpoint": "/scim/v2/Users",
                    "description": "Organization member",
                    "schema": "urn:ietf:params:scim:schemas:core:2.0:User"
                },
                {
                    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                    "id": "Group",
                    "name": "Group",
                    "endpoint": "/scim/v2/Groups",
                    "description": "Organization group",
                    "schema": "urn:ietf:params:scim:schemas:core:2.0:Group"
                }
            ]
        }),
    )
}

/// GET /Schemas — the minimal core User and Group documents.
async fn schemas() -> Response {
    scim_json(
        StatusCode::OK,
        json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
            "totalResults": 2,
            "startIndex": 1,
            "itemsPerPage": 2,
            "Resources": [
                {
                    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
                    "id": "urn:ietf:params:scim:schemas:core:2.0:User",
                    "name": "User",
                    "description": "Organization member",
                    "attributes": [
                        { "name": "userName", "type": "string", "multiValued": false, "required": true, "caseExact": false, "mutability": "readOnly", "returned": "default", "uniqueness": "server" },
                        { "name": "displayName", "type": "string", "multiValued": false, "required": false, "caseExact": false, "mutability": "readWrite", "returned": "default", "uniqueness": "none" },
                        { "name": "active", "type": "boolean", "multiValued": false, "required": false, "mutability": "readWrite", "returned": "default", "uniqueness": "none" },
                        { "name": "externalId", "type": "string", "multiValued": false, "required": false, "caseExact": true, "mutability": "readWrite", "returned": "default", "uniqueness": "none" },
                        { "name": "id", "type": "string", "multiValued": false, "required": false, "caseExact": true, "mutability": "readOnly", "returned": "always", "uniqueness": "global" }
                    ]
                },
                {
                    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
                    "id": "urn:ietf:params:scim:schemas:core:2.0:Group",
                    "name": "Group",
                    "description": "Organization group",
                    "attributes": [
                        { "name": "displayName", "type": "string", "multiValued": false, "required": true, "caseExact": false, "mutability": "readWrite", "returned": "default", "uniqueness": "none" },
                        { "name": "members", "type": "complex", "multiValued": true, "required": false, "mutability": "readWrite", "returned": "default", "uniqueness": "none",
                          "subAttributes": [
                              { "name": "value", "type": "string", "multiValued": false, "required": true, "caseExact": true, "mutability": "readWrite", "returned": "default", "uniqueness": "none" },
                              { "name": "display", "type": "string", "multiValued": false, "required": false, "caseExact": false, "mutability": "readOnly", "returned": "default", "uniqueness": "none" }
                          ] },
                        { "name": "id", "type": "string", "multiValued": false, "required": false, "caseExact": true, "mutability": "readOnly", "returned": "always", "uniqueness": "global" }
                    ]
                }
            ]
        }),
    )
}

// ---------- list / filter / pagination ----------

/// The maximum `count` a caller may request per page.
const MAX_COUNT: i64 = 200;
const DEFAULT_COUNT: i64 = 100;

/// The SCIM list query parameters (RFC 7644 §3.4.2.4). Unknown parameters are
/// ignored; `attributes`/`excludedAttributes` projections are not supported
/// (the full resource is always returned — recorded boundary).
#[derive(Debug, Deserialize)]
pub struct ListParams {
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(rename = "startIndex", default)]
    pub start_index: Option<i64>,
    #[serde(default)]
    pub count: Option<i64>,
}

struct Page {
    start_index: i64,
    count: i64,
}

fn parse_page(params: &ListParams) -> Result<Page, ScimError> {
    let start_index = params.start_index.unwrap_or(1);
    let count = params.count.unwrap_or(DEFAULT_COUNT);
    if start_index < 1 {
        return Err(ScimError::bad_request(
            "invalidValue",
            "startIndex must be >= 1 (1-based)",
        ));
    }
    if !(0..=MAX_COUNT).contains(&count) {
        return Err(ScimError::bad_request(
            "invalidValue",
            format!("count must be between 0 and {MAX_COUNT}"),
        ));
    }
    Ok(Page { start_index, count })
}

/// One parsed filter value: a quoted string or a boolean literal.
#[derive(Debug)]
enum FilterValue {
    Str(String),
    Bool(bool),
}

/// Parses the supported filter subset: `attr eq "value"` (or `eq true/false`),
/// conjunctive `and` only, no parentheses or other operators.
fn parse_filter(raw: &str) -> Result<Vec<(String, FilterValue)>, ScimError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    raw.split(" and ").map(parse_filter_clause).collect()
}

fn parse_filter_clause(clause: &str) -> Result<(String, FilterValue), ScimError> {
    let invalid = || {
        ScimError::bad_request(
            "invalidFilter",
            format!(
                "unsupported filter {clause:?}: only 'attr eq \"value\"' with 'and' is supported"
            ),
        )
    };
    let clause = clause.trim();
    let mut parts = clause.splitn(3, ' ');
    let attr = parts.next().ok_or_else(invalid)?.trim();
    let op = parts.next().ok_or_else(invalid)?.trim();
    let value = parts.next().ok_or_else(invalid)?.trim();
    if attr.is_empty() || !attr.chars().all(|c| c.is_ascii_alphanumeric() || c == '.') {
        return Err(invalid());
    }
    if !op.eq_ignore_ascii_case("eq") {
        return Err(ScimError::bad_request(
            "invalidFilter",
            format!("unsupported filter operator {op:?}: only 'eq' is supported"),
        ));
    }
    let value = if value.eq_ignore_ascii_case("true") {
        FilterValue::Bool(true)
    } else if value.eq_ignore_ascii_case("false") {
        FilterValue::Bool(false)
    } else if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        FilterValue::Str(value[1..value.len() - 1].to_owned())
    } else {
        return Err(invalid());
    };
    Ok((attr.to_ascii_lowercase(), value))
}

/// A translated filter clause: a SQL fragment plus the string bind it needs
/// (string-valued clauses carry the bind; boolean ones are bind-free).
struct SqlCondition {
    fragment: String,
    bind: Option<String>,
}

fn now() -> String {
    Dialect::now_rfc3339()
}

/// Writes a semantic org audit event under the provisioning principal.
async fn record_scim_event(
    state: &AppState,
    org_id: &str,
    actor: &str,
    event_type: &str,
    target_type: &str,
    target_id: &str,
    payload: Option<serde_json::Value>,
) -> Result<(), ScimError> {
    state
        .db
        .query(
            "INSERT INTO org_events (id, org_id, actor_account_id, event_type, target_type, target_id, payload) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(org_id)
        .bind(actor)
        .bind(event_type)
        .bind(target_type)
        .bind(target_id)
        .bind(payload.map(|p| p.to_string()))
        .execute(state.db.pool())
        .await
        .map_err(ScimError::internal)?;
    Ok(())
}

/// The org a SCIM token resolves to must be an active tenant: a suspended org
/// (ADMIN-001 tenant freeze) fails closed on the whole provisioning surface
/// with 403, and a vanished org (impossible via the FK, but checked) is a 404.
async fn ensure_org_active(state: &AppState, org_id: &str) -> Result<(), ScimError> {
    let status: Option<String> = state
        .db
        .query_scalar("SELECT status FROM organizations WHERE id = ?")
        .bind(org_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ScimError::internal)?;
    match status.as_deref() {
        Some("active") => Ok(()),
        Some("suspended") => Err(ScimError::forbidden("organization is suspended")),
        _ => Err(ScimError::absent("organization not found")),
    }
}

/// One membership row as the SCIM surface sees it.
struct MemberRow {
    role: String,
    status: String,
}

async fn membership_of(
    state: &AppState,
    org_id: &str,
    account_id: &str,
) -> Result<Option<MemberRow>, ScimError> {
    let row = state
        .db
        .query("SELECT role, status FROM org_members WHERE org_id = ? AND account_id = ?")
        .bind(org_id)
        .bind(account_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ScimError::internal)?;
    Ok(row.map(|row| MemberRow {
        role: row.get("role"),
        status: row.get("status"),
    }))
}

/// Revokes a membership through the same effects as the org removal path
/// (ORG-002, DR-2): the envelope is destroyed, the epoch rotates, and the
/// `member_revoked` + `key_rotated` events are written. The account row (and
/// the user's personal vault) always survives. The last confirmed owner of an
/// org cannot be revoked (409).
async fn revoke_membership(
    state: &AppState,
    org_id: &str,
    account_id: &str,
    actor: &str,
) -> Result<(), ScimError> {
    let target = membership_of(state, org_id, account_id)
        .await?
        .ok_or_else(|| ScimError::absent("user not found"))?;
    if target.status == "revoked" {
        return Err(ScimError::absent("user not found"));
    }
    if target.role == "owner" {
        let owners: i64 = state
            .db
            .query_scalar(
                "SELECT COUNT(*) FROM org_members \
                 WHERE org_id = ? AND role = 'owner' AND status = 'confirmed'",
            )
            .bind(org_id)
            .fetch_one(state.db.pool())
            .await
            .map_err(ScimError::internal)?;
        if owners <= 1 {
            return Err(ScimError::conflict("the last owner cannot be revoked"));
        }
    }
    let now = now();
    state
        .db
        .query(
            "UPDATE org_members SET status = 'revoked', revoked_at = ?, key_envelope = NULL, \
             epoch = 0, updated_at = ? WHERE org_id = ? AND account_id = ?",
        )
        .bind(&now)
        .bind(&now)
        .bind(org_id)
        .bind(account_id)
        .execute(state.db.pool())
        .await
        .map_err(ScimError::internal)?;
    // DR-2 forward secrecy: removal rotates the org_key epoch.
    state
        .db
        .query("UPDATE organizations SET key_epoch = key_epoch + 1, updated_at = ? WHERE id = ?")
        .bind(&now)
        .bind(org_id)
        .execute(state.db.pool())
        .await
        .map_err(ScimError::internal)?;
    let epoch: i64 = state
        .db
        .query_scalar("SELECT key_epoch FROM organizations WHERE id = ?")
        .bind(org_id)
        .fetch_one(state.db.pool())
        .await
        .map_err(ScimError::internal)?;
    record_scim_event(
        state,
        org_id,
        actor,
        "member_revoked",
        "member",
        account_id,
        None,
    )
    .await?;
    state.hub.publish_org_member_changed(
        org_id,
        Some(account_id),
        "member_revoked",
        Some(&target.role),
        "revoked",
        None,
    );
    record_scim_event(
        state,
        org_id,
        actor,
        "key_rotated",
        "organization",
        org_id,
        Some(json!({ "epoch": epoch, "reason": "member_revoked" })),
    )
    .await?;
    Ok(())
}

/// Re-invites a revoked member (SCIM re-provisioning): the row returns to
/// `invited` and must go through the two-step zero-knowledge enrollment again
/// (fresh envelope at the current epoch). A live membership is untouched.
async fn reinvite_membership(
    state: &AppState,
    org_id: &str,
    account_id: &str,
    actor: &str,
) -> Result<(), ScimError> {
    let Some(target) = membership_of(state, org_id, account_id).await? else {
        return Err(ScimError::absent("user not found"));
    };
    if target.status != "revoked" {
        return Ok(());
    }
    let now = now();
    state
        .db
        .query(
            "UPDATE org_members SET status = 'invited', revoked_at = NULL, key_envelope = NULL, \
             epoch = 0, invited_at = ?, updated_at = ? WHERE org_id = ? AND account_id = ?",
        )
        .bind(&now)
        .bind(&now)
        .bind(org_id)
        .bind(account_id)
        .execute(state.db.pool())
        .await
        .map_err(ScimError::internal)?;
    record_scim_event(
        state,
        org_id,
        actor,
        "member_invited",
        "member",
        account_id,
        Some(json!({ "via": "scim" })),
    )
    .await?;
    state.hub.publish_org_member_changed(
        org_id,
        Some(account_id),
        "member_invited",
        Some(&target.role),
        "invited",
        None,
    );
    Ok(())
}
