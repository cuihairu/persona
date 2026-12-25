//! ADMIN-001: the instance enterprise management API (`/api/v1/admin/*`,
//! MULTI_TENANT_ORG_DESIGN DR-4).
//!
//! Dual-rail authentication ([`crate::auth::require_admin_bearer`]):
//! 1. `PERSONA_ADMIN_TOKEN` (initialization / break-glass): high-risk operations
//!    re-present the token in `X-Admin-Reauth`.
//! 2. OIDC / Passkey Super-Admin SSO (active account with `is_super_admin = 1` or
//!    `PERSONA_ADMIN_ACCOUNTS`): session tokens (Passkey/SRP `auth_method`) and
//!    Persona OIDC access tokens. High-risk operations require step-up:
//!    re-presenting the session credential in `X-Admin-Reauth` plus a fresh
//!    (<=5 min) Passkey session.
//!
//! Every read and mutation lands in `audit_events` with `resource_type =
//! 'admin'` and the acting principal (`"admin"` or the Super-Admin account id).

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::{Extension, Json};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sqlx::Row;

use super::{decode_cursor, encode_cursor, ApiError, ErrorItem};
use crate::auth::{check_admin_reauth, AdminSessionAuth};
use crate::db::repo::{EventsRepository, NewAuditEvent};
use crate::state::AppState;

pub(crate) mod compliance;
pub(crate) mod governance;

pub use compliance::{
    compliance_matrix as admin_compliance_matrix, decommission_org as admin_decommission_org,
    diagnostics as admin_diagnostics, org_events_export as admin_org_events_export,
    org_events_search as admin_org_events_search,
};
pub use governance::{
    get_policies as admin_get_policies, grant_super_admin as admin_grant_super_admin,
    list_super_admins as admin_list_super_admins, list_user_devices as admin_list_user_devices,
    login_watch as admin_login_watch, revoke_super_admin as admin_revoke_super_admin,
    revoke_user_device as admin_revoke_user_device, update_policy as admin_update_policy,
};

#[cfg(test)]
mod tests;

const AUDIT_PAGE_SIZE: i64 = 100;
const AUDIT_EXPORT_LIMIT: i64 = 10_000;
const LIST_PAGE_SIZE: i64 = 200;

// ---------- admin audit ----------

/// Every admin-surface action is audited (zero-knowledge: metadata carries
/// ids and coarse facts only, never secrets or key material). `actor` is
/// `"admin"` for the emergency token rail or the Super-Admin's account id.
pub(crate) async fn audit_as(
    state: &AppState,
    actor: &str,
    action: &str,
    resource_id: Option<&str>,
    metadata: serde_json::Value,
) {
    let event = NewAuditEvent {
        client_event_id: None,
        user_id: Some(actor.to_string()),
        identity_id: None,
        credential_id: None,
        session_id: None,
        action: action.to_string(),
        resource_type: "admin".to_string(),
        resource_id: resource_id.map(str::to_owned),
        ip_address: None,
        user_agent: None,
        success: true,
        error_message: None,
        metadata: metadata.to_string(),
        client_timestamp: Utc::now().to_rfc3339(),
    };
    if let Err(error) = EventsRepository::insert_batch(&state.db, vec![event], Utc::now()).await {
        tracing::warn!(%error, "admin audit write failed");
    }
}

// ---------- overview ----------

#[derive(Debug, Serialize)]
pub struct OverviewResponse {
    pub accounts_total: i64,
    pub accounts_locked: i64,
    pub orgs_total: i64,
    pub orgs_suspended: i64,
    pub org_members_total: i64,
    pub sync_oplog_rows: i64,
    pub backups_total: i64,
    pub backup_bytes: i64,
    pub org_attachments_total: i64,
    pub org_attachment_bytes: i64,
    pub audit_events_total: i64,
    pub uptime_seconds: i64,
}

/// GET /api/v1/admin/overview — instance health & usage at a glance.
pub async fn overview(
    State(state): State<AppState>,
    Extension(admin_auth): Extension<AdminSessionAuth>,
) -> Result<Json<OverviewResponse>, ApiError> {
    async fn count(db: &crate::db::ServerDb, sql: &str) -> Result<i64, ApiError> {
        db.query_scalar(sql)
            .fetch_one(db.pool())
            .await
            .map_err(ApiError::internal)
    }
    let db = &state.db;
    let response = OverviewResponse {
        accounts_total: count(db, "SELECT CAST(COUNT(*) AS BIGINT) FROM accounts").await?,
        accounts_locked: count(
            db,
            "SELECT CAST(COUNT(*) AS BIGINT) FROM accounts WHERE status = 'locked'",
        )
        .await?,
        orgs_total: count(db, "SELECT CAST(COUNT(*) AS BIGINT) FROM organizations").await?,
        orgs_suspended: count(
            db,
            "SELECT CAST(COUNT(*) AS BIGINT) FROM organizations WHERE status = 'suspended'",
        )
        .await?,
        org_members_total: count(
            db,
            "SELECT CAST(COUNT(*) AS BIGINT) FROM org_members WHERE status != 'revoked'",
        )
        .await?,
        sync_oplog_rows: count(db, "SELECT CAST(COUNT(*) AS BIGINT) FROM sync_oplog").await?,
        backups_total: count(db, "SELECT CAST(COUNT(*) AS BIGINT) FROM backups").await?,
        backup_bytes: count(
            db,
            "SELECT CAST(COALESCE(SUM(size_bytes), 0) AS BIGINT) FROM backups",
        )
        .await?,
        org_attachments_total: count(db, "SELECT CAST(COUNT(*) AS BIGINT) FROM org_attachments")
            .await?,
        org_attachment_bytes: count(
            db,
            "SELECT CAST(COALESCE(SUM(size_bytes), 0) AS BIGINT) FROM org_attachments",
        )
        .await?,
        audit_events_total: count(db, "SELECT CAST(COUNT(*) AS BIGINT) FROM audit_events").await?,
        uptime_seconds: state.started_at.elapsed().as_secs() as i64,
    };
    audit_as(
        &state,
        &admin_auth.actor,
        "admin.overview",
        None,
        serde_json::json!({}),
    )
    .await;
    Ok(Json(response))
}

// ---------- org governance ----------

#[derive(Debug, Serialize)]
pub struct AdminOrgResponse {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub status: String,
    pub seats_limit: i64,
    pub collections_limit: i64,
    pub storage_quota_bytes: i64,
    pub key_epoch: i64,
    pub members_live: i64,
    pub collections_live: i64,
    pub attachment_bytes: i64,
    pub created_at: String,
}

/// GET /api/v1/admin/orgs — every org with usage stats (seats, collections,
/// storage bytes) and `key_epoch` rotation state.
pub async fn list_orgs(
    State(state): State<AppState>,
    Extension(admin_auth): Extension<AdminSessionAuth>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rows = state
        .db
        .query(
            "SELECT o.id, o.name, o.kind, o.status, o.created_at, \
             CAST(o.seats_limit AS BIGINT) AS seats_limit, \
             CAST(o.collections_limit AS BIGINT) AS collections_limit, \
             CAST(o.storage_quota_bytes AS BIGINT) AS storage_quota_bytes, \
             CAST(o.key_epoch AS BIGINT) AS key_epoch, \
             CAST((SELECT COUNT(*) FROM org_members m WHERE m.org_id = o.id AND m.status != 'revoked') AS BIGINT) AS members_live, \
             CAST((SELECT COUNT(*) FROM collections c WHERE c.org_id = o.id) AS BIGINT) AS collections_live, \
             CAST((SELECT COALESCE(SUM(a.size_bytes), 0) FROM org_attachments a WHERE a.org_id = o.id) AS BIGINT) AS attachment_bytes \
             FROM organizations o ORDER BY o.created_at DESC LIMIT ?",
        )
        .bind(LIST_PAGE_SIZE)
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let orgs: Vec<AdminOrgResponse> = rows
        .iter()
        .map(|row| AdminOrgResponse {
            id: row.get("id"),
            name: row.get("name"),
            kind: row.get("kind"),
            status: row.get("status"),
            seats_limit: row.get("seats_limit"),
            collections_limit: row.get("collections_limit"),
            storage_quota_bytes: row.get("storage_quota_bytes"),
            key_epoch: row.get("key_epoch"),
            members_live: row.get("members_live"),
            collections_live: row.get("collections_live"),
            attachment_bytes: row.get("attachment_bytes"),
            created_at: row.get("created_at"),
        })
        .collect();
    audit_as(
        &state,
        &admin_auth.actor,
        "admin.orgs.list",
        None,
        serde_json::json!({}),
    )
    .await;
    Ok(Json(serde_json::json!({ "orgs": orgs })))
}

#[derive(Debug, Deserialize)]
pub struct UpdateQuotaRequest {
    #[serde(default)]
    pub seats_limit: Option<i64>,
    #[serde(default)]
    pub collections_limit: Option<i64>,
    #[serde(default)]
    pub storage_quota_bytes: Option<i64>,
}

/// PATCH /api/v1/admin/orgs/{org_id}/quota — adjust tenant quotas.
pub async fn update_org_quota(
    State(state): State<AppState>,
    Extension(admin_auth): Extension<AdminSessionAuth>,
    Path(org_id): Path<String>,
    Json(req): Json<UpdateQuotaRequest>,
) -> Result<StatusCode, ApiError> {
    for (field, value) in [
        ("seats_limit", req.seats_limit),
        ("collections_limit", req.collections_limit),
        ("storage_quota_bytes", req.storage_quota_bytes),
    ] {
        if let Some(v) = value {
            if v < 0 {
                return Err(ApiError::validation(
                    "invalid quota",
                    vec![ErrorItem::batch(field, "must be >= 0 (0 = unlimited)")],
                ));
            }
        }
    }
    let changed = state
        .db
        .query(
            "UPDATE organizations SET \
             seats_limit = COALESCE(?, seats_limit), \
             collections_limit = COALESCE(?, collections_limit), \
             storage_quota_bytes = COALESCE(?, storage_quota_bytes), \
             updated_at = ? WHERE id = ?",
        )
        .bind(req.seats_limit)
        .bind(req.collections_limit)
        .bind(req.storage_quota_bytes)
        .bind(crate::db::dialect::Dialect::now_rfc3339())
        .bind(&org_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    if changed.rows_affected() == 0 {
        return Err(ApiError::absent("organization not found"));
    }
    audit_as(
        &state,
        &admin_auth.actor,
        "admin.orgs.quota",
        Some(&org_id),
        serde_json::json!({
            "seats_limit": req.seats_limit,
            "collections_limit": req.collections_limit,
            "storage_quota_bytes": req.storage_quota_bytes,
        }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// POST /api/v1/admin/orgs/{org_id}/suspend | /unsuspend — freeze or revive
/// a tenant (high-risk: X-Admin-Reauth required). A suspended org's member
/// API surface fails closed with 403.
pub async fn set_org_status(
    State(state): State<AppState>,
    Extension(admin_auth): Extension<AdminSessionAuth>,
    Path((org_id, action)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    check_admin_reauth(&state, &headers, Some(&admin_auth))?;
    let status = match action.as_str() {
        "suspend" => "suspended",
        "unsuspend" => "active",
        _ => return Err(ApiError::absent("unknown action")),
    };
    let changed = state
        .db
        .query("UPDATE organizations SET status = ?, updated_at = ? WHERE id = ?")
        .bind(status)
        .bind(crate::db::dialect::Dialect::now_rfc3339())
        .bind(&org_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    if changed.rows_affected() == 0 {
        return Err(ApiError::absent("organization not found"));
    }
    audit_as(
        &state,
        &admin_auth.actor,
        &format!("admin.orgs.{action}"),
        Some(&org_id),
        serde_json::json!({}),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- user governance ----------

#[derive(Debug, Deserialize)]
pub struct UsersQuery {
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
}

/// GET /api/v1/admin/users — search accounts (username substring, status).
pub async fn list_users(
    State(state): State<AppState>,
    Extension(admin_auth): Extension<AdminSessionAuth>,
    Query(query): Query<UsersQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if let Some(status) = &query.status {
        if !["active", "locked", "pending_recovery"].contains(&status.as_str()) {
            return Err(ApiError::validation(
                "invalid status",
                vec![ErrorItem::batch("status", "active/locked/pending_recovery")],
            ));
        }
    }
    let rows = match (&query.username, &query.status) {
        (Some(u), Some(s)) => state.db.query(
            "SELECT id, username, display_name, status, created_at, last_login_at, CAST(is_super_admin AS BIGINT) AS is_super_admin FROM accounts \
             WHERE username LIKE ? ESCAPE '\\' AND status = ? ORDER BY created_at DESC LIMIT ?",
        )
        .bind(like_pattern(u))
        .bind(s)
        .bind(LIST_PAGE_SIZE)
        .fetch_all(state.db.pool())
        .await,
        (Some(u), None) => state.db.query(
            "SELECT id, username, display_name, status, created_at, last_login_at, CAST(is_super_admin AS BIGINT) AS is_super_admin FROM accounts \
             WHERE username LIKE ? ESCAPE '\\' ORDER BY created_at DESC LIMIT ?",
        )
        .bind(like_pattern(u))
        .bind(LIST_PAGE_SIZE)
        .fetch_all(state.db.pool())
        .await,
        (None, Some(s)) => state.db.query(
            "SELECT id, username, display_name, status, created_at, last_login_at, CAST(is_super_admin AS BIGINT) AS is_super_admin FROM accounts \
             WHERE status = ? ORDER BY created_at DESC LIMIT ?",
        )
        .bind(s)
        .bind(LIST_PAGE_SIZE)
        .fetch_all(state.db.pool())
        .await,
        (None, None) => state.db.query(
            "SELECT id, username, display_name, status, created_at, last_login_at, CAST(is_super_admin AS BIGINT) AS is_super_admin FROM accounts \
             ORDER BY created_at DESC LIMIT ?",
        )
        .bind(LIST_PAGE_SIZE)
        .fetch_all(state.db.pool())
        .await,
    }
    .map_err(ApiError::internal)?;
    let users: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            serde_json::json!({
                "id": row.get::<String, _>("id"),
                "username": row.get::<String, _>("username"),
                "display_name": row.get::<Option<String>, _>("display_name"),
                "status": row.get::<String, _>("status"),
                "created_at": row.get::<String, _>("created_at"),
                "last_login_at": row.get::<Option<String>, _>("last_login_at"),
                "is_super_admin": row.get::<i64, _>("is_super_admin") != 0,
            })
        })
        .collect();
    audit_as(
        &state,
        &admin_auth.actor,
        "admin.users.list",
        None,
        serde_json::json!({ "filter": query.username.is_some() || query.status.is_some() }),
    )
    .await;
    Ok(Json(serde_json::json!({ "users": users })))
}

/// Escape LIKE wildcards so the filter is a literal substring match.
fn like_pattern(raw: &str) -> String {
    let escaped = raw
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{escaped}%")
}

/// POST /api/v1/admin/users/{account_id}/lock | /unlock — freeze or revive an
/// account (high-risk: X-Admin-Reauth required).
pub async fn set_user_status(
    State(state): State<AppState>,
    Extension(admin_auth): Extension<AdminSessionAuth>,
    Path((account_id, action)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    check_admin_reauth(&state, &headers, Some(&admin_auth))?;
    let status = match action.as_str() {
        "lock" => "locked",
        "unlock" => "active",
        _ => return Err(ApiError::absent("unknown action")),
    };
    let changed = state
        .db
        .query("UPDATE accounts SET status = ?, updated_at = ? WHERE id = ?")
        .bind(status)
        .bind(crate::db::dialect::Dialect::now_rfc3339())
        .bind(&account_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    if changed.rows_affected() == 0 {
        return Err(ApiError::absent("account not found"));
    }
    audit_as(
        &state,
        &admin_auth.actor,
        &format!("admin.users.{action}"),
        Some(&account_id),
        serde_json::json!({}),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /api/v1/admin/users/{account_id}/sessions — revoke every live
/// session of the account (high-risk: X-Admin-Reauth required).
pub async fn revoke_user_sessions(
    State(state): State<AppState>,
    Extension(admin_auth): Extension<AdminSessionAuth>,
    Path(account_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    check_admin_reauth(&state, &headers, Some(&admin_auth))?;
    let deleted = state
        .db
        .query("DELETE FROM account_sessions WHERE account_id = ?")
        .bind(&account_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    // DR-9: an administrative revocation is exactly the case where waiting for
    // the next request to fail is unacceptable — every connected device of the
    // account locks and drops its session immediately. Metadata only, and
    // fire-and-forget, so a dead hub never blocks the revocation itself.
    if deleted.rows_affected() > 0 {
        state.hub.publish_session_revoked(&account_id);
    }
    audit_as(
        &state,
        &admin_auth.actor,
        "admin.users.sessions_revoked",
        Some(&account_id),
        serde_json::json!({ "count": deleted.rows_affected() }),
    )
    .await;
    Ok(Json(
        serde_json::json!({ "revoked": deleted.rows_affected() }),
    ))
}

// ---------- audit search & export ----------

#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub resource_type: Option<String>,
    #[serde(default)]
    pub cursor: Option<String>,
    /// Export format (`csv` default, `json`, `siem`); ignored by JSON search.
    #[serde(default)]
    pub format: Option<String>,
}

/// `success` is BOOLEAN on PG and an integer on SQLite/MySQL — read both.
fn any_success(row: &sqlx::any::AnyRow) -> bool {
    match row.try_get::<bool, _>("success") {
        Ok(v) => v,
        Err(_) => row.get::<i64, _>("success") != 0,
    }
}

fn audit_row_json(row: &sqlx::any::AnyRow) -> serde_json::Value {
    serde_json::json!({
        "id": row.get::<String, _>("id"),
        "action": row.get::<String, _>("action"),
        "resource_type": row.get::<String, _>("resource_type"),
        "resource_id": row.get::<Option<String>, _>("resource_id"),
        "user_id": row.get::<Option<String>, _>("user_id"),
        "success": any_success(row),
        "error_message": row.get::<Option<String>, _>("error_message"),
        "metadata": row.get::<String, _>("metadata"),
        "client_timestamp": row.get::<String, _>("client_timestamp"),
        "received_at": row.get::<String, _>("received_at"),
    })
}

async fn query_audit_page(
    state: &AppState,
    query: &AuditQuery,
    limit: i64,
) -> Result<Vec<sqlx::any::AnyRow>, ApiError> {
    let cursor = query.cursor.as_deref().map(decode_cursor).transpose()?;
    let mut sql = String::from("SELECT * FROM audit_events WHERE 1=1");
    if query.action.is_some() {
        sql.push_str(" AND action = ?");
    }
    if query.user_id.is_some() {
        sql.push_str(" AND user_id = ?");
    }
    if query.resource_type.is_some() {
        sql.push_str(" AND resource_type = ?");
    }
    if cursor.is_some() {
        sql.push_str(" AND (received_at_ms < ? OR (received_at_ms = ? AND id < ?))");
    }
    sql.push_str(" ORDER BY received_at_ms DESC, id DESC LIMIT ?");
    let mut q = state.db.query(&sql);
    if let Some(action) = &query.action {
        q = q.bind(action);
    }
    if let Some(user_id) = &query.user_id {
        q = q.bind(user_id);
    }
    if let Some(resource_type) = &query.resource_type {
        q = q.bind(resource_type);
    }
    if let Some((ms, id)) = cursor {
        q = q.bind(ms).bind(ms).bind(id);
    }
    q.bind(limit)
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)
}

/// GET /api/v1/admin/audit — search the audit stream (newest first, cursor
/// paginated).
pub async fn audit_search(
    State(state): State<AppState>,
    Extension(admin_auth): Extension<AdminSessionAuth>,
    Query(query): Query<AuditQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rows = query_audit_page(&state, &query, AUDIT_PAGE_SIZE + 1).await?;
    let has_more = rows.len() as i64 > AUDIT_PAGE_SIZE;
    let rows = &rows[..rows.len().min(AUDIT_PAGE_SIZE as usize)];
    let events: Vec<serde_json::Value> = rows.iter().map(audit_row_json).collect();
    let next_cursor = if has_more {
        rows.last().map(|row| {
            encode_cursor(
                row.get::<i64, _>("received_at_ms"),
                &row.get::<String, _>("id"),
            )
        })
    } else {
        None
    };
    audit_as(
        &state,
        &admin_auth.actor,
        "admin.audit.search",
        None,
        serde_json::json!({}),
    )
    .await;
    Ok(Json(serde_json::json!({
        "events": events,
        "next_cursor": next_cursor,
    })))
}

/// GET /api/v1/admin/audit/export — export audit stream in `csv` (default,
/// RFC 4180, unchanged legacy columns), `json` (array), or `siem` (NDJSON for
/// Splunk/Elastic/Sentinel ingestion). Same filters, up to 10k rows newest-first.
pub async fn audit_export(
    State(state): State<AppState>,
    Extension(admin_auth): Extension<AdminSessionAuth>,
    Query(query): Query<AuditQuery>,
) -> Result<Response, ApiError> {
    let format = compliance::parse_export_format(query.format.as_deref())?;
    let rows = query_audit_page(&state, &query, AUDIT_EXPORT_LIMIT).await?;
    let values: Vec<serde_json::Value> = rows.iter().map(audit_row_json).collect();
    audit_as(
        &state,
        &admin_auth.actor,
        "admin.audit.export",
        None,
        serde_json::json!({ "rows": values.len(), "format": format }),
    )
    .await;
    compliance::format_export(
        &values,
        format,
        &[
            "id",
            "received_at",
            "action",
            "resource_type",
            "resource_id",
            "user_id",
            "success",
            "error_message",
            "client_timestamp",
        ],
        compliance::audit_to_siem,
        "persona-audit-export",
    )
}
