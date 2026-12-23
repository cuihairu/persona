//! ADMIN-003 / ADMIN-005 backend support: tenant decommissioning, cross-org
//! `org_events` search & export, security policy compliance matrix, and
//! retention / notification-channel diagnostics (`/api/v1/admin/*`).
//!
//! Every route sits under the `/admin` nest behind `require_admin_bearer` and
//! records `audit_events` with the acting principal (`AdminSessionAuth.actor`).
//! Zero-knowledge / secret hygiene: responses and audit metadata never include
//! invite codes, Herald API keys, SMTP passwords, or key envelopes.

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::{BTreeMap, HashMap};

use super::governance::{load_admin_policies, AdminPolicySet};
use super::{audit_as, ApiError, ErrorItem};
use crate::auth::{check_admin_reauth, AdminSessionAuth};
use crate::db::DbEngine;
use crate::login_watch::Tier;
use crate::state::AppState;

const ORG_EVENTS_PAGE_SIZE: i64 = 100;
const EXPORT_LIMIT: i64 = 10_000;
const MATRIX_MAX_ORGS: i64 = 1_000;

/// The five organization policy keys defined in `api/orgs/policies.rs`.
pub(crate) const ORG_POLICY_KEYS: [&str; 5] = [
    "require_passkey_or_2fa",
    "disable_personal_export",
    "min_password_strength",
    "session_timeout_mins",
    "allow_org_password_reset",
];

// ---------- org decommission (ADMIN-003 注销) ----------

#[derive(Debug, Deserialize)]
pub struct DecommissionOrgRequest {
    /// Operator must type the organization's exact name to confirm the purge.
    pub confirm_name: String,
}

/// POST /api/v1/admin/orgs/{org_id}/decommission — permanently decommission an
/// organization (high-risk: `X-Admin-Reauth` + exact-name confirmation).
///
/// Unlike suspension (reversible freeze), decommissioning:
/// - purges org tables (`organizations`, `org_members`, `collections`,
///   `collection_access`, `org_groups`, `org_group_members`, `org_policies`,
///   `org_attachments`, `org_events`) inside one DB transaction;
/// - purges the org vault's sync ciphertext rows (`vault_type = 'org'`) and
///   org-scoped `backups` rows;
/// - removes on-disk org attachment blobs and org backup `.persenc` files;
/// - writes a durable summary record into the instance `audit_events` stream
///   so compliance history survives tenant removal.
pub async fn decommission_org(
    State(state): State<AppState>,
    Extension(admin): Extension<AdminSessionAuth>,
    Path(org_id): Path<String>,
    headers: axum::http::HeaderMap,
    Json(req): Json<DecommissionOrgRequest>,
) -> Result<Response, ApiError> {
    check_admin_reauth(&state, &headers, Some(&admin))?;

    let org_row = state
        .db
        .query("SELECT name, kind, status FROM organizations WHERE id = ?")
        .bind(&org_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::absent("organization not found"))?;
    let name: String = org_row.get("name");
    let kind: String = org_row.get("kind");
    let previous_status: String = org_row.get("status");
    if req.confirm_name != name {
        return Err(ApiError::validation(
            "organization name confirmation does not match",
            vec![ErrorItem::batch(
                "confirm_name",
                "must match the organization's exact name",
            )],
        ));
    }

    let db = &state.db;
    let members: i64 = db
        .query_scalar("SELECT CAST(COUNT(*) AS BIGINT) FROM org_members WHERE org_id = ?")
        .bind(&org_id)
        .fetch_one(db.pool())
        .await
        .map_err(ApiError::internal)?;
    let collections: i64 = db
        .query_scalar("SELECT CAST(COUNT(*) AS BIGINT) FROM collections WHERE org_id = ?")
        .bind(&org_id)
        .fetch_one(db.pool())
        .await
        .map_err(ApiError::internal)?;
    let attachment_bytes: i64 = db
        .query_scalar(
            "SELECT CAST(COALESCE(SUM(size_bytes), 0) AS BIGINT) FROM org_attachments WHERE org_id = ?",
        )
        .bind(&org_id)
        .fetch_one(db.pool())
        .await
        .map_err(ApiError::internal)?;

    let backup_paths: Vec<String> = db
        .query_scalar("SELECT content_path FROM backups WHERE vault_type = 'org' AND vault_id = ?")
        .bind(&org_id)
        .fetch_all(db.pool())
        .await
        .map_err(ApiError::internal)?;

    // Portable FK-safe child-to-parent purge in one transaction. Explicit child
    // deletes avoid relying on ON DELETE CASCADE (which SQLite runs with FK off).
    let mut tx = db.begin().await.map_err(ApiError::internal)?;
    let scoped_deletes: [&str; 14] = [
        "DELETE FROM collection_access WHERE collection_id IN (SELECT id FROM collections WHERE org_id = ?)",
        "DELETE FROM org_group_members WHERE group_id IN (SELECT id FROM org_groups WHERE org_id = ?)",
        "DELETE FROM collections WHERE org_id = ?",
        "DELETE FROM org_groups WHERE org_id = ?",
        "DELETE FROM org_policies WHERE org_id = ?",
        "DELETE FROM org_attachments WHERE org_id = ?",
        "DELETE FROM org_members WHERE org_id = ?",
        "DELETE FROM org_events WHERE org_id = ?",
        "DELETE FROM sync_devices WHERE vault_type = 'org' AND vault_id = ?",
        "DELETE FROM sync_group_keys WHERE vault_type = 'org' AND vault_id = ?",
        "DELETE FROM sync_oplog WHERE vault_type = 'org' AND vault_id = ?",
        "DELETE FROM sync_snapshots WHERE vault_type = 'org' AND vault_id = ?",
        "DELETE FROM sync_group_epoch WHERE vault_type = 'org' AND vault_id = ?",
        "DELETE FROM organizations WHERE id = ?",
    ];
    for sql in scoped_deletes {
        db.query(sql)
            .bind(&org_id)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::internal)?;
    }
    db.query("DELETE FROM backups WHERE vault_type = 'org' AND vault_id = ?")
        .bind(&org_id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
    tx.commit().await.map_err(ApiError::internal)?;

    // Reclaim on-disk ciphertext files after the metadata commit.
    let org_attachment_dir = state.backup_dir.join("org-attachments").join(&org_id);
    if let Err(error) = tokio::fs::remove_dir_all(&org_attachment_dir).await {
        if error.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(%error, org_id = %org_id, "org attachment directory cleanup failed");
        }
    }
    for content_path in &backup_paths {
        // Path safety: backups store bare "{id}.persenc" filenames only.
        if is_bare_filename(content_path) {
            if let Err(error) = tokio::fs::remove_file(state.backup_dir.join(content_path)).await {
                if error.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(%error, file = %content_path, "org backup file cleanup failed");
                }
            }
        }
    }

    let summary = json!({
        "name": name,
        "kind": kind,
        "previous_status": previous_status,
        "members": members,
        "collections": collections,
        "attachment_bytes": attachment_bytes,
        "backups_purged": backup_paths.len(),
    });
    audit_as(
        &state,
        &admin.actor,
        "admin.orgs.decommission",
        Some(&org_id),
        summary.clone(),
    )
    .await;

    Ok((
        StatusCode::OK,
        Json(json!({
            "decommissioned": org_id,
            "purged": summary,
        })),
    )
        .into_response())
}

fn is_bare_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

// ---------- export helpers (CSV / JSON / SIEM NDJSON) ----------

pub(crate) fn parse_export_format(raw: Option<&str>) -> Result<&'static str, ApiError> {
    match raw.unwrap_or("csv") {
        "csv" => Ok("csv"),
        "json" => Ok("json"),
        "siem" => Ok("siem"),
        _ => Err(ApiError::validation(
            "invalid export format",
            vec![ErrorItem::batch("format", "must be csv, json, or siem")],
        )),
    }
}

fn csv_field(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

fn opt_str(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn build_download_response(
    body: String,
    content_type: &'static str,
    filename: &str,
) -> Result<Response, ApiError> {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{filename}\""),
        )
        .body(axum::body::Body::from(body))
        .map_err(ApiError::internal)
}

fn header_value_static(value: &'static str) -> HeaderValue {
    HeaderValue::from_static(value)
}

/// Formats rows into CSV (RFC 4180), pretty JSON array, or SIEM NDJSON.
pub(crate) fn format_export(
    rows: &[Value],
    format: &str,
    csv_columns: &[&str],
    siem_mapper: fn(&Value) -> Value,
    filename_stem: &str,
) -> Result<Response, ApiError> {
    match format {
        "csv" => {
            let mut csv = csv_columns.join(",");
            csv.push('\n');
            for row in rows {
                let mut line: Vec<String> = Vec::with_capacity(csv_columns.len());
                for col in csv_columns {
                    let cell = match row.get(*col) {
                        Some(Value::Null) | None => csv_field(""),
                        Some(Value::Bool(b)) => {
                            if *b {
                                "1".to_string()
                            } else {
                                "0".to_string()
                            }
                        }
                        Some(Value::Number(n)) => n.to_string(),
                        Some(Value::String(s)) => csv_field(s),
                        Some(other) => csv_field(&other.to_string()),
                    };
                    line.push(cell);
                }
                csv.push_str(&line.join(","));
                csv.push('\n');
            }
            build_download_response(
                csv,
                "text/csv; charset=utf-8",
                &format!("{filename_stem}.csv"),
            )
        }
        "json" => {
            let body = serde_json::to_string_pretty(rows).map_err(ApiError::internal)?;
            build_download_response(
                body,
                "application/json; charset=utf-8",
                &format!("{filename_stem}.json"),
            )
        }
        "siem" => {
            let mut ndjson = String::new();
            for row in rows {
                let line = serde_json::to_string(&siem_mapper(row)).map_err(ApiError::internal)?;
                ndjson.push_str(&line);
                ndjson.push('\n');
            }
            Ok((
                StatusCode::OK,
                [
                    (
                        header::CONTENT_TYPE,
                        header_value_static("application/x-ndjson; charset=utf-8"),
                    ),
                    (
                        header::CONTENT_DISPOSITION,
                        HeaderValue::from_str(&format!(
                            "attachment; filename=\"{filename_stem}.ndjson\""
                        ))
                        .map_err(ApiError::internal)?,
                    ),
                ],
                ndjson,
            )
                .into_response())
        }
        _ => Err(ApiError::validation(
            "invalid export format",
            vec![ErrorItem::batch("format", "must be csv, json, or siem")],
        )),
    }
}

fn parse_json_field(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_string()))
}

/// ECS-friendly flattened SIEM record for `audit_events` rows.
pub(crate) fn audit_to_siem(row: &Value) -> Value {
    let success = row.get("success").and_then(Value::as_bool).unwrap_or(false);
    let raw_meta = opt_str(row, "metadata");
    json!({
        "@timestamp": opt_str(row, "received_at"),
        "source": "audit_events",
        "event": { "action": opt_str(row, "action"), "outcome": if success { "success" } else { "failure" } },
        "user_id": row.get("user_id").cloned().unwrap_or(Value::Null),
        "resource_type": opt_str(row, "resource_type"),
        "resource_id": row.get("resource_id").cloned().unwrap_or(Value::Null),
        "success": success,
        "error_message": row.get("error_message").cloned().unwrap_or(Value::Null),
        "client_timestamp": opt_str(row, "client_timestamp"),
        "metadata": if raw_meta.is_empty() { Value::Null } else { parse_json_field(&raw_meta) },
    })
}

fn org_event_to_siem(row: &Value) -> Value {
    let raw_payload = opt_str(row, "payload");
    json!({
        "@timestamp": opt_str(row, "created_at"),
        "source": "org_events",
        "event": { "action": opt_str(row, "event_type"), "outcome": "unknown" },
        "org_id": opt_str(row, "org_id"),
        "actor_account_id": row.get("actor_account_id").cloned().unwrap_or(Value::Null),
        "target_type": row.get("target_type").cloned().unwrap_or(Value::Null),
        "target_id": row.get("target_id").cloned().unwrap_or(Value::Null),
        "payload": if raw_payload.is_empty() { Value::Null } else { parse_json_field(&raw_payload) },
    })
}

// ---------- org_events browser & export (ADMIN-005) ----------

#[derive(Debug, Deserialize, Clone)]
pub struct OrgEventsQuery {
    #[serde(default)]
    pub org_id: Option<String>,
    #[serde(default)]
    pub event_type: Option<String>,
    #[serde(default)]
    pub actor_account_id: Option<String>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
}

/// Opaque keyset cursor over `(created_at, id)` (raw TEXT pair — uses the exact
/// same string comparison as `ORDER BY created_at DESC, id DESC` on every engine).
fn encode_text_cursor(created_at: &str, id: &str) -> String {
    URL_SAFE_NO_PAD.encode(format!("{created_at}\n{id}"))
}

fn decode_text_cursor(raw: &str) -> Result<(String, String), ApiError> {
    let bytes = URL_SAFE_NO_PAD.decode(raw.as_bytes()).map_err(|_| {
        ApiError::validation(
            "invalid cursor",
            vec![ErrorItem::batch("cursor", "malformed cursor token")],
        )
    })?;
    let text = String::from_utf8(bytes).map_err(|_| {
        ApiError::validation(
            "invalid cursor",
            vec![ErrorItem::batch("cursor", "malformed cursor token")],
        )
    })?;
    let (ts, id) = text.split_once('\n').ok_or_else(|| {
        ApiError::validation(
            "invalid cursor",
            vec![ErrorItem::batch("cursor", "malformed cursor token")],
        )
    })?;
    if ts.is_empty() || id.is_empty() {
        return Err(ApiError::validation(
            "invalid cursor",
            vec![ErrorItem::batch("cursor", "malformed cursor token")],
        ));
    }
    Ok((ts.to_string(), id.to_string()))
}

fn org_event_row_json(row: &sqlx::any::AnyRow) -> Value {
    json!({
        "id": row.get::<String, _>("id"),
        "org_id": row.get::<String, _>("org_id"),
        "actor_account_id": row.get::<Option<String>, _>("actor_account_id"),
        "event_type": row.get::<String, _>("event_type"),
        "target_type": row.get::<Option<String>, _>("target_type"),
        "target_id": row.get::<Option<String>, _>("target_id"),
        "payload": row.get::<Option<String>, _>("payload"),
        "created_at": row.get::<String, _>("created_at"),
        "source": "org_events",
    })
}

async fn query_org_events(
    state: &AppState,
    query: &OrgEventsQuery,
    limit: i64,
) -> Result<Vec<sqlx::any::AnyRow>, ApiError> {
    let cursor = query
        .cursor
        .as_deref()
        .map(decode_text_cursor)
        .transpose()?;
    let mut sql = String::from("SELECT * FROM org_events WHERE 1=1");
    if query.org_id.is_some() {
        sql.push_str(" AND org_id = ?");
    }
    if query.event_type.is_some() {
        sql.push_str(" AND event_type = ?");
    }
    if query.actor_account_id.is_some() {
        sql.push_str(" AND actor_account_id = ?");
    }
    if cursor.is_some() {
        sql.push_str(" AND (created_at < ? OR (created_at = ? AND id < ?))");
    }
    sql.push_str(" ORDER BY created_at DESC, id DESC LIMIT ?");

    let mut q = state.db.query(&sql);
    if let Some(org_id) = &query.org_id {
        q = q.bind(org_id);
    }
    if let Some(event_type) = &query.event_type {
        q = q.bind(event_type);
    }
    if let Some(actor) = &query.actor_account_id {
        q = q.bind(actor);
    }
    if let Some((ts, id)) = cursor {
        q = q.bind(&ts).bind(&ts).bind(&id);
    }
    q.bind(limit)
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)
}

/// GET /api/v1/admin/org-events — instance-wide or per-org `org_events` stream
/// (filter by `org_id`, `event_type`, `actor_account_id`; cursor paginated).
pub async fn org_events_search(
    State(state): State<AppState>,
    Extension(admin): Extension<AdminSessionAuth>,
    Query(query): Query<OrgEventsQuery>,
) -> Result<Json<Value>, ApiError> {
    let rows = query_org_events(&state, &query, ORG_EVENTS_PAGE_SIZE + 1).await?;
    let has_more = rows.len() as i64 > ORG_EVENTS_PAGE_SIZE;
    let page = &rows[..rows.len().min(ORG_EVENTS_PAGE_SIZE as usize)];
    let events: Vec<Value> = page.iter().map(org_event_row_json).collect();
    let next_cursor = if has_more {
        page.last().map(|row| {
            encode_text_cursor(
                &row.get::<String, _>("created_at"),
                &row.get::<String, _>("id"),
            )
        })
    } else {
        None
    };
    audit_as(
        &state,
        &admin.actor,
        "admin.org_events.search",
        query.org_id.as_deref(),
        json!({
            "event_type": query.event_type,
            "has_actor_filter": query.actor_account_id.is_some(),
        }),
    )
    .await;
    Ok(Json(json!({
        "events": events,
        "next_cursor": next_cursor,
    })))
}

/// GET /api/v1/admin/org-events/export — `format=csv|json|siem` (up to 10k rows).
pub async fn org_events_export(
    State(state): State<AppState>,
    Extension(admin): Extension<AdminSessionAuth>,
    Query(query): Query<OrgEventsQuery>,
) -> Result<Response, ApiError> {
    let format = parse_export_format(query.format.as_deref())?;
    let rows = query_org_events(&state, &query, EXPORT_LIMIT).await?;
    let values: Vec<Value> = rows.iter().map(org_event_row_json).collect();
    audit_as(
        &state,
        &admin.actor,
        "admin.org_events.export",
        query.org_id.as_deref(),
        json!({ "format": format, "rows": values.len() }),
    )
    .await;
    format_export(
        &values,
        format,
        &[
            "id",
            "created_at",
            "org_id",
            "event_type",
            "actor_account_id",
            "target_type",
            "target_id",
            "payload",
        ],
        org_event_to_siem,
        "persona-org-events-export",
    )
}

// ---------- policy compliance matrix (ADMIN-005) ----------

/// GET /api/v1/admin/compliance/matrix — per-organization security policy
/// posture against the instance baseline plus org policy coverage summary.
pub async fn compliance_matrix(
    State(state): State<AppState>,
    Extension(admin): Extension<AdminSessionAuth>,
) -> Result<Json<Value>, ApiError> {
    let org_rows = state
        .db
        .query("SELECT id, name, kind, status FROM organizations ORDER BY created_at DESC LIMIT ?")
        .bind(MATRIX_MAX_ORGS)
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?;

    let member_rows = state
        .db
        .query(
            "SELECT org_id, CAST(COUNT(*) AS BIGINT) AS cnt FROM org_members \
             WHERE status != 'revoked' GROUP BY org_id",
        )
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let mut member_counts: HashMap<String, i64> = HashMap::new();
    for row in &member_rows {
        member_counts.insert(row.get::<String, _>("org_id"), row.get::<i64, _>("cnt"));
    }

    let policy_rows = state
        .db
        .query(
            "SELECT org_id, policy_key, policy_value, CAST(enabled AS BIGINT) AS enabled FROM org_policies",
        )
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    // org_id -> policy_key -> (enabled, value)
    let mut by_org: HashMap<String, HashMap<String, (bool, Value)>> = HashMap::new();
    for row in &policy_rows {
        let org_id: String = row.get("org_id");
        let key: String = row.get("policy_key");
        let raw: String = row.get("policy_value");
        let enabled = row.get::<i64, _>("enabled") != 0;
        by_org
            .entry(org_id)
            .or_default()
            .insert(key, (enabled, parse_json_field(&raw)));
    }

    let mut coverage: BTreeMap<&'static str, i64> =
        ORG_POLICY_KEYS.iter().map(|k| (*k, 0)).collect();
    let mut orgs_out: Vec<Value> = Vec::with_capacity(org_rows.len());
    let mut orgs_compliant = 0i64;

    for row in &org_rows {
        let org_id: String = row.get("id");
        let empty = HashMap::new();
        let org_policies = by_org.get(&org_id).unwrap_or(&empty);
        let mut policies_json = serde_json::Map::new();
        let mut checks = Vec::new();
        let mut required_total = 0u32;
        let mut required_passed = 0u32;

        for key in ORG_POLICY_KEYS {
            let entry = org_policies.get(key);
            let configured = entry.is_some();
            let enabled = entry.map(|(e, _)| *e).unwrap_or(false);
            let value = entry.map(|(_, v)| v.clone()).unwrap_or(Value::Null);
            policies_json.insert(
                key.to_string(),
                json!({ "configured": configured, "enabled": enabled, "value": value }),
            );
            if enabled {
                if let Some(slot) = coverage.get_mut(key) {
                    *slot += 1;
                }
            }

            let (required_for_baseline, compliant, detail) = match key {
                "require_passkey_or_2fa" => (
                    true,
                    enabled && value.as_bool() == Some(true),
                    "enabled and value = true".to_string(),
                ),
                "disable_personal_export" => (
                    true,
                    enabled && value.as_bool() == Some(true),
                    "enabled and value = true".to_string(),
                ),
                "min_password_strength" => (
                    true,
                    enabled && value.as_i64().is_some_and(|n| n >= 3),
                    "enabled and integer value >= 3 (zxcvbn 0-4 scale)".to_string(),
                ),
                "session_timeout_mins" => (
                    true,
                    enabled && value.as_i64().is_some_and(|n| (1..=1440).contains(&n)),
                    "enabled and integer minutes within 1..=1440".to_string(),
                ),
                // DR-6 org-assisted password reset is voluntary opt-in: report
                // configuration posture without penalizing non-participating orgs.
                _ => (
                    false,
                    true,
                    format!(
                        "informational (opt-in DR-6 escrow; currently {})",
                        if enabled && value.as_bool() == Some(true) {
                            "allowed"
                        } else {
                            "not enabled"
                        }
                    ),
                ),
            };
            if required_for_baseline {
                required_total += 1;
                if compliant {
                    required_passed += 1;
                }
            }
            checks.push(json!({
                "policy_key": key,
                "required_for_baseline": required_for_baseline,
                "compliant": compliant,
                "detail": detail,
            }));
        }

        let compliant = required_passed == required_total;
        if compliant {
            orgs_compliant += 1;
        }
        let score_pct = (required_passed * 100)
            .checked_div(required_total)
            .unwrap_or(100);
        orgs_out.push(json!({
            "org_id": org_id,
            "name": row.get::<String, _>("name"),
            "kind": row.get::<String, _>("kind"),
            "status": row.get::<String, _>("status"),
            "member_count": member_counts.get(&org_id).copied().unwrap_or(0),
            "policies": policies_json,
            "checks": checks,
            "compliant": compliant,
            "score_pct": score_pct,
        }));
    }

    let instance_policies: AdminPolicySet = load_admin_policies(&state.db).await?;
    audit_as(
        &state,
        &admin.actor,
        "admin.compliance.matrix",
        None,
        json!({ "orgs_total": org_rows.len(), "orgs_compliant": orgs_compliant }),
    )
    .await;

    Ok(Json(json!({
        "baseline_rules": [
            { "policy_key": "require_passkey_or_2fa", "required_for_baseline": true, "rule": "enabled and value = true" },
            { "policy_key": "disable_personal_export", "required_for_baseline": true, "rule": "enabled and value = true" },
            { "policy_key": "min_password_strength", "required_for_baseline": true, "rule": "enabled and value >= 3" },
            { "policy_key": "session_timeout_mins", "required_for_baseline": true, "rule": "enabled and 1 <= value <= 1440" },
            { "policy_key": "allow_org_password_reset", "required_for_baseline": false, "rule": "optional DR-6 escrow posture" }
        ],
        "summary": {
            "orgs_total": org_rows.len(),
            "orgs_compliant": orgs_compliant,
            "orgs_non_compliant": org_rows.len() as i64 - orgs_compliant,
            "policy_coverage": coverage,
            "truncated": org_rows.len() as i64 >= MATRIX_MAX_ORGS,
        },
        "instance_registration": {
            "registration_mode": instance_policies.registration_mode,
            "allowed_domains_count": instance_policies.registration_allowed_domains.len(),
            "invite_code_configured": !instance_policies.registration_invite_code.is_empty(),
        },
        "orgs": orgs_out,
    })))
}

// ---------- system retention / notification diagnostics (ADMIN-005) ----------

fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// GET /api/v1/admin/diagnostics — retention windows, HTTP/prune counters,
/// notification channels (Herald / SMTP / OIDC) and admin security posture.
/// Secrets (Herald API key, SMTP password, invite codes) are never emitted.
pub async fn diagnostics(
    State(state): State<AppState>,
    Extension(admin): Extension<AdminSessionAuth>,
) -> Result<Json<Value>, ApiError> {
    let engine = match state.db.dialect().engine() {
        DbEngine::Sqlite => "sqlite",
        DbEngine::Postgres => "postgres",
        DbEngine::MySql => "mysql",
    };

    let db_super_admins: i64 = state
        .db
        .query_scalar("SELECT CAST(COUNT(*) AS BIGINT) FROM accounts WHERE is_super_admin = 1")
        .fetch_one(state.db.pool())
        .await
        .map_err(ApiError::internal)?;

    let herald = match state.login_watch.notifier_info() {
        Some((endpoint, channels, api_key_configured)) => json!({
            "configured": true,
            "endpoint": endpoint,
            "channels": channels,
            "api_key_configured": api_key_configured,
        }),
        None => json!({
            "configured": false,
            "endpoint": null,
            "channels": [],
            "api_key_configured": false,
        }),
    };

    let smtp_host = non_empty_env("PERSONA_SMTP_HOST");
    let smtp_port = non_empty_env("PERSONA_SMTP_PORT").and_then(|p| p.parse::<u16>().ok());
    let smtp_from = non_empty_env("PERSONA_SMTP_FROM");
    let smtp_configured = smtp_host.is_some();

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let day_ago_ms = now_ms.saturating_sub(86_400_000);
    let recent_events = state.login_watch.recent_events();
    let alerts_24h = recent_events
        .iter()
        .filter(|e| e.at_ms >= day_ago_ms && e.tier == Tier::Alert)
        .count();
    let notices_24h = recent_events
        .iter()
        .filter(|e| e.at_ms >= day_ago_ms && e.tier == Tier::Notice)
        .count();

    audit_as(
        &state,
        &admin.actor,
        "admin.diagnostics",
        None,
        json!({ "database_engine": engine }),
    )
    .await;

    Ok(Json(json!({
        "database": { "engine": engine },
        "uptime_seconds": state.started_at.elapsed().as_secs() as i64,
        "retention": {
            "oplog_retention_days": state.oplog_retention_days,
            "events_retention_days": state.events_retention_days,
            "oplog_cleanup_enabled": state.oplog_retention_days > 0,
            "audit_cleanup_enabled": state.events_retention_days > 0,
            "backup_max_versions": state.backup_max_versions,
            "max_backup_bytes": state.max_backup_bytes,
        },
        "metrics": state.metrics.summary(),
        "notification_channels": {
            "herald": herald,
            "smtp": {
                "configured": smtp_configured,
                "host": smtp_host,
                "port": smtp_port,
                "from": smtp_from,
                "password_configured": non_empty_env("PERSONA_SMTP_PASSWORD").is_some(),
                "delivery_implemented": false,
                "note": "SMTP 2FA/email delivery lands in MT-RT-001; settings shown reflect environment configuration only",
            },
            "oidc": {
                "configured": state.oidc_issuer.is_some(),
                "issuer": state.oidc_issuer.as_ref().map(|s| s.as_str()),
                "auto_approve": state.oidc_auto_approve,
            },
        },
        "admin_security": {
            "token_rail_configured": state.admin_token.is_some(),
            "env_allowlist_count": state.admin_accounts.len(),
            "db_super_admin_count": db_super_admins,
        },
        "device_auth": {
            "configured": state.auth.is_some(),
            "device_token_count": state.auth.as_ref().map(|a| a.len()).unwrap_or(0),
        },
        "login_watch": {
            "tracked_devices": state.login_watch.snapshot_devices().len(),
            "recent_events": recent_events.len(),
            "alerts_24h": alerts_24h,
            "notices_24h": notices_24h,
        },
    })))
}
