//! ORG-003: org policies + the org audit event stream (DR-3).
//!
//! Policies are key/value rows (`org_policies`); known keys are validated so
//! a typo cannot silently disable an enforcement hook. The event stream is
//! owner/admin-readable with cursor pagination (newest first).

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use super::super::{decode_cursor, encode_cursor};
use super::{record_event, require_org_admin, require_org_member, ApiError, ErrorItem};
use crate::auth::AccountId;
use crate::db::dialect::Dialect;
use crate::state::AppState;

/// The policy keys with a defined meaning (DR-3/DR-6); unknown keys are
/// rejected so enforcement hooks cannot be silently misspelled away.
const KNOWN_POLICY_KEYS: [&str; 5] = [
    "require_passkey_or_2fa",
    "disable_personal_export",
    "min_password_strength",
    "session_timeout_mins",
    "allow_org_password_reset",
];

const EVENTS_PAGE_SIZE: i64 = 100;
const MAX_POLICY_VALUE_LEN: usize = 4 * 1024;

#[derive(Debug, Deserialize)]
pub struct SetPolicyRequest {
    /// JSON value (bool/number/string/object), stored verbatim.
    pub value: serde_json::Value,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Serialize)]
pub struct PolicyResponse {
    pub policy_key: String,
    pub value: serde_json::Value,
    pub enabled: bool,
    pub updated_at: String,
}

#[derive(Debug, Deserialize)]
pub struct EventsQuery {
    #[serde(default)]
    pub cursor: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct OrgEventResponse {
    pub id: String,
    pub actor_account_id: Option<String>,
    pub event_type: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub payload: Option<String>,
    pub created_at: String,
}

/// GET /{org_id}/policies — the org's policy rows (any live member).
pub async fn list_policies(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_org_member(&state, &org_id, &account.0).await?;
    let rows = state
        .db
        .query("SELECT * FROM org_policies WHERE org_id = ? ORDER BY policy_key")
        .bind(&org_id)
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let policies: Vec<PolicyResponse> = rows
        .iter()
        .map(|row| {
            let raw: String = row.get("policy_value");
            PolicyResponse {
                policy_key: row.get("policy_key"),
                value: serde_json::from_str(&raw).unwrap_or(serde_json::Value::String(raw)),
                enabled: row.get::<i64, _>("enabled") != 0,
                updated_at: row.get("updated_at"),
            }
        })
        .collect();
    Ok(Json(serde_json::json!({ "policies": policies })))
}

/// PUT /{org_id}/policies/{policy_key} — upsert a policy (owner/admin).
pub async fn set_policy(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, policy_key)): Path<(String, String)>,
    Json(req): Json<SetPolicyRequest>,
) -> Result<StatusCode, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    if !KNOWN_POLICY_KEYS.contains(&policy_key.as_str()) {
        return Err(ApiError::validation(
            "unknown policy key",
            vec![ErrorItem::batch(
                "policy_key",
                format!("must be one of {}", KNOWN_POLICY_KEYS.join("/")),
            )],
        ));
    }
    let value = req.value.to_string();
    if value.len() > MAX_POLICY_VALUE_LEN {
        return Err(ApiError::validation(
            "policy value too large",
            vec![ErrorItem::batch("value", "at most 4 KiB")],
        ));
    }
    let now = Dialect::now_rfc3339();
    // Portable upsert: delete + insert (the PK is (org_id, policy_key)).
    state
        .db
        .query("DELETE FROM org_policies WHERE org_id = ? AND policy_key = ?")
        .bind(&org_id)
        .bind(&policy_key)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    state
        .db
        .query(
            "INSERT INTO org_policies (org_id, policy_key, policy_value, enabled, updated_at) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&org_id)
        .bind(&policy_key)
        .bind(&value)
        .bind(req.enabled as i64)
        .bind(&now)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "policy_changed",
        Some("policy"),
        Some(&policy_key),
        Some(serde_json::json!({ "enabled": req.enabled })),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// GET /{org_id}/events — the org audit stream, newest first, cursor
/// paginated (owner/admin only: the stream names actors and targets).
pub async fn list_events(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
    Query(query): Query<EventsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    let cursor = query.cursor.as_deref().map(decode_cursor).transpose()?;
    let rows = if let Some((ms, id)) = cursor {
        // created_at is RFC3339-millis text: lexicographic order == time order.
        // The cursor anchors on (created_at, id) with an exclusive bound.
        state
            .db
            .query(
                "SELECT * FROM org_events WHERE org_id = ? \
                 AND (created_at < ? OR (created_at = ? AND id < ?)) \
                 ORDER BY created_at DESC, id DESC LIMIT ?",
            )
            .bind(&org_id)
            .bind(ms_to_rfc3339(ms))
            .bind(ms_to_rfc3339(ms))
            .bind(&id)
            .bind(EVENTS_PAGE_SIZE + 1)
            .fetch_all(state.db.pool())
            .await
            .map_err(ApiError::internal)?
    } else {
        state
            .db
            .query(
                "SELECT * FROM org_events WHERE org_id = ? \
                 ORDER BY created_at DESC, id DESC LIMIT ?",
            )
            .bind(&org_id)
            .bind(EVENTS_PAGE_SIZE + 1)
            .fetch_all(state.db.pool())
            .await
            .map_err(ApiError::internal)?
    };
    let has_more = rows.len() as i64 > EVENTS_PAGE_SIZE;
    let rows = &rows[..rows.len().min(EVENTS_PAGE_SIZE as usize)];
    let events: Vec<OrgEventResponse> = rows
        .iter()
        .map(|row| OrgEventResponse {
            id: row.get("id"),
            actor_account_id: row.get("actor_account_id"),
            event_type: row.get("event_type"),
            target_type: row.get("target_type"),
            target_id: row.get("target_id"),
            payload: row.get("payload"),
            created_at: row.get("created_at"),
        })
        .collect();
    let next_cursor = if has_more {
        rows.last().map(|row| {
            let created_at: String = row.get("created_at");
            let ms = chrono::DateTime::parse_from_rfc3339(&created_at)
                .map(|t| t.timestamp_millis())
                .unwrap_or(0);
            encode_cursor(ms, &row.get::<String, _>("id"))
        })
    } else {
        None
    };
    Ok(Json(serde_json::json!({
        "events": events,
        "next_cursor": next_cursor,
    })))
}

/// Milliseconds-since-epoch → RFC3339-millis UTC (cursor anchor conversion).
fn ms_to_rfc3339(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .unwrap_or_default()
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}
