//! ADMIN-001 policy configuration, Super-Admin grants, device & login-ledger
//! governance (`server/src/api/admin/governance.rs`, DR-4).
//!
//! All routes sit under `/api/v1/admin` behind `require_admin_bearer`. High-risk
//! mutations (modifying registration policies, granting/revoking Super-Admins,
//! revoking devices) enforce `check_admin_reauth` and record `audit_events`
//! rows with the real admin actor (`AdminSessionAuth.actor`).

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use subtle::ConstantTimeEq;

use super::audit_as;
use crate::api::{ApiError, ErrorItem};
use crate::auth::{check_admin_reauth, AdminIdentity, AdminSessionAuth};
use crate::state::AppState;

pub(crate) const POLICY_REGISTRATION_MODE: &str = "registration_mode";
pub(crate) const POLICY_REGISTRATION_ALLOWED_DOMAINS: &str = "registration_allowed_domains";
pub(crate) const POLICY_REGISTRATION_INVITE_CODE: &str = "registration_invite_code";

/// Effective instance policies (missing rows fall back to safe defaults:
/// `registration_mode = 'open'`, empty domain allowlist, empty invite code).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AdminPolicySet {
    pub registration_mode: String,
    pub registration_allowed_domains: Vec<String>,
    pub registration_invite_code: String,
}

impl Default for AdminPolicySet {
    fn default() -> Self {
        Self {
            registration_mode: "open".to_string(),
            registration_allowed_domains: Vec::new(),
            registration_invite_code: String::new(),
        }
    }
}

/// Reads the instance policy rows from `admin_policies` and overlays them on
/// [`AdminPolicySet::default`].
pub(crate) async fn load_admin_policies(
    db: &crate::db::ServerDb,
) -> Result<AdminPolicySet, ApiError> {
    let rows = db
        .query("SELECT policy_key, policy_value FROM admin_policies WHERE policy_key IN (?, ?, ?)")
        .bind(POLICY_REGISTRATION_MODE)
        .bind(POLICY_REGISTRATION_ALLOWED_DOMAINS)
        .bind(POLICY_REGISTRATION_INVITE_CODE)
        .fetch_all(db.pool())
        .await
        .map_err(ApiError::internal)?;

    let mut policies = AdminPolicySet::default();
    for row in &rows {
        let key: String = row.get("policy_key");
        let raw: String = row.get("policy_value");
        match key.as_str() {
            POLICY_REGISTRATION_MODE => {
                if let Some(mode) = parse_json_or_raw_string(&raw) {
                    policies.registration_mode = mode;
                }
            }
            POLICY_REGISTRATION_ALLOWED_DOMAINS => {
                if let Ok(list) = serde_json::from_str::<Vec<String>>(&raw) {
                    policies.registration_allowed_domains = list
                        .into_iter()
                        .map(|d| d.trim().to_ascii_lowercase())
                        .filter(|d| !d.is_empty())
                        .collect();
                }
            }
            POLICY_REGISTRATION_INVITE_CODE => {
                if let Some(code) = parse_json_or_raw_string(&raw) {
                    policies.registration_invite_code = code;
                }
            }
            _ => {}
        }
    }
    Ok(policies)
}

fn parse_json_or_raw_string(raw: &str) -> Option<String> {
    serde_json::from_str::<String>(raw)
        .ok()
        .or_else(|| (!raw.trim().is_empty()).then(|| raw.trim().to_string()))
}

/// Enforces the instance registration policy inside `register_account`.
///
/// - `open`: anyone may register.
/// - `domain_allowlist`: `username` must be an email whose domain (after `@`,
///   case-insensitive) is in `registration_allowed_domains`.
/// - `invite_only`: requires `invite_code` matching a non-empty configured
///   `registration_invite_code` in constant time. An empty configured code
///   closes public registration entirely.
pub(crate) async fn enforce_registration_policy(
    state: &AppState,
    username: &str,
    invite_code: Option<&str>,
) -> Result<(), ApiError> {
    let policies = load_admin_policies(&state.db).await?;
    match policies.registration_mode.as_str() {
        "open" => Ok(()),
        "domain_allowlist" => {
            let domain = username
                .rsplit_once('@')
                .map(|(_, d)| d.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if !domain.is_empty() && policies.registration_allowed_domains.contains(&domain) {
                Ok(())
            } else {
                Err(ApiError::forbidden(
                    "registration is restricted to allowed email domains",
                ))
            }
        }
        "invite_only" => {
            let configured = policies.registration_invite_code.as_bytes();
            let provided = invite_code.unwrap_or("").trim().as_bytes();
            if !configured.is_empty() && !provided.is_empty() && configured.ct_eq(provided).into() {
                Ok(())
            } else {
                Err(ApiError::forbidden(
                    "registration requires a valid invite code",
                ))
            }
        }
        _ => Err(ApiError::forbidden("registration policy is misconfigured")),
    }
}

// ---------- policy endpoints ----------

/// GET /api/v1/admin/policies — effective instance policies.
pub async fn get_policies(
    State(state): State<AppState>,
    Extension(admin): Extension<AdminSessionAuth>,
    Extension(_admin): Extension<AdminIdentity>,
) -> Result<Json<AdminPolicySet>, ApiError> {
    let policies = load_admin_policies(&state.db).await?;
    audit_as(
        &state,
        &admin.actor,
        "admin.policies.list",
        None,
        serde_json::json!({}),
    )
    .await;
    Ok(Json(policies))
}

/// PUT /api/v1/admin/policies/{policy_key} — update a whitelisted policy value.
/// High-risk (`修改注册策略`, DR-4): step-up re-auth is mandatory. Body accepts
/// either `{ "value": <json> }` or a bare JSON value for the key.
pub async fn update_policy(
    State(state): State<AppState>,
    Extension(admin): Extension<AdminSessionAuth>,
    Extension(_admin): Extension<AdminIdentity>,
    Path(policy_key): Path<String>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<AdminPolicySet>, ApiError> {
    check_admin_reauth(&state, &headers, Some(&admin))?;
    let value = body.get("value").unwrap_or(&body).clone();

    let encoded_value = match policy_key.as_str() {
        POLICY_REGISTRATION_MODE => {
            let mode = value.as_str().unwrap_or("").trim();
            if !["open", "invite_only", "domain_allowlist"].contains(&mode) {
                return Err(ApiError::validation(
                    "invalid policy value",
                    vec![ErrorItem::batch(
                        POLICY_REGISTRATION_MODE,
                        "must be open, invite_only, or domain_allowlist",
                    )],
                ));
            }
            serde_json::to_string(mode).expect("str serializes")
        }
        POLICY_REGISTRATION_ALLOWED_DOMAINS => {
            let Some(arr) = value.as_array() else {
                return Err(ApiError::validation(
                    "invalid policy value",
                    vec![ErrorItem::batch(
                        POLICY_REGISTRATION_ALLOWED_DOMAINS,
                        "must be a JSON array of domain strings",
                    )],
                ));
            };
            if arr.len() > 100 {
                return Err(ApiError::validation(
                    "invalid policy value",
                    vec![ErrorItem::batch(
                        POLICY_REGISTRATION_ALLOWED_DOMAINS,
                        "at most 100 domains allowed",
                    )],
                ));
            }
            let mut domains = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(d) = item.as_str() else {
                    return Err(ApiError::validation(
                        "invalid policy value",
                        vec![ErrorItem::batch(
                            POLICY_REGISTRATION_ALLOWED_DOMAINS,
                            "entries must be strings",
                        )],
                    ));
                };
                let d = d.trim().trim_start_matches('@').to_ascii_lowercase();
                if d.is_empty()
                    || d.len() > 253
                    || !d
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                    || d.starts_with('.')
                    || d.ends_with('.')
                {
                    return Err(ApiError::validation(
                        "invalid policy value",
                        vec![ErrorItem::batch(
                            POLICY_REGISTRATION_ALLOWED_DOMAINS,
                            format!("invalid domain '{d}'"),
                        )],
                    ));
                }
                if !domains.contains(&d) {
                    domains.push(d);
                }
            }
            serde_json::to_string(&domains).expect("vec serializes")
        }
        POLICY_REGISTRATION_INVITE_CODE => {
            let Some(code) = value.as_str() else {
                return Err(ApiError::validation(
                    "invalid policy value",
                    vec![ErrorItem::batch(
                        POLICY_REGISTRATION_INVITE_CODE,
                        "must be a string (empty string disables invite-code registration)",
                    )],
                ));
            };
            if code.len() > 128 {
                return Err(ApiError::validation(
                    "invalid policy value",
                    vec![ErrorItem::batch(
                        POLICY_REGISTRATION_INVITE_CODE,
                        "must be at most 128 bytes",
                    )],
                ));
            }
            serde_json::to_string(code).expect("str serializes")
        }
        _ => return Err(ApiError::absent("unknown policy key")),
    };

    let now = chrono::Utc::now().to_rfc3339();
    // Portable DELETE + INSERT upsert across SQLite / PostgreSQL / MySQL.
    state
        .db
        .query("DELETE FROM admin_policies WHERE policy_key = ?")
        .bind(&policy_key)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    state
        .db
        .query("INSERT INTO admin_policies (policy_key, policy_value, updated_at) VALUES (?, ?, ?)")
        .bind(&policy_key)
        .bind(&encoded_value)
        .bind(&now)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;

    let audit_meta = if policy_key == POLICY_REGISTRATION_INVITE_CODE {
        // Never write secret material into the audit stream.
        serde_json::json!({ "policy_key": policy_key, "invite_code_set": !value.as_str().unwrap_or("").is_empty() })
    } else {
        serde_json::json!({ "policy_key": policy_key, "value": value })
    };
    audit_as(
        &state,
        &admin.actor,
        "admin.policies.update",
        Some(&policy_key),
        audit_meta,
    )
    .await;

    Ok(Json(load_admin_policies(&state.db).await?))
}

// ---------- Super-Admin management ----------

/// GET /api/v1/admin/super-admins — DB-granted Super-Admins plus the env
/// bootstrap allowlist (`PERSONA_ADMIN_ACCOUNTS`).
pub async fn list_super_admins(
    State(state): State<AppState>,
    Extension(admin): Extension<AdminSessionAuth>,
    Extension(_admin): Extension<AdminIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rows = state
        .db
        .query(
            "SELECT id, username, status FROM accounts WHERE is_super_admin = 1 ORDER BY username",
        )
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let super_admins: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            serde_json::json!({
                "account_id": row.get::<String, _>("id"),
                "username": row.get::<String, _>("username"),
                "status": row.get::<String, _>("status"),
                "source": "db",
            })
        })
        .collect();
    audit_as(
        &state,
        &admin.actor,
        "admin.super_admins.list",
        None,
        serde_json::json!({}),
    )
    .await;
    Ok(Json(serde_json::json!({
        "super_admins": super_admins,
        "env_allowlist": state.admin_accounts,
    })))
}

/// PUT /api/v1/admin/super-admins/{account_id} — grant `is_super_admin = 1`
/// (high-risk: step-up re-auth required).
pub async fn grant_super_admin(
    State(state): State<AppState>,
    Extension(admin): Extension<AdminSessionAuth>,
    Extension(_admin): Extension<AdminIdentity>,
    Path(account_id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    check_admin_reauth(&state, &headers, Some(&admin))?;
    let changed = state
        .db
        .query("UPDATE accounts SET is_super_admin = 1, updated_at = ? WHERE id = ?")
        .bind(chrono::Utc::now().to_rfc3339())
        .bind(&account_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    if changed.rows_affected() == 0 {
        return Err(ApiError::absent("account not found"));
    }
    audit_as(
        &state,
        &admin.actor,
        "admin.super_admins.grant",
        Some(&account_id),
        serde_json::json!({}),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /api/v1/admin/super-admins/{account_id} — revoke `is_super_admin`
/// (high-risk: step-up re-auth required). Guards env-bootstrap entries and
/// refuses to remove the last Super-Admin when no emergency token/env fallback
/// exists (prevents permanently locking everyone out of the admin surface).
pub async fn revoke_super_admin(
    State(state): State<AppState>,
    Extension(admin): Extension<AdminSessionAuth>,
    Extension(_admin): Extension<AdminIdentity>,
    Path(account_id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    check_admin_reauth(&state, &headers, Some(&admin))?;
    let row = state
        .db
        .query(
            "SELECT username, CAST(is_super_admin AS BIGINT) AS is_sa FROM accounts WHERE id = ?",
        )
        .bind(&account_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::absent("account not found"))?;
    let username: String = row.get("username");
    let is_sa: i64 = row.get("is_sa");

    let lower_username = username.to_ascii_lowercase();
    if state
        .admin_accounts
        .iter()
        .any(|e| e == &account_id || e.to_ascii_lowercase() == lower_username)
    {
        return Err(ApiError::conflict(
            "account is a bootstrap Super-Admin via PERSONA_ADMIN_ACCOUNTS; remove it from the environment configuration first",
        ));
    }
    if is_sa != 0 && state.admin_token.is_none() {
        let others: i64 = state
            .db
            .query_scalar("SELECT COUNT(*) FROM accounts WHERE is_super_admin = 1 AND id != ?")
            .bind(&account_id)
            .fetch_one(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
        if others == 0 && state.admin_accounts.is_empty() {
            return Err(ApiError::conflict(
                "cannot revoke the last Super-Admin while no admin token or bootstrap allowlist is configured",
            ));
        }
    }

    state
        .db
        .query("UPDATE accounts SET is_super_admin = 0, updated_at = ? WHERE id = ?")
        .bind(chrono::Utc::now().to_rfc3339())
        .bind(&account_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    audit_as(
        &state,
        &admin.actor,
        "admin.super_admins.revoke",
        Some(&account_id),
        serde_json::json!({}),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- device & login-ledger governance ----------

/// GET /api/v1/admin/users/{account_id}/devices — account device authorizations.
pub async fn list_user_devices(
    State(state): State<AppState>,
    Extension(admin): Extension<AdminSessionAuth>,
    Extension(_admin): Extension<AdminIdentity>,
    Path(account_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let exists: Option<String> = state
        .db
        .query_scalar("SELECT id FROM accounts WHERE id = ?")
        .bind(&account_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    if exists.is_none() {
        return Err(ApiError::absent("account not found"));
    }
    let rows = state
        .db
        .query(
            "SELECT id, device_id, device_name, status, authorized_by, authorized_at, revoked_at, created_at \
             FROM account_devices WHERE account_id = ? ORDER BY created_at DESC",
        )
        .bind(&account_id)
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let devices: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            serde_json::json!({
                "id": row.get::<String, _>("id"),
                "device_id": row.get::<String, _>("device_id"),
                "device_name": row.get::<String, _>("device_name"),
                "status": row.get::<String, _>("status"),
                "authorized_by": row.get::<Option<String>, _>("authorized_by"),
                "authorized_at": row.get::<Option<String>, _>("authorized_at"),
                "revoked_at": row.get::<Option<String>, _>("revoked_at"),
                "created_at": row.get::<String, _>("created_at"),
            })
        })
        .collect();
    audit_as(
        &state,
        &admin.actor,
        "admin.users.devices_list",
        Some(&account_id),
        serde_json::json!({}),
    )
    .await;
    Ok(Json(serde_json::json!({ "devices": devices })))
}

/// POST /api/v1/admin/users/{account_id}/devices/{device_id}/revoke — revoke a
/// device's account authorization (high-risk: step-up re-auth required).
pub async fn revoke_user_device(
    State(state): State<AppState>,
    Extension(admin): Extension<AdminSessionAuth>,
    Extension(_admin): Extension<AdminIdentity>,
    Path((account_id, device_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    check_admin_reauth(&state, &headers, Some(&admin))?;
    let now = chrono::Utc::now().to_rfc3339();
    let changed = state
        .db
        .query(
            "UPDATE account_devices SET status = 'revoked', revoked_at = ?, revoked_by = ? \
             WHERE account_id = ? AND device_id = ?",
        )
        .bind(&now)
        .bind(&admin.actor)
        .bind(&account_id)
        .bind(&device_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    if changed.rows_affected() == 0 {
        return Err(ApiError::absent("device authorization not found"));
    }
    // Also revoke any in-memory SRP short-lived tokens for this device name.
    if let Some(srp) = state.srp.as_ref() {
        let device_name: Option<String> = state
            .db
            .query_scalar(
                "SELECT device_name FROM account_devices WHERE account_id = ? AND device_id = ?",
            )
            .bind(&account_id)
            .bind(&device_id)
            .fetch_optional(state.db.pool())
            .await
            .ok()
            .flatten();
        if let Some(name) = device_name {
            srp.revoke_device(&name);
            srp.revoke_device(&format!("account:{account_id}:{name}"));
        }
    }
    audit_as(
        &state,
        &admin.actor,
        "admin.users.device_revoked",
        Some(&account_id),
        serde_json::json!({ "device_id": device_id }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
pub struct LoginWatchQuery {
    #[serde(default)]
    pub limit: Option<usize>,
    /// Only return NOTICE / ALERT-tier events (excludes routine INFO events).
    /// Accepts `true`/`1` (and `false`/`0`).
    #[serde(default)]
    pub anomalies_only: Option<String>,
}

/// GET /api/v1/admin/login-watch — login awareness ledger: per-device records
/// and recent events (optionally filtered to NOTICE/ALERT anomaly tiers).
pub async fn login_watch(
    State(state): State<AppState>,
    Extension(admin): Extension<AdminSessionAuth>,
    Extension(_admin): Extension<AdminIdentity>,
    Query(query): Query<LoginWatchQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let limit = query.limit.unwrap_or(200).min(1000);
    let anomalies_only = query
        .anomalies_only
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
    let events: Vec<_> = state
        .login_watch
        .recent_events()
        .into_iter()
        .filter(|e| !anomalies_only || e.tier != crate::login_watch::Tier::Info)
        .take(limit)
        .collect();
    let devices = state.login_watch.snapshot_devices();
    audit_as(
        &state,
        &admin.actor,
        "admin.login_watch.list",
        None,
        serde_json::json!({ "anomalies_only": anomalies_only, "limit": limit }),
    )
    .await;
    Ok(Json(serde_json::json!({
        "devices": devices,
        "events": events,
    })))
}
