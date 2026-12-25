//! ORG-002: organization management + the two-step zero-knowledge enrollment
//! API (`/api/v1/orgs/*`, MULTI_TENANT_ORG_DESIGN DR-2/DR-3).
//!
//! Zero-knowledge principles:
//! - `org_key` never touches the server; only `key_envelope` ciphertexts
//!   (sealed to a member's hosted X25519 public key, MT-003) are stored.
//! - Enrollment is two-step to defeat a server swapping public keys: the
//!   invitee *accepts* (their `accounts.public_key` is the fingerprint anchor,
//!   verified out-of-band by the confirmer), then an owner/admin *confirms*
//!   by uploading the envelope.
//! - Member removal bumps `organizations.key_epoch` (forward secrecy); the
//!   remaining confirmed members are re-enveloped by an owner client.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use super::{ApiError, ErrorItem};
use crate::auth::AccountId;
use crate::db::dialect::Dialect;
use crate::state::AppState;

#[cfg(test)]
mod tests;

pub(crate) mod api_keys;
mod attachments;
mod collections;
mod groups;
mod machine_rail;
mod policies;
mod recovery;
mod scim_tokens;

pub use api_keys::{create_api_key, list_api_keys, revoke_api_key, rotate_api_key};
pub use attachments::{
    download_attachment, list_attachments, purge_attachment, restore_attachment, trash_attachment,
    upload_attachment, MAX_ATTACHMENT_BYTES,
};
pub use collections::{
    create_collection, delete_collection, list_collection_access, list_collections,
    set_collection_access, update_collection,
};
pub use groups::{
    create_group, delete_group, list_group_members, list_groups, set_group_members, update_group,
};
pub use machine_rail::{
    create_collection as machine_create_collection, create_group as machine_create_group,
    delete_collection as machine_delete_collection, delete_group as machine_delete_group,
    invite_member as machine_invite_member, list_collections as machine_list_collections,
    list_group_members as machine_list_group_members, list_groups as machine_list_groups,
    list_members as machine_list_members, set_group_members as machine_set_group_members,
    update_collection as machine_update_collection, update_group as machine_update_group,
};
pub use policies::{list_events, list_policies, set_policy};
pub use recovery::{escrow_reset_key, perform_password_reset, withdraw_reset_key};
pub use scim_tokens::{create_scim_token, list_scim_tokens, revoke_scim_token, rotate_scim_token};

/// Envelope ciphertext bounds (base64 on the wire): an X25519-sealed 256-bit
/// key is ~100 bytes raw; 8 KiB leaves generous headroom and blocks abuse.
const MAX_ENVELOPE_B64_LEN: usize = 8 * 1024;
const MAX_ORG_NAME_LEN: usize = 100;

const ORG_KINDS: [&str; 3] = ["family", "team", "enterprise"];
const ASSIGNABLE_ROLES: [&str; 3] = ["admin", "manager", "user"];
const ALL_ROLES: [&str; 5] = ["owner", "admin", "manager", "user", "custom"];

// ---------- request / response shapes ----------

#[derive(Debug, Deserialize)]
pub struct CreateOrgRequest {
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub billing_email: Option<String>,
    /// The creator's own org_key envelope (optional but recommended for the
    /// creator's other devices).
    #[serde(default)]
    pub key_envelope: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateOrgRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub billing_email: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct InviteMemberRequest {
    #[serde(default)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    pub role: String,
}

#[derive(Debug, Deserialize)]
pub struct ConfirmMemberRequest {
    /// org_key sealed to the invitee's hosted public key (base64).
    pub key_envelope: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateMemberRoleRequest {
    pub role: String,
}

#[derive(Debug, Serialize)]
pub struct OrgResponse {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub status: String,
    pub seats_limit: i64,
    pub collections_limit: i64,
    pub storage_quota_bytes: i64,
    pub key_epoch: i64,
    pub billing_email: Option<String>,
    pub created_at: String,
    /// The caller's own membership.
    pub my_role: String,
    pub my_status: String,
}

#[derive(Debug, Serialize)]
pub struct MemberResponse {
    pub account_id: String,
    pub username: String,
    pub display_name: Option<String>,
    pub role: String,
    pub status: String,
    pub epoch: i64,
    /// Whether the account's X25519 public key is hosted (MT-003) — the
    /// fingerprint anchor the confirmer verifies out-of-band.
    pub has_public_key: bool,
    pub has_key_envelope: bool,
    pub invited_at: String,
    pub accepted_at: Option<String>,
    pub confirmed_at: Option<String>,
}

// ---------- shared helpers ----------

pub(crate) struct Membership {
    role: String,
    status: String,
}

pub(crate) async fn membership_of(
    state: &AppState,
    org_id: &str,
    account_id: &str,
) -> Result<Option<Membership>, ApiError> {
    let row = state
        .db
        .query("SELECT role, status FROM org_members WHERE org_id = ? AND account_id = ?")
        .bind(org_id)
        .bind(account_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    Ok(row.map(|row| Membership {
        role: row.get("role"),
        status: row.get("status"),
    }))
}

/// A suspended org (ADMIN-001 tenant freeze) fails closed on the whole
/// member API surface: every member operation — reads included — gets 403
/// until an instance admin unsuspends it.
pub(crate) async fn ensure_org_active(state: &AppState, org_id: &str) -> Result<(), ApiError> {
    let status: Option<String> = state
        .db
        .query_scalar("SELECT status FROM organizations WHERE id = ?")
        .bind(org_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    match status.as_deref() {
        Some("active") => Ok(()),
        Some("suspended") => Err(ApiError::forbidden("organization is suspended")),
        _ => Err(ApiError::absent("organization not found")),
    }
}

/// The caller must be a confirmed owner/admin of the org (membership
/// management privilege). Returns the membership for further checks.
pub(crate) async fn require_org_admin(
    state: &AppState,
    org_id: &str,
    account_id: &str,
) -> Result<Membership, ApiError> {
    let Some(membership) = membership_of(state, org_id, account_id).await? else {
        // Shape like a missing org: non-members must not tell 404 from 403.
        return Err(ApiError::absent("organization not found"));
    };
    if membership.status != "confirmed" || !matches!(membership.role.as_str(), "owner" | "admin") {
        return Err(ApiError::forbidden(
            "membership management requires a confirmed owner or admin",
        ));
    }
    ensure_org_active(state, org_id).await?;
    Ok(membership)
}

/// The caller must be any live (non-revoked) member of the org.
async fn require_org_member(
    state: &AppState,
    org_id: &str,
    account_id: &str,
) -> Result<Membership, ApiError> {
    let Some(membership) = membership_of(state, org_id, account_id).await? else {
        return Err(ApiError::absent("organization not found"));
    };
    if membership.status == "revoked" {
        return Err(ApiError::absent("organization not found"));
    }
    ensure_org_active(state, org_id).await?;
    Ok(membership)
}

async fn org_key_epoch(state: &AppState, org_id: &str) -> Result<i64, ApiError> {
    state
        .db
        .query_scalar("SELECT key_epoch FROM organizations WHERE id = ?")
        .bind(org_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::absent("organization not found"))
}

/// Append to the org audit stream (zero-knowledge: payloads carry metadata
/// only, never secrets or key material).
pub(crate) async fn record_event(
    state: &AppState,
    org_id: &str,
    actor: Option<&str>,
    event_type: &str,
    target_type: Option<&str>,
    target_id: Option<&str>,
    payload: Option<serde_json::Value>,
) -> Result<(), ApiError> {
    state
        .db
        .query(
            "INSERT INTO org_events (id, org_id, actor_account_id, event_type, target_type, target_id, payload) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(org_id)
        .bind(actor)
        .bind(event_type)
        .bind(target_type)
        .bind(target_id)
        .bind(payload.map(|p| p.to_string()))
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    Ok(())
}

fn decode_envelope(field: &str, raw: &str) -> Result<Vec<u8>, ApiError> {
    if raw.is_empty() || raw.len() > MAX_ENVELOPE_B64_LEN {
        return Err(ApiError::validation(
            "invalid key envelope",
            vec![ErrorItem::batch(field, "missing or oversized envelope")],
        ));
    }
    B64.decode(raw).map_err(|_| {
        ApiError::validation(
            "invalid key envelope",
            vec![ErrorItem::batch(field, "not valid base64")],
        )
    })
}

fn validate_org_kind(kind: &str) -> Result<(), ApiError> {
    if ORG_KINDS.contains(&kind) {
        Ok(())
    } else {
        Err(ApiError::validation(
            "invalid organization kind",
            vec![ErrorItem::batch(
                "kind",
                format!("must be one of {}", ORG_KINDS.join("/")),
            )],
        ))
    }
}

fn map_org_row(row: &sqlx::any::AnyRow, my_role: String, my_status: String) -> OrgResponse {
    OrgResponse {
        id: row.get("id"),
        name: row.get("name"),
        kind: row.get("kind"),
        status: row.get("status"),
        seats_limit: row.get("seats_limit"),
        collections_limit: row.get("collections_limit"),
        storage_quota_bytes: row.get("storage_quota_bytes"),
        key_epoch: row.get("key_epoch"),
        billing_email: row.get("billing_email"),
        created_at: row.get("created_at"),
        my_role,
        my_status,
    }
}

// ---------- handlers ----------

/// POST /api/v1/orgs — create an organization; the creator becomes its
/// confirmed owner (they generate the org_key locally, DR-2).
pub async fn create_org(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Json(req): Json<CreateOrgRequest>,
) -> Result<(StatusCode, Json<OrgResponse>), ApiError> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > MAX_ORG_NAME_LEN {
        return Err(ApiError::validation(
            "invalid organization name",
            vec![ErrorItem::batch("name", "1-100 characters required")],
        ));
    }
    validate_org_kind(&req.kind)?;
    let envelope = req
        .key_envelope
        .as_deref()
        .map(|raw| decode_envelope("key_envelope", raw))
        .transpose()?;

    let org_id = Uuid::new_v4().to_string();
    let now = Dialect::now_rfc3339();
    state
        .db
        .query("INSERT INTO organizations (id, name, kind, billing_email) VALUES (?, ?, ?, ?)")
        .bind(&org_id)
        .bind(name)
        .bind(&req.kind)
        .bind(&req.billing_email)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    // The creator is the org_key source: confirmed owner from epoch 1.
    state
        .db
        .query(
            "INSERT INTO org_members (org_id, account_id, role, status, key_envelope, epoch, \
             invited_at, accepted_at, confirmed_at, updated_at) \
             VALUES (?, ?, 'owner', 'confirmed', ?, 1, ?, ?, ?, ?)",
        )
        .bind(&org_id)
        .bind(&account.0)
        .bind(envelope)
        .bind(&now)
        .bind(&now)
        .bind(&now)
        .bind(&now)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "org_created",
        Some("organization"),
        Some(&org_id),
        Some(serde_json::json!({ "kind": req.kind })),
    )
    .await?;

    let row = state
        .db
        .query("SELECT * FROM organizations WHERE id = ?")
        .bind(&org_id)
        .fetch_one(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    Ok((
        StatusCode::CREATED,
        Json(map_org_row(
            &row,
            "owner".to_owned(),
            "confirmed".to_owned(),
        )),
    ))
}

/// GET /api/v1/orgs — the caller's organizations (any live membership,
/// including pending invitations).
pub async fn list_my_orgs(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rows = state
        .db
        .query(
            "SELECT o.*, m.role AS my_role, m.status AS my_status \
             FROM org_members m JOIN organizations o ON o.id = m.org_id \
             WHERE m.account_id = ? AND m.status != 'revoked' ORDER BY o.created_at",
        )
        .bind(&account.0)
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let orgs: Vec<OrgResponse> = rows
        .iter()
        .map(|row| map_org_row(row, row.get("my_role"), row.get("my_status")))
        .collect();
    Ok(Json(serde_json::json!({ "orgs": orgs })))
}

/// GET /api/v1/orgs/{org_id} — org detail (members only).
pub async fn get_org(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
) -> Result<Json<OrgResponse>, ApiError> {
    let membership = require_org_member(&state, &org_id, &account.0).await?;
    let row = state
        .db
        .query("SELECT * FROM organizations WHERE id = ?")
        .bind(&org_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::absent("organization not found"))?;
    Ok(Json(map_org_row(&row, membership.role, membership.status)))
}

#[derive(Debug, Serialize)]
pub struct MyKeyEnvelopeResponse {
    pub org_id: String,
    pub account_id: String,
    pub role: String,
    pub status: String,
    /// Epoch of the envelope sealed for this member (`org_members.epoch`).
    pub member_epoch: i64,
    /// Current org-wide `org_key` epoch (`organizations.key_epoch`): when
    /// `member_epoch < org_key_epoch` the envelope belongs to a superseded
    /// org_key generation and clients must NOT encrypt new sync data with it.
    pub org_key_epoch: i64,
    /// Base64 STANDARD of the sealed envelope bytes (same encoding accepted by
    /// `PUT .../members/{id}/confirm`).
    pub key_envelope: String,
}

/// GET /api/v1/orgs/{org_id}/key-envelope — fetch the caller's OWN sealed
/// `org_key` envelope (MT-CLIENT-001). Only `confirmed` members may read it;
/// non-members and revoked members get 404, invited/accepted members get 403,
/// and a missing envelope on a confirmed row is a 409 for owner re-confirmation.
/// The server only ever returns ciphertext — unwrapping happens on the client
/// with the member's account X25519 private key.
pub async fn get_my_key_envelope(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
) -> Result<Json<MyKeyEnvelopeResponse>, ApiError> {
    let membership = require_org_member(&state, &org_id, &account.0).await?;
    if membership.status != "confirmed" {
        return Err(ApiError::forbidden(
            "key envelope is available only to confirmed members",
        ));
    }
    let row = state
        .db
        .query(
            "SELECT m.key_envelope, CAST(m.epoch AS BIGINT) AS member_epoch, \
             CAST(o.key_epoch AS BIGINT) AS org_key_epoch \
             FROM org_members m JOIN organizations o ON o.id = m.org_id \
             WHERE m.org_id = ? AND m.account_id = ?",
        )
        .bind(&org_id)
        .bind(&account.0)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::absent("organization not found"))?;
    let raw: Option<Vec<u8>> = row.get("key_envelope");
    let raw = raw
        .filter(|bytes| !bytes.is_empty())
        .ok_or_else(|| ApiError::conflict("org key envelope is not sealed yet"))?;
    let member_epoch: i64 = row.get("member_epoch");
    let org_key_epoch: i64 = row.get("org_key_epoch");
    Ok(Json(MyKeyEnvelopeResponse {
        org_id,
        account_id: account.0,
        role: membership.role,
        status: membership.status,
        member_epoch,
        org_key_epoch,
        key_envelope: B64.encode(raw),
    }))
}

/// PATCH /api/v1/orgs/{org_id} — rename / billing email (owner or admin).
pub async fn update_org(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
    Json(req): Json<UpdateOrgRequest>,
) -> Result<StatusCode, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    if req.name.is_none() && req.billing_email.is_none() {
        return Err(ApiError::validation(
            "nothing to update",
            vec![ErrorItem::batch(
                "request",
                "name or billing_email required",
            )],
        ));
    }
    if let Some(name) = req.name.as_deref() {
        let name = name.trim();
        if name.is_empty() || name.len() > MAX_ORG_NAME_LEN {
            return Err(ApiError::validation(
                "invalid organization name",
                vec![ErrorItem::batch("name", "1-100 characters required")],
            ));
        }
    }
    let changed = state
        .db
        .query(
            "UPDATE organizations SET \
             name = COALESCE(?, name), billing_email = COALESCE(?, billing_email), updated_at = ? \
             WHERE id = ?",
        )
        .bind(req.name.as_deref().map(str::trim))
        .bind(&req.billing_email)
        .bind(Dialect::now_rfc3339())
        .bind(&org_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    if changed.rows_affected() == 0 {
        return Err(ApiError::absent("organization not found"));
    }
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "organization_updated",
        Some("organization"),
        Some(&org_id),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /api/v1/orgs/{org_id} — dissolve the org (owner only). Members,
/// collections, grants, policies and the audit stream cascade away.
pub async fn delete_org(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let membership = require_org_member(&state, &org_id, &account.0).await?;
    if membership.role != "owner" {
        return Err(ApiError::forbidden(
            "only an owner can dissolve the organization",
        ));
    }
    let deleted = state
        .db
        .query("DELETE FROM organizations WHERE id = ?")
        .bind(&org_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    if deleted.rows_affected() == 0 {
        return Err(ApiError::absent("organization not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The org member roster (metadata only — role/status, never an envelope).
/// Shared by the account rail (`list_members`) and the DR-11 machine rail
/// (`machine_rail::list_members`), so both read identical data.
pub(super) async fn org_members_list(
    state: &AppState,
    org_id: &str,
) -> Result<Vec<MemberResponse>, ApiError> {
    let rows = state
        .db
        .query(
            "SELECT m.account_id, a.username, a.display_name, m.role, m.status, m.epoch, \
             (a.public_key IS NOT NULL) AS has_public_key, \
             (m.key_envelope IS NOT NULL) AS has_key_envelope, \
             m.invited_at, m.accepted_at, m.confirmed_at \
             FROM org_members m JOIN accounts a ON a.id = m.account_id \
             WHERE m.org_id = ? AND m.status != 'revoked' ORDER BY m.invited_at",
        )
        .bind(org_id)
        .fetch_all(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    // `expr IS NOT NULL` comes back as bool on PG and as an integer on
    // SQLite/MySQL — read both shapes.
    fn any_bool(row: &sqlx::any::AnyRow, col: &str) -> bool {
        match row.try_get::<bool, _>(col) {
            Ok(v) => v,
            Err(_) => row.get::<i64, _>(col) != 0,
        }
    }
    Ok(rows
        .iter()
        .map(|row| MemberResponse {
            account_id: row.get("account_id"),
            username: row.get("username"),
            display_name: row.get("display_name"),
            role: row.get("role"),
            status: row.get("status"),
            epoch: row.get("epoch"),
            has_public_key: any_bool(row, "has_public_key"),
            has_key_envelope: any_bool(row, "has_key_envelope"),
            invited_at: row.get("invited_at"),
            accepted_at: row.get("accepted_at"),
            confirmed_at: row.get("confirmed_at"),
        })
        .collect())
}

/// GET /api/v1/orgs/{org_id}/members — member roster (members only).
pub async fn list_members(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_org_member(&state, &org_id, &account.0).await?;
    let members = org_members_list(&state, &org_id).await?;
    Ok(Json(serde_json::json!({ "members": members })))
}

/// POST /api/v1/orgs/{org_id}/members — invite an account (owner/admin).
/// Step 1 of enrollment: the row starts as `invited`; no key material moves.
pub async fn invite_member(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
    Json(req): Json<InviteMemberRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    if !ASSIGNABLE_ROLES.contains(&req.role.as_str()) {
        return Err(ApiError::validation(
            "invalid role",
            vec![ErrorItem::batch(
                "role",
                format!("must be one of {}", ASSIGNABLE_ROLES.join("/")),
            )],
        ));
    }
    // Resolve the invitee (by account_id or username; exactly one required).
    let target_id: Option<String> = match (&req.account_id, &req.username) {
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
                vec![ErrorItem::batch(
                    "account_id",
                    "exactly one of account_id / username required",
                )],
            ))
        }
    };
    let Some(target_id) = target_id else {
        return Err(ApiError::absent("account not found"));
    };

    // Seats quota (0 = unlimited).
    let seats: Option<i64> = state
        .db
        .query_scalar("SELECT seats_limit FROM organizations WHERE id = ?")
        .bind(&org_id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let Some(seats) = seats else {
        return Err(ApiError::absent("organization not found"));
    };
    let live: i64 = state
        .db
        .query_scalar("SELECT COUNT(*) FROM org_members WHERE org_id = ? AND status != 'revoked'")
        .bind(&org_id)
        .fetch_one(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let existing = membership_of(&state, &org_id, &target_id).await?;
    if seats > 0 && existing.is_none() && live >= seats {
        return Err(ApiError::conflict("seat limit reached"));
    }

    let now = Dialect::now_rfc3339();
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
        Some(m) if m.status == "revoked" => {
            // Re-invite: a fresh enrollment cycle — stale envelopes must not
            // survive (the epoch they were sealed under may be rotated away).
            state
                .db
                .query(
                    "UPDATE org_members SET role = ?, status = 'invited', key_envelope = NULL, \
                     epoch = 0, invited_at = ?, accepted_at = NULL, confirmed_at = NULL, \
                     revoked_at = NULL, updated_at = ? \
                     WHERE org_id = ? AND account_id = ?",
                )
                .bind(&req.role)
                .bind(&now)
                .bind(&now)
                .bind(&org_id)
                .bind(&target_id)
                .execute(state.db.pool())
                .await
                .map_err(ApiError::internal)?;
        }
        Some(_) => {
            return Err(ApiError::conflict("account is already a member"));
        }
    }
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "member_invited",
        Some("member"),
        Some(&target_id),
        Some(serde_json::json!({ "role": req.role })),
    )
    .await?;
    // DR-9: the invitee's own clients learn about the invitation in real time
    // (metadata only — role and status, never an envelope).
    state.hub.publish_org_member_changed(
        &org_id,
        Some(&target_id),
        "member_invited",
        Some(&req.role),
        "invited",
        None,
    );
    // DR-10: the invitee gets an invitation mail (metadata only — org name
    // and role; never an envelope, key, or vault data). Fire-and-forget.
    if let Some(org_name) =
        sqlx::query_scalar::<_, String>("SELECT name FROM organizations WHERE id = ?")
            .bind(&org_id)
            .fetch_optional(state.db.pool())
            .await
            .unwrap_or(None)
    {
        crate::mail::dispatch_account_mail(
            &state,
            &target_id,
            crate::mail::org_invite_subject(&org_name),
            crate::mail::org_invite_body(&org_name, &req.role),
        )
        .await;
    }
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "account_id": target_id, "status": "invited" })),
    ))
}

/// POST /api/v1/orgs/{org_id}/members/accept — step 2a: the invitee accepts.
/// Their hosted `accounts.public_key` (MT-003) is the fingerprint anchor the
/// confirmer verifies out-of-band, so it must exist before accepting.
pub async fn accept_invite(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path(org_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let Some(membership) = membership_of(&state, &org_id, &account.0).await? else {
        return Err(ApiError::absent("invitation not found"));
    };
    if membership.status != "invited" {
        return Err(ApiError::conflict("no pending invitation for this account"));
    }
    // `IS NOT NULL` is bool on PG but an integer on SQLite/MySQL — read as i64.
    let has_key: i64 = state
        .db
        .query_scalar("SELECT public_key IS NOT NULL FROM accounts WHERE id = ?")
        .bind(&account.0)
        .fetch_one(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let has_key = has_key != 0;
    if !has_key {
        return Err(ApiError::validation(
            "account public key required",
            vec![ErrorItem::batch(
                "public_key",
                "host the account public key (PUT /accounts/{id}/public-key) before accepting",
            )],
        ));
    }
    let now = Dialect::now_rfc3339();
    state
        .db
        .query(
            "UPDATE org_members SET status = 'accepted', accepted_at = ?, updated_at = ? \
             WHERE org_id = ? AND account_id = ? AND status = 'invited'",
        )
        .bind(&now)
        .bind(&now)
        .bind(&org_id)
        .bind(&account.0)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "member_accepted",
        Some("member"),
        Some(&account.0),
        None,
    )
    .await?;
    // DR-9: the confirmer's clients learn the invitation was accepted, and the
    // accepter's own clients learn their membership moved.
    state.hub.publish_org_member_changed(
        &org_id,
        Some(&account.0),
        "member_accepted",
        Some(&membership.role),
        "accepted",
        None,
    );
    Ok(StatusCode::NO_CONTENT)
}

/// PUT /api/v1/orgs/{org_id}/members/{account_id}/confirm — step 2b: an
/// owner/admin, having verified the invitee's public-key fingerprint
/// out-of-band, uploads the org_key envelope sealed to that key.
pub async fn confirm_member(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, target_id)): Path<(String, String)>,
    Json(req): Json<ConfirmMemberRequest>,
) -> Result<StatusCode, ApiError> {
    require_org_admin(&state, &org_id, &account.0).await?;
    let envelope = decode_envelope("key_envelope", &req.key_envelope)?;
    let Some(target) = membership_of(&state, &org_id, &target_id).await? else {
        return Err(ApiError::absent("member not found"));
    };
    if target.status != "accepted" {
        return Err(ApiError::conflict(
            "member must accept the invitation before confirmation",
        ));
    }
    let epoch = org_key_epoch(&state, &org_id).await?;
    let now = Dialect::now_rfc3339();
    state
        .db
        .query(
            "UPDATE org_members SET status = 'confirmed', confirmed_at = ?, key_envelope = ?, \
             epoch = ?, updated_at = ? WHERE org_id = ? AND account_id = ? AND status = 'accepted'",
        )
        .bind(&now)
        .bind(envelope)
        .bind(epoch)
        .bind(&now)
        .bind(&org_id)
        .bind(&target_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "member_confirmed",
        Some("member"),
        Some(&target_id),
        Some(serde_json::json!({ "epoch": epoch })),
    )
    .await?;
    // DR-9: confirmation is the moment the newly enrolled account earns its own
    // org channel, so its clients are told to reconnect and re-subscribe.
    state.hub.publish_org_member_changed(
        &org_id,
        Some(&target_id),
        "member_confirmed",
        Some(&target.role),
        "confirmed",
        None,
    );
    Ok(StatusCode::NO_CONTENT)
}

/// PATCH /api/v1/orgs/{org_id}/members/{account_id} — change a member's role.
/// Owners set any role; admins may only move users/managers between
/// user/manager. The last owner cannot be demoted.
pub async fn update_member_role(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, target_id)): Path<(String, String)>,
    Json(req): Json<UpdateMemberRoleRequest>,
) -> Result<StatusCode, ApiError> {
    let actor = require_org_admin(&state, &org_id, &account.0).await?;
    if !ALL_ROLES.contains(&req.role.as_str()) {
        return Err(ApiError::validation(
            "invalid role",
            vec![ErrorItem::batch(
                "role",
                format!("must be one of {}", ALL_ROLES.join("/")),
            )],
        ));
    }
    let Some(target) = membership_of(&state, &org_id, &target_id).await? else {
        return Err(ApiError::absent("member not found"));
    };
    if target.status == "revoked" {
        return Err(ApiError::absent("member not found"));
    }
    let actor_is_owner = actor.role == "owner";
    if !actor_is_owner {
        let target_privileged = matches!(target.role.as_str(), "owner" | "admin");
        let grant_privileged = matches!(req.role.as_str(), "owner" | "admin" | "custom");
        if target_privileged || grant_privileged {
            return Err(ApiError::forbidden(
                "admins may only move members between user and manager",
            ));
        }
    }
    if target.role == "owner" && req.role != "owner" {
        let owners: i64 = state
            .db
            .query_scalar(
                "SELECT COUNT(*) FROM org_members \
                 WHERE org_id = ? AND role = 'owner' AND status = 'confirmed'",
            )
            .bind(&org_id)
            .fetch_one(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
        if owners <= 1 {
            return Err(ApiError::conflict("the last owner cannot be demoted"));
        }
    }
    state
        .db
        .query(
            "UPDATE org_members SET role = ?, updated_at = ? WHERE org_id = ? AND account_id = ?",
        )
        .bind(&req.role)
        .bind(Dialect::now_rfc3339())
        .bind(&org_id)
        .bind(&target_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "role_changed",
        Some("member"),
        Some(&target_id),
        Some(serde_json::json!({ "from": target.role, "to": req.role })),
    )
    .await?;
    // DR-9: a role change moves the affected member's effective permissions in
    // every collection, so their clients must re-resolve grants. Metadata only.
    state.hub.publish_org_member_changed(
        &org_id,
        Some(&target_id),
        "role_changed",
        Some(&req.role),
        &target.status,
        None,
    );
    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /api/v1/orgs/{org_id}/members/{account_id} — remove a member.
/// Removal rotates the org_key epoch (DR-2 forward secrecy): the envelope is
/// destroyed here and the remaining confirmed members are re-enveloped by an
/// owner client against the new epoch. The last owner cannot be removed.
pub async fn remove_member(
    State(state): State<AppState>,
    Extension(account): Extension<AccountId>,
    Path((org_id, target_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let actor = require_org_admin(&state, &org_id, &account.0).await?;
    let Some(target) = membership_of(&state, &org_id, &target_id).await? else {
        return Err(ApiError::absent("member not found"));
    };
    if target.status == "revoked" {
        return Err(ApiError::absent("member not found"));
    }
    if actor.role != "owner" && matches!(target.role.as_str(), "owner" | "admin") {
        return Err(ApiError::forbidden("admins cannot remove owners or admins"));
    }
    if target.role == "owner" {
        let owners: i64 = state
            .db
            .query_scalar(
                "SELECT COUNT(*) FROM org_members \
                 WHERE org_id = ? AND role = 'owner' AND status = 'confirmed'",
            )
            .bind(&org_id)
            .fetch_one(state.db.pool())
            .await
            .map_err(ApiError::internal)?;
        if owners <= 1 {
            return Err(ApiError::conflict("the last owner cannot be removed"));
        }
    }
    let now = Dialect::now_rfc3339();
    state
        .db
        .query(
            "UPDATE org_members SET status = 'revoked', revoked_at = ?, key_envelope = NULL, \
             epoch = 0, updated_at = ? WHERE org_id = ? AND account_id = ?",
        )
        .bind(&now)
        .bind(&now)
        .bind(&org_id)
        .bind(&target_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    // DR-2 forward secrecy: removal rotates the org_key epoch.
    state
        .db
        .query("UPDATE organizations SET key_epoch = key_epoch + 1, updated_at = ? WHERE id = ?")
        .bind(&now)
        .bind(&org_id)
        .execute(state.db.pool())
        .await
        .map_err(ApiError::internal)?;
    let new_epoch = org_key_epoch(&state, &org_id).await?;
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "member_revoked",
        Some("member"),
        Some(&target_id),
        None,
    )
    .await?;
    // DR-9: the removed member's clients drop their envelope (the server
    // destroyed it) and the remaining members learn the roster changed; the
    // org_key rotation itself travels on SyncVaultUpdate once they re-sync.
    state.hub.publish_org_member_changed(
        &org_id,
        Some(&target_id),
        "member_revoked",
        Some(&target.role),
        "revoked",
        None,
    );
    record_event(
        &state,
        &org_id,
        Some(&account.0),
        "key_rotated",
        Some("organization"),
        Some(&org_id),
        Some(serde_json::json!({ "epoch": new_epoch, "reason": "member_revoked" })),
    )
    .await?;
    Ok(Json(serde_json::json!({ "key_epoch": new_epoch })))
}
