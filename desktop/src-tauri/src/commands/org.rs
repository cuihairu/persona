//! Organization experience (MT-CLIENT-002): vault listing/switching, the
//! invitee invitation ceremony and read-only collection/member views.
//!
//! Token resolution follows the CLI discipline (fail closed): the
//! account-domain bearer (`account_token_store`) wins, the sync token is the
//! fallback; a missing credential is an explicit error, never an anonymous
//! request. The active vault target is persisted in the workspace settings
//! (`settings.active_vault`, same store as the CLI), so the desktop and the
//! CLI agree on which vault sync and future reads target. **Unlock-free
//! reads**: `org_vaults` / `org_collections` / `org_members` /
//! `org_invitation_preview` touch only the token and the settings row.

use anyhow::{anyhow, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use persona_core::multi_vault::{MultiVaultRegistry, OrgApiClient, VaultTarget};
use persona_core::sync::account_key::AccountKeyRepository;
use persona_core::Repository;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tauri::command;

use super::*;

/// One vault row of `org_vaults`: the personal vault plus the orgs the
/// account belongs to, projected for the vault switcher.
#[derive(Debug, Clone, Serialize)]
pub struct OrgVaultView {
    /// Vault selector (`personal` or the org id).
    pub id: String,
    /// `personal` or the org id (same value as `id`; kept for symmetry with
    /// the CLI selector vocabulary).
    pub selector: String,
    pub name: String,
    /// `personal` / `family` / `team` / `enterprise`.
    pub kind: String,
    /// The caller's org role (`owner` / `admin` / `manager` / `user`), or
    /// empty for the personal vault.
    pub my_role: String,
    /// Enrollment key state (`confirmed` / `accepted` / `invited`), or
    /// `confirmed` for the personal vault (its key always exists locally).
    pub my_status: String,
    pub active: bool,
}

/// One collection row of `org_collections` with the caller's effective
/// permission. Read-only by design; grants are never written from this surface.
#[derive(Debug, Clone, Serialize)]
pub struct OrgCollectionView {
    pub id: String,
    pub name: String,
    /// `read_only` / `hide_passwords` / `manage`.
    pub permission: String,
}

/// One member row of `org_members` with the enrollment state (for the
/// out-of-band ceremony: `has_public_key` means the fingerprint anchor is
/// hosted, `has_key_envelope` means the org_key envelope was sealed).
#[derive(Debug, Clone, Serialize)]
pub struct OrgMemberView {
    pub account_id: String,
    pub username: String,
    pub display_name: Option<String>,
    pub role: String,
    pub status: String,
    pub has_public_key: bool,
    pub has_key_envelope: bool,
    pub invited_at: Option<String>,
    pub accepted_at: Option<String>,
    pub confirmed_at: Option<String>,
}

/// The invitee's preview card (`org_invitation_preview`): the org identity
/// plus the fingerprint of the locally hosted account public key — the anchor
/// the confirming owner/admin verifies out-of-band before sealing the
/// envelope. Built only when the anchor exists locally; otherwise the command
/// refuses (fail closed, never an anchorless accept).
#[derive(Debug, Clone, Serialize)]
pub struct OrgInvitationPreview {
    pub org_id: String,
    pub org_name: String,
    pub kind: String,
    pub my_role: String,
    pub my_status: String,
    pub account_id: String,
    pub fingerprint: String,
}

/// Return of `org_accept_invite`: the accept landed server-side (step 2a of
/// the two-step enrollment); the membership is now `accepted` and awaits an
/// owner/admin's `confirm` (step 2b).
#[derive(Debug, Clone, Serialize)]
pub struct OrgAcceptOutcome {
    pub org_id: String,
    pub org_name: String,
    /// `accepted` after this call.
    pub my_status: String,
}

/// Return of `org_confirm_member` (owner/admin side, step 2b): the org_key
/// envelope was sealed to the (out-of-band verified) member public key and
/// uploaded. Only ciphertext ever crossed the wire.
#[derive(Debug, Clone, Serialize)]
pub struct OrgConfirmMemberOutcome {
    pub org_id: String,
    pub org_name: String,
    pub member_account_id: String,
    pub member_username: String,
}

// ---------------------------------------------------------------------------
// Shared assembly (no #[command] boundary: helpers return plain Result)
// ---------------------------------------------------------------------------

/// Resolve `(server_url, token)` for the org surface: account token first,
/// sync token as the fallback (the server org API is account-bound; a static
/// sync token gets the uniform 401). A blank value counts as missing, and
/// missing both is an explicit error — never an anonymous request.
async fn org_connection(state: &State<'_, AppState>) -> Result<(String, String)> {
    let db_path = require_db_path(state)
        .await
        .ok_or_else(|| anyhow!("Database path unavailable. Initialize the service first."))?;
    let sync_config = read_sync_config(state, &db_path)
        .await
        .ok_or_else(|| anyhow!("Sync server URL is not configured"))?;
    let server_url = sync_config.server_url.trim().to_string();
    if server_url.is_empty() {
        return Err(anyhow!("Sync server URL is not configured"));
    }
    let token = state
        .account_token_store
        .get(&db_path)
        .map_err(|e| anyhow!("OS keyring read failed: {e}"))?
        .filter(|t| !t.trim().is_empty())
        .or_else(|| {
            state
                .token_store
                .get(&db_path)
                .ok()
                .flatten()
                .filter(|t| !t.trim().is_empty())
        })
        .ok_or_else(|| {
            anyhow!("org_not_authenticated: sign in to an account first (no account or sync token)")
        })?;
    Ok((server_url, token))
}

async fn org_client(state: &State<'_, AppState>) -> Result<OrgApiClient> {
    let (server_url, token) = org_connection(state).await?;
    OrgApiClient::new(&server_url, &token).map_err(|e| anyhow!("org_api_unavailable: {e}"))
}

/// Read the active vault target from the workspace settings (unlock-free; a
/// missing row or unset value means personal; a malformed stored selector is
/// an error, never a silent fallback).
async fn read_active_target(db: &Database, workspace_path: &str) -> Result<VaultTarget> {
    let settings = WorkspaceRepository::new(db.clone())
        .find_by_path(workspace_path)
        .await
        .map_err(|e| anyhow!("org_state_failed: failed to load workspace: {e}"))?
        .and_then(|ws| ws.settings.active_vault);
    match settings {
        None => Ok(VaultTarget::Personal),
        Some(raw) => VaultTarget::from_selector_header(&raw).map_err(|e| {
            anyhow!("org_state_corrupted: stored active vault selector is invalid: {e}")
        }),
    }
}

/// Persist the active vault target. Fails closed when there is no workspace
/// row to attach the selection to.
async fn write_active_target(
    db: &Database,
    workspace_path: &str,
    target: &VaultTarget,
) -> Result<()> {
    let mut ws = WorkspaceRepository::new(db.clone())
        .find_by_path(workspace_path)
        .await
        .map_err(|e| anyhow!("org_state_failed: failed to load workspace: {e}"))?
        .ok_or_else(|| anyhow!("org_state_unavailable: no workspace found for this vault"))?;
    ws.settings.active_vault = Some(target.selector_header());
    ws.touch();
    WorkspaceRepository::new(db.clone())
        .update(&ws)
        .await
        .map_err(|e| anyhow!("org_state_failed: failed to persist the active vault: {e}"))?;
    Ok(())
}

/// SHA-256 fingerprint of a 32-byte public key, grouped in 4-hex blocks for
/// out-of-band reading.
fn fingerprint(public_key: &[u8; 32]) -> String {
    let digest = Sha256::digest(public_key);
    let hex = hex::encode(digest);
    let mut out = String::with_capacity(hex.len() + 15);
    for (i, chunk) in hex.as_bytes().chunks(4).enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(std::str::from_utf8(chunk).expect("hex is ascii"));
    }
    out
}

/// The local account public key (the enrollment fingerprint anchor). Unlock-free:
/// `account_keys.public_key` is a public value. Fail closed when the account
/// binding or the hosted key is missing.
async fn account_public_key(db: &Database, workspace_path: &str) -> Result<(String, [u8; 32])> {
    let binding = WorkspaceRepository::new(db.clone())
        .find_by_path(workspace_path)
        .await
        .map_err(|e| anyhow!("org_state_failed: failed to load workspace: {e}"))?
        .and_then(|ws| ws.settings.account)
        .ok_or_else(|| {
            anyhow!("org_no_account_binding: this vault is not bound to an account; bind one first")
        })?;
    let row = AccountKeyRepository::new(db.clone())
        .find_by_account(&binding.account_id)
        .await
        .map_err(|e| anyhow!("org_state_failed: failed to read the account key: {e}"))?
        .ok_or_else(|| {
            anyhow!(
                "org_no_account_key: the account public key is not initialized on this device; \
                 host it before accepting (the confirmer verifies its fingerprint)"
            )
        })?;
    let public: [u8; 32] = row
        .public_key
        .try_into()
        .map_err(|_| anyhow!("org_state_corrupted: account_keys.public_key is not 32 bytes"))?;
    Ok((binding.account_id, public))
}

async fn open_db_for(state: &State<'_, AppState>) -> Result<(String, Database, String)> {
    let db_path = require_db_path(state)
        .await
        .ok_or_else(|| anyhow!("Database path unavailable. Initialize the service first."))?;
    let db = Database::from_file(&db_path)
        .await
        .map_err(|e| anyhow!("org_state_failed: failed to open vault database: {e}"))?;
    db.migrate()
        .await
        .map_err(|e| anyhow!("org_state_failed: failed to migrate vault database: {e}"))?;
    let workspace_path = workspace_path_for_db_path(&db_path);
    Ok((db_path, db, workspace_path))
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

/// The vault switcher data: the personal vault plus the orgs the account
/// belongs to, each with its key state and the active marker. Unlock-free.
#[command]
pub async fn org_vaults(
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<Vec<OrgVaultView>>, String> {
    let client = match org_client(&state).await {
        Ok(client) => client,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    let (_db_path, db, workspace_path) = match open_db_for(&state).await {
        Ok(v) => v,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    let active = match read_active_target(&db, &workspace_path).await {
        Ok(t) => t,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    let orgs = match client.list_orgs().await {
        Ok(orgs) => orgs,
        Err(e) => {
            let msg = e.to_string();
            let msg = if msg.contains("HTTP 401") {
                "org_not_authenticated: the stored credential was rejected (HTTP 401); sign in again"
                    .to_string()
            } else {
                msg
            };
            return Ok(ApiResponse::error(msg));
        }
    };

    let mut vaults = Vec::with_capacity(orgs.len() + 1);
    vaults.push(OrgVaultView {
        id: "personal".to_string(),
        selector: "personal".to_string(),
        name: "Personal vault".to_string(),
        kind: "personal".to_string(),
        my_role: String::new(),
        my_status: "confirmed".to_string(),
        active: active == VaultTarget::Personal,
    });
    for org in orgs {
        let selector = format!("org:{}", org.id);
        vaults.push(OrgVaultView {
            id: org.id.clone(),
            selector: selector.clone(),
            name: org.name,
            kind: org.kind,
            my_role: org.my_role,
            my_status: org.my_status,
            active: VaultTarget::from_selector_header(&selector)
                .map(|t| t == active)
                .unwrap_or(false),
        });
    }
    Ok(ApiResponse::success(vaults))
}

/// Switch the active vault target. `personal` always exists; an org target is
/// verified against the server (confirmed membership in an active org) before
/// the selection is persisted — a wrong id, a stale token or a
/// not-yet-confirmed membership refuses and the stored selection is left
/// untouched.
#[command]
pub async fn org_switch_vault(
    target: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<bool>, String> {
    let target = target.trim();
    let target = if target.eq_ignore_ascii_case("personal") {
        VaultTarget::Personal
    } else {
        match VaultTarget::org(target) {
            Ok(t) => t,
            Err(e) => return Ok(ApiResponse::error(e.to_string())),
        }
    };
    let (_db_path, db, workspace_path) = match open_db_for(&state).await {
        Ok(v) => v,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    let current = match read_active_target(&db, &workspace_path).await {
        Ok(t) => t,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    if current == target {
        return Ok(ApiResponse::success(true));
    }

    // Verify org targets against the server before persisting anything.
    if let VaultTarget::Org { org_id } = &target {
        let client = match org_client(&state).await {
            Ok(c) => c,
            Err(e) => return Ok(ApiResponse::error(e.to_string())),
        };
        let orgs = match client.list_orgs().await {
            Ok(o) => o,
            Err(e) => return Ok(ApiResponse::error(e.to_string())),
        };
        let Some(org) = orgs.iter().find(|o| &o.id == org_id) else {
            return Ok(ApiResponse::error(format!(
                "org_not_a_member: {org_id} is not in your organizations"
            )));
        };
        if org.my_status != "confirmed" {
            return Ok(ApiResponse::error(format!(
                "org_membership_not_confirmed: membership in {} is {}; complete the enrollment first",
                org.name, org.my_status
            )));
        }
        if org.status != "active" {
            return Ok(ApiResponse::error(format!(
                "org_not_active: organization {} is {}; it cannot be switched to",
                org.name, org.status
            )));
        }
    }

    match write_active_target(&db, &workspace_path, &target).await {
        Ok(()) => Ok(ApiResponse::success(true)),
        Err(e) => Ok(ApiResponse::error(e.to_string())),
    }
}

/// Read-only collections of an org with the caller's effective permission.
#[command]
pub async fn org_collections(
    org_id: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<Vec<OrgCollectionView>>, String> {
    let target = match VaultTarget::org(org_id.trim()) {
        Ok(t) => t,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    let VaultTarget::Org { org_id } = target else {
        unreachable!("VaultTarget::org always yields Org")
    };
    let client = match org_client(&state).await {
        Ok(c) => c,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    match client.list_collections(&org_id).await {
        Ok(cols) => Ok(ApiResponse::success(
            cols.into_iter()
                .map(|c| OrgCollectionView {
                    id: c.id,
                    name: c.name,
                    permission: c.my_permission.label().to_string(),
                })
                .collect(),
        )),
        Err(e) => Ok(ApiResponse::error(e.to_string())),
    }
}

/// The org member roster with the enrollment state. Read-only.
#[command]
pub async fn org_members(
    org_id: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<Vec<OrgMemberView>>, String> {
    let target = match VaultTarget::org(org_id.trim()) {
        Ok(t) => t,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    let VaultTarget::Org { org_id } = target else {
        unreachable!("VaultTarget::org always yields Org")
    };
    let client = match org_client(&state).await {
        Ok(c) => c,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    match client.list_members(&org_id).await {
        Ok(members) => Ok(ApiResponse::success(
            members
                .into_iter()
                .map(|m| OrgMemberView {
                    account_id: m.account_id,
                    username: m.username,
                    display_name: m.display_name,
                    role: m.role,
                    status: m.status,
                    has_public_key: m.has_public_key,
                    has_key_envelope: m.has_key_envelope,
                    invited_at: m.invited_at,
                    accepted_at: m.accepted_at,
                    confirmed_at: m.confirmed_at,
                })
                .collect(),
        )),
        Err(e) => Ok(ApiResponse::error(e.to_string())),
    }
}

/// The invitee's invitation preview: the org identity plus the fingerprint of
/// the locally hosted account public key. Fail closed: no local anchor, no
/// preview — the UI cannot start the ceremony blind.
#[command]
pub async fn org_invitation_preview(
    org_id: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<OrgInvitationPreview>, String> {
    let target = match VaultTarget::org(org_id.trim()) {
        Ok(t) => t,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    let VaultTarget::Org { org_id } = target else {
        unreachable!("VaultTarget::org always yields Org")
    };
    let client = match org_client(&state).await {
        Ok(c) => c,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    let org = match client.get_org(&org_id).await {
        Ok(o) => o,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    let (_db_path, db, workspace_path) = match open_db_for(&state).await {
        Ok(v) => v,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    let (account_id, public_key) = match account_public_key(&db, &workspace_path).await {
        Ok(v) => v,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    Ok(ApiResponse::success(OrgInvitationPreview {
        org_id: org.id,
        org_name: org.name,
        kind: org.kind,
        my_role: org.my_role,
        my_status: org.my_status,
        account_id,
        fingerprint: fingerprint(&public_key),
    }))
}

/// The invitee's accept (step 2a of the two-step enrollment). The fingerprint
/// ceremony has already run in the UI (`org_invitation_preview`); this
/// command performs the server write. Idempotent statuses (`confirmed` /
/// `accepted`) return the current state without redoing a write.
#[command]
pub async fn org_accept_invite(
    org_id: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<OrgAcceptOutcome>, String> {
    let target = match VaultTarget::org(org_id.trim()) {
        Ok(t) => t,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    let VaultTarget::Org { org_id } = target else {
        unreachable!("VaultTarget::org always yields Org")
    };
    let client = match org_client(&state).await {
        Ok(c) => c,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    let org = match client.get_org(&org_id).await {
        Ok(o) => o,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    match org.my_status.as_str() {
        // Idempotent re-run: report the truth instead of redoing a write.
        "confirmed" => {
            return Ok(ApiResponse::error(
                "already confirmed: no pending invitation to accept".to_string(),
            ))
        }
        "accepted" => {
            return Ok(ApiResponse::success(OrgAcceptOutcome {
                org_id: org.id,
                org_name: org.name,
                my_status: "accepted".to_string(),
            }))
        }
        "invited" => {}
        other => {
            return Ok(ApiResponse::error(format!(
                "org_membership_state_unexpected: membership status {other:?} cannot accept an invitation"
            )))
        }
    }
    match client.accept_invite(&org_id).await {
        Ok(()) => Ok(ApiResponse::success(OrgAcceptOutcome {
            org_id: org.id,
            org_name: org.name,
            my_status: "accepted".to_string(),
        })),
        Err(e) => Ok(ApiResponse::error(e.to_string())),
    }
}

/// The owner/admin's confirm (step 2b): seal the local org_key envelope to
/// the (out-of-band verified) member public key and upload it. The member
/// must have accepted first, and the caller must be a confirmed owner/admin.
/// Requires an unlocked vault (the org_key lives in the local registry).
#[command]
pub async fn org_confirm_member(
    org_id: String,
    member_account_id: String,
    member_public_key: String,
    state: State<'_, AppState>,
) -> std::result::Result<ApiResponse<OrgConfirmMemberOutcome>, String> {
    if let Some(message) = require_unlocked(&state).await {
        return Ok(ApiResponse::error(message));
    }
    let target = match VaultTarget::org(org_id.trim()) {
        Ok(t) => t,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    let VaultTarget::Org { org_id } = target else {
        unreachable!("VaultTarget::org always yields Org")
    };
    let member_account_id = member_account_id.trim().to_string();
    if member_account_id.is_empty() {
        return Ok(ApiResponse::error(
            "member_account_id must not be empty".to_string(),
        ));
    }
    let member_key = match parse_public_key(&member_public_key) {
        Ok(k) => k,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    let client = match org_client(&state).await {
        Ok(c) => c,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };

    // Verify the org and the member state before touching any key material.
    let org = match client.get_org(&org_id).await {
        Ok(o) => o,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    if !matches!(org.my_role.as_str(), "owner" | "admin") {
        return Ok(ApiResponse::error(format!(
            "org_forbidden: confirming a member requires an owner or admin role (yours: {})",
            org.my_role
        )));
    }
    if org.my_status != "confirmed" {
        return Ok(ApiResponse::error(format!(
            "org_membership_not_confirmed: your membership in {} is {}; only confirmed members manage enrollment",
            org.name, org.my_status
        )));
    }
    let members = match client.list_members(&org_id).await {
        Ok(m) => m,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    let Some(member) = members.iter().find(|m| m.account_id == member_account_id) else {
        return Ok(ApiResponse::error(format!(
            "org_member_not_found: {member_account_id} is not a member of {org_id}"
        )));
    };
    if member.status != "accepted" {
        return Ok(ApiResponse::error(format!(
            "org_member_not_accepted: {} has status {}; they must accept the invitation first",
            member.username, member.status
        )));
    }

    // The org key material: unlock (done above), open the account keypair,
    // mount the org vaults. A stale envelope (rotated org_key awaiting
    // re-envelope) refuses via the registry's forward-secrecy gate. The
    // service lock is held only for the keypair open — never across the
    // network mount.
    let (_db_path, db, workspace_path) = match open_db_for(&state).await {
        Ok(v) => v,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    let binding =
        match WorkspaceRepository::new(db.clone())
            .find_by_path(&workspace_path)
            .await
        {
            Ok(Some(ws)) => match ws.settings.account {
                Some(b) => b,
                None => return Ok(ApiResponse::error(
                    "org_no_account_binding: this vault is not bound to an account; bind one first"
                        .to_string(),
                )),
            },
            Ok(None) => {
                return Ok(ApiResponse::error(
                    "org_state_unavailable: no workspace found for this vault".to_string(),
                ))
            }
            Err(e) => {
                return Ok(ApiResponse::error(format!(
                    "org_state_failed: failed to load workspace: {e}"
                )))
            }
        };
    let keypair = {
        let service_guard = state.service.lock().await;
        let service = match service_guard.as_ref() {
            Some(s) => s,
            None => return Ok(ApiResponse::error("Service not initialized".to_string())),
        };
        match service.open_account_keypair(&binding.account_id).await {
            Ok(Some(k)) => k,
            Ok(None) => {
                return Ok(ApiResponse::error(
                    "org_no_account_key: the account keypair is not initialized on this device"
                        .to_string(),
                ))
            }
            Err(e) => {
                return Ok(ApiResponse::error(format!(
                    "org_state_failed: failed to open the account keypair: {e}"
                )))
            }
        }
    };
    let mut registry = match MultiVaultRegistry::new(&binding.account_id) {
        Ok(r) => r,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    if let Err(e) = client
        .mount_joined_orgs(&mut registry, keypair.secret_bytes())
        .await
    {
        return Ok(ApiResponse::error(e.to_string()));
    }
    let org_key = match registry.org_key_for_sync(&VaultTarget::Org {
        org_id: org_id.clone(),
    }) {
        Ok(Some(k)) => *k,
        Ok(None) => {
            return Ok(ApiResponse::error(format!(
                "org_vault_unavailable: org vault {org_id} is not mounted"
            )))
        }
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };

    let envelope = match persona_core::sync::envelope::seal_group_key(&org_key, &member_key) {
        Ok(e) => e,
        Err(e) => return Ok(ApiResponse::error(e.to_string())),
    };
    let envelope_b64 = B64.encode(&envelope);
    match client
        .confirm_member(&org_id, &member_account_id, &envelope_b64)
        .await
    {
        Ok(()) => Ok(ApiResponse::success(OrgConfirmMemberOutcome {
            org_id: org.id,
            org_name: org.name,
            member_account_id,
            member_username: member.username.clone(),
        })),
        Err(e) => Ok(ApiResponse::error(e.to_string())),
    }
}

/// Parse a confirmer-supplied account public key: 64-char hex or base64
/// STANDARD of 32 bytes. Anything else is an error — never truncated or
/// zero-padded (a wrong key would seal the envelope to an attacker).
fn parse_public_key(raw: &str) -> Result<[u8; 32]> {
    let raw = raw.trim();
    let bytes = if raw.len() == 64 && raw.chars().all(|c| c.is_ascii_hexdigit()) {
        hex::decode(raw).map_err(|_| anyhow!("malformed public key (bad hex)"))?
    } else {
        base64::engine::general_purpose::STANDARD
            .decode(raw.as_bytes())
            .map_err(|_| anyhow!("malformed public key (expected 64-char hex or base64)"))?
    };
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
        anyhow!(
            "malformed public key: expected 32 bytes, got {}",
            bytes.len()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_grouped_sha256_hex() {
        let key = [0xABu8; 32];
        let fp = fingerprint(&key);
        let digest = hex::encode(Sha256::digest(key));
        // 16 groups of 4 hex chars separated by 15 spaces.
        assert_eq!(fp.len(), digest.len() + 15);
        assert_eq!(fp.chars().filter(|c| *c == ' ').count(), 15);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit() || c == ' '));
    }

    #[test]
    fn parse_public_key_round_trips_hex_and_base64() {
        let key = [0x42u8; 32];
        assert_eq!(parse_public_key(&hex::encode(key)).unwrap(), key);
        assert_eq!(
            parse_public_key(&base64::engine::general_purpose::STANDARD.encode(key)).unwrap(),
            key
        );
    }

    #[test]
    fn parse_public_key_rejects_junk_fail_closed() {
        for bad in [
            "",
            "zz",
            &"a".repeat(63),
            &"a".repeat(65),
            &"0".repeat(62),
            &"z".repeat(64),
        ] {
            assert!(parse_public_key(bad).is_err(), "{bad:?} must be rejected");
        }
    }
}
