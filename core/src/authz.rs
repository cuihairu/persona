//! Unified authorization entry point (architecture correction batch 1): the
//! action vocabulary, principal/resource/context, and pure policy decisions.
//! [`authorize`] is the single policy decision point — authorization checks
//! previously scattered across four sites (the core sensitive-operation gate,
//! Connect token scope filtering, SSH Agent signing policy, CLI export
//! confirmation) now take their ruling from here and each map it onto the
//! existing observable behavior (error variants / the 404 shape of
//! empty-None / failure packages / cancel prompts).
//!
//! Boundaries (no existing mechanism is loosened):
//! - Stateful gates stay out of the pure functions — session lock, auto-lock,
//!   and sensitive re-authentication are still guarded by
//!   `ensure_sensitive_operation_allowed`; token revocation and table lookups
//!   remain in the service layer; host rules / rate limits / confirmation
//!   counts remain in the agent's `PolicyEnforcer`. This module only answers
//!   "may this principal perform this action on this resource, or is
//!   interactive fulfillment required?"
//! - [`AuthzDecision::InteractionRequired`] means the policy allows but the
//!   calling edge must fulfill it (CLI confirmation, desktop dialog, agent
//!   approval/biometrics); until fulfillment completes it counts as
//!   unauthorized. Non-interactive contexts are refused outright
//!   (fail-closed) and never produce "waiting for a confirmation that will
//!   never come".
//! - The verb model is unified as read/use/export/sign plus the local write
//!   surface create/update/delete (`V1-AUTHZ-001`): a Connect token can be
//!   granted `read`/`use` (the `validate` at creation time restricts the
//!   subset, see `ConnectTokenScope::validate`); export/sign — and every
//!   write action — are always refused for tokens (not Connect verbs; the
//!   Connect write surface is deliberately undecided); an agent key's only
//!   capability is signing; a local session's export always requires explicit
//!   confirmation, while its write actions are plain Allowed (stateful gating
//!   stays in the service layer).

use crate::connect::token::{ConnectTokenScope, ConnectVerb};

use crate::models::CredentialType;

use crate::{PersonaError, Result};

use uuid::Uuid;

/// Convert a ruling into a domain error: `Denied` →
/// [`PersonaError::Forbidden`] (identity already established but the action is
/// out of scope, distinct from authentication failure); `Allowed` /
/// `InteractionRequired` pass through — the latter is fulfilled at the calling
/// edge (confirmation dialog), and fulfillment failure is reported by the
/// caller, not converted here.
pub fn denied_error(decision: &AuthzDecision) -> Option<PersonaError> {
    match decision {
        AuthzDecision::Denied { reason } => Some(PersonaError::Forbidden(format!(
            "operation denied: {reason}"
        ))),
        _ => None,
    }
}

/// The backup-management ruling (`V1-AUTHZ-011`): creating/pushing a whole-
/// vault backup, restoring the vault from one, and deleting a server-side
/// backup version are each judged as the corresponding write action on
/// [`AuthzResource::Backup`]. Pure by design — the backup faces deliberately
/// work from the lock screen (the S5 self-rescue scenario), where no service
/// (and no stateful gate) exists, so the calling edge consults this ruling
/// directly before touching the vault or any backup: a denied principal never
/// reaches a side effect, and the local face is fulfilled without prompting.
pub fn ensure_backup_management_as(
    principal: &AuthzPrincipal,
    ctx: AuthzContext,
    action: AuthzAction,
) -> Result<()> {
    match denied_error(&authorize(principal, &AuthzResource::Backup, action, &ctx)) {
        Some(err) => Err(err.into()),
        None => Ok(()),
    }
}

/// The local-face convenience of [`ensure_backup_management_as`]: the
/// desktop/CLI backup edges always act as [`AuthzPrincipal::LocalSession`]
/// in the [`AuthzContext::LOCAL`] context.
pub fn ensure_backup_management_allowed(action: AuthzAction) -> Result<()> {
    ensure_backup_management_as(&AuthzPrincipal::LocalSession, AuthzContext::LOCAL, action)
}

/// The sync-management ruling (`V1-AUTHZ-013`): authorizing a device into
/// the E2EE sync group, revoking one, and rotating the group key are each
/// judged as the corresponding write action on [`AuthzResource::Sync`].
/// Pure like [`ensure_backup_management_as`] — the admin surfaces run
/// outside the service (the admin API client talks to the sync server
/// directly), so the calling edge consults this ruling before any local or
/// remote state changes: a data-plane credential (connect token) can never
/// trigger a membership or key-material change.
pub fn ensure_sync_management_as(
    principal: &AuthzPrincipal,
    ctx: AuthzContext,
    action: AuthzAction,
) -> Result<()> {
    match denied_error(&authorize(principal, &AuthzResource::Sync, action, &ctx)) {
        Some(err) => Err(err.into()),
        None => Ok(()),
    }
}

/// The local-face convenience of [`ensure_sync_management_as`]: the
/// desktop/CLI sync admin edges always act as [`AuthzPrincipal::LocalSession`]
/// in the [`AuthzContext::LOCAL`] context.
pub fn ensure_sync_management_allowed(action: AuthzAction) -> Result<()> {
    ensure_sync_management_as(&AuthzPrincipal::LocalSession, AuthzContext::LOCAL, action)
}

/// The single policy decision point.
pub fn authorize(
    principal: &AuthzPrincipal,
    resource: &AuthzResource,
    action: AuthzAction,
    ctx: &AuthzContext,
) -> AuthzDecision {
    match principal {
        AuthzPrincipal::LocalSession => authorize_local(resource, action, ctx),
        AuthzPrincipal::ConnectToken { scope } => authorize_token(scope, resource, action),
        AuthzPrincipal::AgentKey { .. } => authorize_agent_key(principal, resource, action, ctx),
    }
}

#[cfg(test)]
mod tests;

mod collection;
mod rules;
mod tiers;
mod vocabulary;

pub use collection::{authorize_with_collection, CollectionPermission};
use rules::{authorize_agent_key, authorize_local, authorize_token};
pub use tiers::*;
pub use vocabulary::*;
