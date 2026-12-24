//! Organization collection RBAC enforcement (`MT-CLIENT-001`, DR-3):
//! `read_only` / `hide_passwords` / `manage` adjudication layered on top of the
//! unified [`super::authorize`] policy decision point.
//!
//! Composition rule: a collection grant can **narrow** a base ruling, never
//! widen it. `authorize_with_collection` evaluates the base [`super::authorize`]
//! first and returns its `Denied` unchanged; only non-denied base rulings are
//! filtered by the collection permission's action matrix.
//!
//! Action mapping on Persona's [`AuthzResource`] / [`AuthzAction`] vocabulary:
//! - [`AuthzAction::Read`] on [`AuthzResource::Credential`] is the reveal path
//!   (`service::credentials::access` returns decrypted `CredentialData`).
//! - [`AuthzAction::Copy`] on `Credential` is the clipboard copy path.
//! - [`AuthzAction::Use`] on `Credential` / `Passkey` is autofill / passkey
//!   assertion (fill without revealing the secret in the UI).
//! - [`AuthzAction::Sign`] on `SshKey` is signing in place (never exports the
//!   private key); `SshKey` `Read`/`Copy`/`Export` disclose key material.
//! - [`AuthzResource::Vault`] `Read` and `Identity` `Read` are item/collection
//!   metadata listing (titles, ids), not password reveal.

use super::rules::resource_label;
use super::*;

/// Collection-level permission granted to a member or group (`collection_access`).
///
/// Variant declaration order **is** the strength ladder — identical to the
/// server's `effective_permission` (`manage` > `hide_passwords` > `read_only`),
/// so derived `Ord` / `Iterator::max` merges member and group grants exactly
/// like the server does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CollectionPermission {
    /// View/use items in the collection, no create/edit/delete or export.
    ReadOnly,
    /// Autofill/use allowed; password reveal, copy, export and edits denied.
    HidePasswords,
    /// Full collection management (still bounded by the principal's base policy).
    Manage,
}

impl CollectionPermission {
    /// Wire/label form used by `collection_access.permission` and the org API.
    pub const fn label(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::HidePasswords => "hide_passwords",
            Self::Manage => "manage",
        }
    }

    /// Parse a wire permission string (fail-closed: unknown values → `None`).
    pub fn from_label(raw: &str) -> Option<Self> {
        match raw {
            "read_only" => Some(Self::ReadOnly),
            "hide_passwords" => Some(Self::HidePasswords),
            "manage" => Some(Self::Manage),
            _ => None,
        }
    }

    /// Effective permission on a collection for a member, mirroring the
    /// server's `effective_permission` (`server/src/api/orgs/collections.rs`):
    /// - absent (`None` status) or `revoked` membership → `None` (invisible);
    /// - `confirmed` `owner`/`admin` → implicit `manage`;
    /// - otherwise the strongest of direct member + group grants (`max` on the
    ///   strength ladder), or `None` when there is no grant.
    pub fn effective(
        member_status: &str,
        role: &str,
        grants: impl IntoIterator<Item = CollectionPermission>,
    ) -> Option<Self> {
        if !matches!(member_status, "invited" | "accepted" | "confirmed") {
            return None;
        }
        if member_status == "confirmed" && matches!(role, "owner" | "admin") {
            return Some(Self::Manage);
        }
        grants.into_iter().max()
    }

    /// Judge `action` on `resource` under this collection permission, composed
    /// with the principal/context base ruling (never loosens the base ruling).
    pub fn authorize(
        self,
        principal: &AuthzPrincipal,
        resource: &AuthzResource,
        action: AuthzAction,
        ctx: &AuthzContext,
    ) -> AuthzDecision {
        authorize_with_collection(principal, resource, action, ctx, self)
    }
}

/// Judge `action` on `resource` for `principal` in `ctx`, intersected with the
/// caller's effective collection permission (`read_only` / `hide_passwords` /
/// `manage`). See module docs for the exact action matrix.
pub fn authorize_with_collection(
    principal: &AuthzPrincipal,
    resource: &AuthzResource,
    action: AuthzAction,
    ctx: &AuthzContext,
    permission: CollectionPermission,
) -> AuthzDecision {
    let base = authorize(principal, resource, action, ctx);
    if matches!(base, AuthzDecision::Denied { .. }) {
        return base;
    }

    if permission == CollectionPermission::Manage {
        return base;
    }

    let allowed = match resource {
        // Collection/vault management (backup, sync group) is never a collection
        // member capability; vault-level listing (`Vault` + `Read`) is.
        AuthzResource::Backup | AuthzResource::Sync => false,
        AuthzResource::Vault => matches!(action, AuthzAction::Read),
        AuthzResource::Identity { .. } => match permission {
            CollectionPermission::ReadOnly => {
                matches!(
                    action,
                    AuthzAction::Read | AuthzAction::Copy | AuthzAction::Use
                )
            }
            CollectionPermission::HidePasswords => {
                matches!(action, AuthzAction::Read | AuthzAction::Use)
            }
            CollectionPermission::Manage => true,
        },
        AuthzResource::Credential { .. } => match permission {
            CollectionPermission::ReadOnly => {
                matches!(
                    action,
                    AuthzAction::Read | AuthzAction::Copy | AuthzAction::Use
                )
            }
            CollectionPermission::HidePasswords => matches!(action, AuthzAction::Use),
            CollectionPermission::Manage => true,
        },
        AuthzResource::Passkey { .. } => match permission {
            CollectionPermission::ReadOnly | CollectionPermission::HidePasswords => {
                matches!(action, AuthzAction::Use)
            }
            CollectionPermission::Manage => true,
        },
        AuthzResource::SshKey { .. } => match permission {
            CollectionPermission::ReadOnly => {
                matches!(
                    action,
                    AuthzAction::Read | AuthzAction::Copy | AuthzAction::Use | AuthzAction::Sign
                )
            }
            CollectionPermission::HidePasswords => {
                matches!(action, AuthzAction::Use | AuthzAction::Sign)
            }
            CollectionPermission::Manage => true,
        },
    };

    if allowed {
        base
    } else {
        AuthzDecision::Denied {
            reason: format!(
                "collection permission '{}' denies '{}' on {}",
                permission.label(),
                action.label(),
                resource_label(resource),
            ),
        }
    }
}
